const std = @import("std");
const bytecode = @import("bytecode.zig");
const verifier = @import("verifier.zig");

comptime {
    if (@sizeOf(usize) != 8 or @sizeOf(isize) != 8) {
        @compileError("VM requires a 64-bit target");
    }
}

extern fn LtagHash(name: [*:0]const u8) Value;
extern fn Lread() Value;
extern fn Lwrite(value: Value) Value;
extern fn Llength(value: Value) Value;
extern fn Lstring(args: [*]Value) Value;
extern fn Bstring(args: [*]Value) Value;
extern fn Barray(args: [*]Value, count: Value) Value;
extern fn Bsexp(args: [*]Value, count: Value) Value;
extern fn Bclosure(args: [*]Value, count: Value) Value;
extern fn Belem(object: Value, index: Value) Value;
extern fn Bsta(object: Value, index: Value, value: Value) Value;
extern fn Btag(object: Value, tag: Value, count: Value) Value;
extern fn Barray_patt(object: Value, count: Value) Value;
extern fn Bboxed_patt(value: Value) Value;
extern fn Bunboxed_patt(value: Value) Value;
extern fn is_valid_heap_pointer(value: *const anyopaque) bool;
extern fn __init() void;
extern fn __shutdown() void;
extern var __gc_stack_top: usize;
extern var __gc_stack_bottom: usize;

export var gc_anchor: usize linksection("custom_data") = 1;

const stack_size = 1 << 15;
const operand_capacity = stack_size * 8;
const max_file_bytes = 64 * 1024 * 1024;
var file_buffer: [max_file_bytes]u8 = @splat(0);
var depth_buffer: [max_file_bytes]u32 = @splat(0);
var vm: Vm = undefined;
const Value = usize;

inline fn boxInt(n: isize) Value {
    return (@as(usize, @bitCast(n)) << 1) | 1;
}

inline fn unboxIntChecked(value: Value) !isize {
    if ((value & 1) == 0) {
        @branchHint(.unlikely);
        return error.ExpectedInteger;
    }
    return @as(isize, @bitCast(value)) >> 1;
}

pub fn Stack(comptime T: type, comptime capacity: usize) type {
    comptime {
        std.debug.assert(capacity > 0);
    }
    return struct {
        const Self = @This();
        data: [capacity]T align(16) = undefined,
        len: usize = 0,

        pub fn init() Self {
            return Self{
                .len = 0,
                .data = undefined,
            };
        }

        pub fn push(self: *Self, element: T) !void {
            if (self.len >= capacity) {
                @branchHint(.unlikely);
                return error.CallStackOverflow;
            }
            self.data[self.len] = element;
            self.len += 1;
        }
        pub fn pop(self: *Self) T {
            const element = self.data[self.len - 1];
            self.len -= 1;
            return element;
        }
    };
}

const OperandStack = struct {
    const Self = @This();

    data: []Value,

    fn init(data: []Value) Self {
        data[0] = 0;
        __gc_stack_top = @intFromPtr(data.ptr);
        __gc_stack_bottom = __gc_stack_top + @sizeOf(Value);
        return .{ .data = data };
    }

    inline fn count(_: *const Self) usize {
        return (__gc_stack_bottom - __gc_stack_top) / @sizeOf(Value);
    }

    inline fn push(_: *Self, value: Value) void {
        const slot: *Value = @ptrFromInt(__gc_stack_bottom);
        slot.* = value;
        __gc_stack_bottom += @sizeOf(Value);
    }

    inline fn pop(_: *Self) Value {
        __gc_stack_bottom -= @sizeOf(Value);
        const slot: *Value = @ptrFromInt(__gc_stack_bottom);
        return slot.*;
    }

    inline fn head(_: *const Self) Value {
        const slot: *const Value = @ptrFromInt(__gc_stack_bottom - @sizeOf(Value));
        return slot.*;
    }

    fn reserve(self: *Self, amount: usize) []Value {
        const start = self.count();
        const values = self.data[start..][0..amount];
        @memset(values, 0);
        __gc_stack_bottom += amount * @sizeOf(Value);
        return values;
    }

    inline fn truncate(_: *Self, new_count: usize) void {
        __gc_stack_bottom = __gc_stack_top + new_count * @sizeOf(Value);
    }
};

const Reference = extern struct {
    captured: Value,
    owner: Value,
    index: Value,
};

const Frame = struct {
    args: []Value,
    locals: []Value,
    closure: ?usize,
    stack_base: usize,
    frame_start: usize,
    id: usize,
};

const SavedFrame = struct {
    return_ip: usize,
    frame: Frame,
};

const ObjectHeader = extern struct {
    data_header: usize,
    forward_address: usize,
};

const string_tag = 1;
const array_tag = 3;
const sexp_tag = 5;
const closure_tag = 7;

fn objectHeader(value: Value) ?*const ObjectHeader {
    if (value == 0 or (value & 1) != 0) return null;
    if (!is_valid_heap_pointer(@ptrFromInt(value))) return null;
    return @ptrFromInt(value - @sizeOf(ObjectHeader));
}

fn hasTag(value: Value, tag: usize) bool {
    const header = objectHeader(value) orelse return false;
    return header.data_header & 7 == tag;
}

fn containerHeader(value: Value) !*const ObjectHeader {
    const header = objectHeader(value) orelse return error.ExpectedContainer;
    switch (header.data_header & 7) {
        string_tag, array_tag, sexp_tag => return header,
        else => return error.ExpectedContainer,
    }
}

fn elementIndex(value: Value, index: Value) !usize {
    const header = try containerHeader(value);
    const unboxed = try unboxIntChecked(index);
    if (unboxed < 0 or unboxed >= header.data_header >> 3) return error.ElementIndexOutOfBounds;
    return @intCast(unboxed);
}

const Op = enum(u8) {
    Add = 0x01,
    Sub = 0x02,
    Mul = 0x03,
    Div = 0x04,
    Rem = 0x05,
    Less = 0x06,
    LessEqual = 0x07,
    Greater = 0x08,
    GreaterEqual = 0x09,
    Equal = 0x0A,
    NotEqual = 0x0B,
    And = 0x0C,
    Or = 0x0D,

    Const = 0x10,
    String = 0x11,
    Sexp = 0x12,
    StoreIndirect = 0x13,
    StoreElement = 0x14,
    Jump = 0x15,
    End = 0x16,
    Ret = 0x17,
    Drop = 0x18,
    Dup = 0x19,
    Swap = 0x1A,
    Elem = 0x1B,

    LoadGlobal = 0x20,
    LoadLocal = 0x21,
    LoadArg = 0x22,
    LoadClosure = 0x23,

    LoadAddressGlobal = 0x30,
    LoadAddressLocal = 0x31,
    LoadAddressArg = 0x32,
    LoadAddressClosure = 0x33,

    StoreGlobal = 0x40,
    StoreLocal = 0x41,
    StoreArg = 0x42,
    StoreClosure = 0x43,

    JumpZero = 0x50,
    JumpNonZero = 0x51,
    Begin = 0x52,
    CBegin = 0x53,
    Closure = 0x54,
    CallClosure = 0x55,
    Call = 0x56,
    Tag = 0x57,
    ArrayPattern = 0x58,
    Fail = 0x59,
    Line = 0x5A,

    StringEqual = 0x60,
    IsString = 0x61,
    IsArray = 0x62,
    IsSexp = 0x63,
    IsBoxed = 0x64,
    IsUnboxed = 0x65,
    IsClosure = 0x66,

    Read = 0x70,
    Write = 0x71,
    Length = 0x72,
    ToString = 0x73,
    Array = 0x74,

    Terminator = 0xFF,
    _,
};

pub const Vm = struct {
    const Self = @This();

    code: []const u8,
    strings: []const u8,
    ip: usize,

    globals: []Value,
    stack: OperandStack,

    frame: Frame,
    call_stack: Stack(SavedFrame, stack_size),

    current_line: ?i32,

    next_frame_id: usize = 2,

    fn closureValues(self: *Self, frame: Frame) []Value {
        const slot = frame.closure orelse return &.{};
        const value = self.stack.data[slot];
        const header: *const ObjectHeader = @ptrFromInt(value - @sizeOf(ObjectHeader));
        const data: [*]Value = @ptrFromInt(value + @sizeOf(Value));
        return data[0 .. (header.data_header >> 3) - 1];
    }

    fn createReference(self: *Self, owner: Value, index: usize, captured: bool) Value {
        const start = self.stack.count();
        const fields = self.stack.reserve(@sizeOf(Reference) / @sizeOf(Value));
        const reference: *Reference = @ptrCast(@alignCast(fields.ptr));
        reference.* = .{ .captured = boxInt(@intFromBool(captured)), .owner = owner, .index = boxInt(@intCast(index)) };
        const result = Barray(fields.ptr, boxInt(@intCast(fields.len)));
        self.stack.truncate(start);
        return result;
    }

    fn unary(self: *Self, comptime operation: anytype) void {
        const value = self.stack.head();
        const index = self.stack.count() - 1;
        self.stack.data[index] = operation(value);
    }

    fn nextFrameId(self: *Self) !usize {
        if (self.next_frame_id > std.math.maxInt(i63)) return error.FrameIdOverflow;
        const id = self.next_frame_id;
        self.next_frame_id += 1;
        return id;
    }

    fn readByte(self: *Self) u8 {
        const byte = self.code[self.ip];
        self.ip += 1;
        return byte;
    }

    fn readI32(self: *Self) i32 {
        const value = std.mem.readInt(i32, self.code[self.ip..][0..4], .little);
        self.ip += 4;
        return value;
    }

    fn readIndex(self: *Self) usize {
        return @intCast(self.readI32());
    }

    fn referenceInSlice(ref: Value, values: []Value) ?*Value {
        if (values.len == 0) return null;

        const start = @intFromPtr(values.ptr);
        if (ref < start) return null;

        const offset = ref - start;
        if (offset % @sizeOf(Value) != 0) return null;

        const index = offset / @sizeOf(Value);
        if (index >= values.len) return null;

        return &values[index];
    }

    fn referenceChecked(self: *Self, ref: Value) !*Value {
        if (!hasTag(ref, array_tag) or Llength(ref) != boxInt(3)) {
            return error.InvalidReference;
        }
        const reference: *const Reference = @ptrFromInt(ref);
        const owner = reference.owner;
        const raw_index = try unboxIntChecked(reference.index);
        if (raw_index < 0) return error.InvalidReference;
        const index: usize = @intCast(raw_index);
        if (reference.captured != boxInt(0)) {
            if (!hasTag(owner, closure_tag)) return error.InvalidReference;
            const header: *const ObjectHeader = @ptrFromInt(owner - @sizeOf(ObjectHeader));
            if (index + 1 >= header.data_header >> 3) return error.InvalidReference;
            const captures: [*]Value = @ptrFromInt(owner + @sizeOf(Value));
            return &captures[index];
        }
        if (index == 0) {
            if (referenceInSlice(owner, self.globals)) |ptr| return ptr;
        }
        if (index == self.frame.id) {
            if (referenceInSlice(owner, self.frame.locals)) |ptr| return ptr;
            if (referenceInSlice(owner, self.frame.args)) |ptr| return ptr;
        }
        for (self.call_stack.data[0..self.call_stack.len]) |saved| {
            if (index != saved.frame.id) continue;
            if (referenceInSlice(owner, saved.frame.locals)) |ptr| return ptr;
            if (referenceInSlice(owner, saved.frame.args)) |ptr| return ptr;
        }
        return error.InvalidReference;
    }

    pub fn run(self: *Self) !void {
        while (true) {
            const opcode: Op = @fromBackingInt(self.readByte());
            switch (opcode) {
                Op.Add => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(left +% right));
                },
                Op.Sub => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(left -% right));
                },
                Op.Mul => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(left *% right));
                },
                Op.Div => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    if (right == 0) return error.DivisionByZero;
                    self.stack.push(boxInt(@divTrunc(left, right)));
                },
                Op.Rem => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    if (right == 0) return error.DivisionByZero;
                    self.stack.push(boxInt(@rem(left, right)));
                },
                Op.Less => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left < right)));
                },
                Op.LessEqual => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left <= right)));
                },
                Op.Greater => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left > right)));
                },
                Op.GreaterEqual => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left >= right)));
                },
                Op.Equal => {
                    const right = self.stack.pop();
                    const left = self.stack.pop();
                    if ((left & 1) == 1 and (right & 1) == 1) {
                        self.stack.push(boxInt(@intFromBool(left == right)));
                    } else if ((left & 1) == 1 or (right & 1) == 1) {
                        self.stack.push(boxInt(0));
                    } else {
                        return error.ExpectedInteger;
                    }
                },
                Op.NotEqual => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left != right)));
                },
                Op.And => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left != 0 and right != 0)));
                },
                Op.Or => {
                    const right = try unboxIntChecked(self.stack.pop());
                    const left = try unboxIntChecked(self.stack.pop());
                    self.stack.push(boxInt(@intFromBool(left != 0 or right != 0)));
                },
                Op.Const => self.stack.push(boxInt(self.readI32())),
                Op.String => {
                    const offset = self.readIndex();
                    const start = self.stack.count();
                    self.stack.push(@intFromPtr(self.strings.ptr + offset));
                    const object = Bstring(self.stack.data[start..].ptr);
                    self.stack.data[start] = object;
                },
                Op.Sexp => {
                    const offset = self.readIndex();
                    const count = self.readIndex();
                    const name: [*:0]const u8 = @ptrCast(self.strings.ptr + offset);
                    const start = self.stack.count() - count;
                    self.stack.push(LtagHash(name));
                    const object = Bsexp(self.stack.data[start..].ptr, boxInt(@intCast(count + 1)));
                    self.stack.truncate(start);
                    self.stack.push(object);
                },
                Op.StoreIndirect => {
                    const value = self.stack.pop();
                    const ref = self.stack.pop();
                    const ptr = try self.referenceChecked(ref);
                    ptr.* = value;
                    self.stack.push(value);
                },
                Op.StoreElement => {
                    const start = self.stack.count() - 3;
                    const index = self.stack.data[start + 1];
                    const object = self.stack.data[start];
                    _ = try elementIndex(object, index);
                    if (hasTag(object, string_tag)) {
                        const character = try unboxIntChecked(self.stack.data[start + 2]);
                        if (character < 0 or character > 255) return error.InvalidCharacter;
                    }
                    const result = Bsta(object, index, self.stack.data[start + 2]);
                    self.stack.truncate(start);
                    self.stack.push(result);
                },
                Op.Jump => self.ip = self.readIndex(),
                Op.End, Op.Ret => {
                    if (self.call_stack.len == 0) return;
                    const result = self.stack.pop();
                    const saved = self.call_stack.pop();
                    self.stack.truncate(self.frame.frame_start);
                    self.ip = saved.return_ip;
                    self.frame = saved.frame;
                    self.stack.push(result);
                },
                Op.Drop => _ = self.stack.pop(),
                Op.Dup => self.stack.push(self.stack.head()),
                Op.Swap => {
                    const right = self.stack.pop();
                    const left = self.stack.pop();
                    self.stack.push(right);
                    self.stack.push(left);
                },
                Op.Elem => {
                    const start = self.stack.count() - 2;
                    const object = self.stack.data[start];
                    const index = self.stack.data[start + 1];
                    const position = try elementIndex(object, index);
                    const result = if (hasTag(object, string_tag)) blk: {
                        const characters: [*]const u8 = @ptrFromInt(object);
                        break :blk boxInt(characters[position]);
                    } else Belem(object, index);
                    self.stack.truncate(start + 1);
                    self.stack.data[start] = result;
                },
                Op.LoadGlobal => {
                    const index = self.readIndex();
                    self.stack.push(self.globals[index]);
                },
                Op.LoadLocal => {
                    const index = self.readIndex();
                    self.stack.push(self.frame.locals[index]);
                },
                Op.LoadArg => {
                    const index = self.readIndex();
                    self.stack.push(self.frame.args[index]);
                },
                Op.LoadClosure => {
                    const index = self.readIndex();
                    self.stack.push(self.closureValues(self.frame)[index]);
                },
                Op.LoadAddressGlobal => {
                    const index = self.readIndex();
                    self.stack.push(self.createReference(@intFromPtr(&self.globals[index]), 0, false));
                },
                Op.LoadAddressLocal => {
                    const index = self.readIndex();
                    self.stack.push(self.createReference(@intFromPtr(&self.frame.locals[index]), self.frame.id, false));
                },
                Op.LoadAddressArg => {
                    const index = self.readIndex();
                    self.stack.push(self.createReference(@intFromPtr(&self.frame.args[index]), self.frame.id, false));
                },
                Op.LoadAddressClosure => {
                    const index = self.readIndex();
                    self.stack.push(self.createReference(self.stack.data[self.frame.closure.?], index, true));
                },
                Op.StoreGlobal => {
                    const index = self.readIndex();
                    self.globals[index] = self.stack.head();
                },
                Op.StoreLocal => {
                    const index = self.readIndex();
                    self.frame.locals[index] = self.stack.head();
                },
                Op.StoreArg => {
                    const index = self.readIndex();
                    self.frame.args[index] = self.stack.head();
                },
                Op.StoreClosure => {
                    const index = self.readIndex();
                    self.closureValues(self.frame)[index] = self.stack.head();
                },
                Op.JumpZero => {
                    const address = self.readIndex();
                    if (try unboxIntChecked(self.stack.pop()) == 0) self.ip = address;
                },
                Op.JumpNonZero => {
                    const address = self.readIndex();
                    if (try unboxIntChecked(self.stack.pop()) != 0) self.ip = address;
                },
                Op.Begin, Op.CBegin => {
                    const args_count = self.readIndex();
                    const packed_locals: u32 = @bitCast(self.readI32());
                    const locals_count: usize = packed_locals & 0xffff;
                    const max_depth: usize = packed_locals >> 16;
                    const entry_args = if (self.call_stack.len == 0) args_count else 0;
                    if (entry_args + locals_count + max_depth > self.stack.data.len - self.stack.count()) {
                        return error.StackOverflow;
                    }
                    if (self.call_stack.len == 0) {
                        self.frame.args = self.stack.reserve(args_count);
                    } else if (self.frame.closure != null and args_count != self.frame.args.len) {
                        return error.ArgumentCountMismatch;
                    }
                    self.frame.locals = self.stack.reserve(locals_count);
                    self.frame.stack_base = self.stack.count();
                },
                Op.Closure => {
                    const address = self.readIndex();
                    const count = self.readIndex();
                    const start = self.stack.count();
                    const fields = self.stack.reserve(count + 1);
                    fields[0] = address;
                    for (fields[1..]) |*capture| {
                        const scope = self.readByte();
                        const index = self.readIndex();
                        capture.* = switch (scope) {
                            0 => self.globals[index],
                            1 => self.frame.locals[index],
                            2 => self.frame.args[index],
                            3 => self.closureValues(self.frame)[index],
                            else => unreachable,
                        };
                    }
                    const object = Bclosure(fields.ptr, boxInt(@intCast(count)));
                    self.stack.truncate(start);
                    self.stack.push(object);
                },
                Op.CallClosure => {
                    const count = self.readIndex();
                    const slot = self.stack.count() - count - 1;
                    const object = self.stack.data[slot];
                    if (!hasTag(object, closure_tag)) return error.ExpectedClosure;
                    const function_address: *const usize = @ptrFromInt(object);
                    const frame = Frame{
                        .args = self.stack.data[slot + 1 .. self.stack.count()],
                        .locals = &.{},
                        .closure = slot,
                        .stack_base = self.stack.count(),
                        .frame_start = slot,
                        .id = try self.nextFrameId(),
                    };
                    try self.call_stack.push(.{ .frame = self.frame, .return_ip = self.ip });
                    self.frame = frame;
                    self.ip = function_address.*;
                },
                Op.Call => {
                    const address = self.readIndex();
                    const count = self.readIndex();
                    const start = self.stack.count() - count;
                    const frame = Frame{
                        .args = self.stack.data[start..self.stack.count()],
                        .locals = &.{},
                        .closure = null,
                        .stack_base = self.stack.count(),
                        .frame_start = start,
                        .id = try self.nextFrameId(),
                    };
                    try self.call_stack.push(.{ .frame = self.frame, .return_ip = self.ip });
                    self.frame = frame;
                    self.ip = address;
                },
                Op.Tag => {
                    const offset = self.readIndex();
                    const count = self.readIndex();
                    const name: [*:0]const u8 = @ptrCast(self.strings.ptr + offset);
                    const tag = LtagHash(name);
                    const index = self.stack.count() - 1;
                    const object = self.stack.data[index];
                    self.stack.data[index] = if (hasTag(object, sexp_tag)) Btag(object, tag, boxInt(@intCast(count))) else boxInt(0);
                },
                Op.ArrayPattern => {
                    const count = self.readIndex();
                    const index = self.stack.count() - 1;
                    const object = self.stack.data[index];
                    self.stack.data[index] = if (hasTag(object, array_tag)) Barray_patt(object, boxInt(@intCast(count))) else boxInt(0);
                },
                Op.Fail => {
                    const row = self.readIndex();
                    const column = self.readIndex();
                    std.debug.print("Pattern matching failed: row = {d}, column = {d}\n", .{ row, column });
                    return error.MatchFailure;
                },
                Op.Line => self.current_line = self.readI32(),
                Op.StringEqual => {
                    const start = self.stack.count() - 2;
                    const left = self.stack.data[start];
                    const right = self.stack.data[start + 1];
                    var equal = false;
                    if (hasTag(left, string_tag) and hasTag(right, string_tag)) {
                        const left_bytes: [*]const u8 = @ptrFromInt(left);
                        const right_bytes: [*]const u8 = @ptrFromInt(right);
                        const left_size = objectHeader(left).?.data_header >> 3;
                        const right_size = objectHeader(right).?.data_header >> 3;
                        equal = std.mem.eql(u8, left_bytes[0..left_size], right_bytes[0..right_size]);
                    }
                    self.stack.truncate(start + 1);
                    self.stack.data[start] = boxInt(@intFromBool(equal));
                },
                Op.IsString, Op.IsArray, Op.IsSexp, Op.IsClosure => {
                    const tag: usize = switch (opcode) {
                        Op.IsString => string_tag,
                        Op.IsArray => array_tag,
                        Op.IsSexp => sexp_tag,
                        Op.IsClosure => closure_tag,
                        else => unreachable,
                    };
                    const index = self.stack.count() - 1;
                    self.stack.data[index] = boxInt(@intFromBool(hasTag(self.stack.data[index], tag)));
                },
                Op.IsBoxed => self.unary(Bboxed_patt),
                Op.IsUnboxed => self.unary(Bunboxed_patt),
                Op.Read => self.stack.push(Lread()),
                Op.Write => {
                    _ = try unboxIntChecked(self.stack.head());
                    self.unary(Lwrite);
                },
                Op.Length => {
                    const index = self.stack.count() - 1;
                    const header = try containerHeader(self.stack.data[index]);
                    self.stack.data[index] = boxInt(@intCast(header.data_header >> 3));
                },
                Op.ToString => {
                    const index = self.stack.count() - 1;
                    self.stack.data[index] = Lstring(self.stack.data[index..].ptr);
                },
                Op.Array => {
                    const count = self.readIndex();
                    const start = self.stack.count() - count;
                    const object = Barray(self.stack.data[start..].ptr, boxInt(@intCast(count)));
                    self.stack.truncate(start);
                    self.stack.push(object);
                },
                Op.Terminator => return,
                else => unreachable,
            }
        }
    }
};

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.next();
    var filename: ?[]const u8 = null;
    var verify_only = false;
    var timings = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--verify-only")) {
            verify_only = true;
        } else if (std.mem.eql(u8, arg, "--timings")) {
            timings = true;
        } else if (filename == null and !std.mem.startsWith(u8, arg, "--")) {
            filename = arg;
        } else {
            return error.InvalidCommandLineArguments;
        }
    }
    const path = filename orelse {
        std.debug.print("Usage: vm4 [--verify-only] [--timings] <file.bc>\n", .{});
        return error.InvalidCommandLineArguments;
    };
    const file = try std.Io.Dir.cwd().openFile(init.io, path, .{});
    defer file.close(init.io);
    var reader = file.readerStreaming(init.io, &.{});
    const size = reader.interface.readSliceShort(&file_buffer) catch return reader.err.?;
    if (size == file_buffer.len) {
        var extra: [1]u8 = undefined;
        const remaining = reader.interface.readSliceShort(&extra) catch return reader.err.?;
        if (remaining != 0) return error.BytecodeFileTooLarge;
    }
    const bytes = file_buffer[0..size];

    var operand_storage: [operand_capacity]Value align(16) = undefined;
    const verify_start = std.Io.Clock.awake.now(init.io);
    const program = try bytecode.parse(bytes);
    try verifier.verify(program, depth_buffer[0..program.code.len], &operand_storage);
    const verify_end = std.Io.Clock.awake.now(init.io);
    var execute_ns: i96 = 0;
    if (!verify_only) {
        try execute(program, &operand_storage);
        execute_ns = verify_end.durationTo(std.Io.Clock.awake.now(init.io)).toNanoseconds();
    }
    if (timings) {
        std.debug.print("verify_ns={d} execute_ns={d}\n", .{
            verify_start.durationTo(verify_end).toNanoseconds(),
            execute_ns,
        });
    }
}

fn execute(program: bytecode.Bytecode, storage: []Value) !void {
    if (program.globals_count >= operand_capacity) return error.StackOverflow;
    const anchor: *volatile usize = &gc_anchor;
    _ = anchor.*;
    __init();
    defer __shutdown();
    vm = Vm{
        .code = program.code,
        .strings = program.strings,
        .ip = program.entry_point,
        .globals = &.{},
        .current_line = null,
        .stack = .init(storage),
        .call_stack = .init(),
        .frame = .{
            .args = &.{},
            .locals = &.{},
            .closure = null,
            .stack_base = 1,
            .frame_start = 1,
            .id = 1,
        },
    };
    vm.globals = vm.stack.reserve(program.globals_count);
    vm.frame.frame_start = vm.stack.count();
    vm.frame.stack_base = vm.stack.count();
    try vm.run();
}
