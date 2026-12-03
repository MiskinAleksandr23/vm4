const std = @import("std");
const Bytecode = @import("bytecode.zig").Bytecode;
const c = @import("lama_disassembler");

const unset = std.math.maxInt(u32);
const max_depth = std.math.maxInt(u16);
const Kind = enum { value, reference, unknown };
const StackKey = struct { parent: u32, kind: Kind };
const StackNode = struct { parent: u32, depth: u32, kind: Kind };
const Instruction = struct {
    function: u32,
    stack: u32 = unset,
    reference_store: bool = false,
};
const Function = struct {
    offset: u32,
    locals_offset: u32,
    arity: u32,
    locals: u32,
    captures: u32,
    callable: bool,
    max_stack: u32 = 0,
};

fn check(status: c.LamaDisasmStatus) !void {
    return switch (status) {
        c.LAMA_DISASM_OK => {},
        c.LAMA_DISASM_TRUNCATED_INSTRUCTION => error.TruncatedInstruction,
        c.LAMA_DISASM_INVALID_OPCODE => error.InvalidOpcode,
        c.LAMA_DISASM_STRING_OFFSET_OUT_OF_BOUNDS => error.StringOffsetOutOfBounds,
        c.LAMA_DISASM_UNTERMINATED_STRING => error.UnterminatedString,
        c.LAMA_DISASM_NEGATIVE_CAPTURE_COUNT => error.NegativeCaptureCount,
        c.LAMA_DISASM_INVALID_CAPTURE_SCOPE => error.InvalidCaptureScope,
        c.LAMA_DISASM_INCORRECT_OFFSET => error.InvalidTarget,
        c.LAMA_DISASM_NEGATIVE_OPERAND => error.NegativeOperand,
        c.LAMA_DISASM_WRITE_FAILED => error.WriteFailed,
        else => unreachable,
    };
}

const Verifier = struct {
    alloc: std.mem.Allocator,
    program: Bytecode,
    decoder: c.LamaBytecode,
    covered: std.bit_set.Dynamic,
    functions: std.ArrayList(Function) = .empty,
    function_ids: std.AutoHashMapUnmanaged(u32, u32) = .empty,
    instructions: std.AutoHashMapUnmanaged(u32, Instruction) = .empty,
    pending: std.ArrayList(u32) = .empty,
    nodes: std.ArrayList(StackNode) = .empty,
    node_ids: std.AutoHashMapUnmanaged(StackKey, u32) = .empty,
    join_buffer: std.ArrayList(Kind) = .empty,
    has_references: bool = false,
    at: usize = 0,

    fn deinit(self: *Verifier) void {
        self.covered.deinit(self.alloc);
        self.functions.deinit(self.alloc);
        self.function_ids.deinit(self.alloc);
        self.instructions.deinit(self.alloc);
        self.pending.deinit(self.alloc);
        self.nodes.deinit(self.alloc);
        self.node_ids.deinit(self.alloc);
        self.join_buffer.deinit(self.alloc);
    }

    fn decode(self: *Verifier, offset: usize) !c.LamaInstructionInfo {
        self.at = offset;
        var info: c.LamaInstructionInfo = undefined;
        try check(c.lama_disassemble_instruction(null, &self.decoder, offset, &info, null));
        return info;
    }

    fn addFunction(self: *Verifier, offset: u32, captures: ?u32, callable: bool) !u32 {
        const info = try self.decode(offset);
        if (info.flow != c.LAMA_FLOW_BEGIN and info.flow != c.LAMA_FLOW_CBEGIN) return error.TargetNotFunction;
        if (info.locals > max_depth) return error.TooManyLocals;
        if (info.flow == c.LAMA_FLOW_BEGIN and (captures orelse 0) != 0) return error.InvalidCaptureCount;
        if (info.flow == c.LAMA_FLOW_CBEGIN and captures == null) return error.MissingClosureEnvironment;
        const count = captures orelse 0;
        const entry = try self.function_ids.getOrPut(self.alloc, offset);
        if (entry.found_existing) {
            const function = &self.functions.items[entry.value_ptr.*];
            function.captures = @min(function.captures, count);
            function.callable = function.callable or callable;
            return entry.value_ptr.*;
        }
        const index: u32 = @intCast(self.functions.items.len);
        try self.functions.append(self.alloc, .{
            .offset = offset,
            .locals_offset = @intCast(info.locals_offset),
            .arity = info.arity,
            .locals = info.locals,
            .captures = count,
            .callable = callable,
        });
        entry.value_ptr.* = index;
        return index;
    }

    fn discover(self: *Verifier) !void {
        _ = try self.addFunction(@intCast(self.program.entry_point), null, false);
        for (0..self.program.publics.len / 9) |index| {
            const symbol = self.program.publics[index * 9 ..][0..9];
            if (symbol[8] != 0) continue;
            const offset: u32 = @intCast(std.mem.readInt(i32, symbol[4..8], .little));
            _ = try self.addFunction(offset, null, offset != self.program.entry_point);
        }
        var function_index: u32 = 0;
        while (function_index < self.functions.items.len) : (function_index += 1) {
            const root = self.functions.items[function_index].offset;
            try self.pending.append(self.alloc, root);
            while (self.pending.pop()) |start| {
                var offset: usize = start;
                while (true) {
                    self.at = offset;
                    if (offset >= self.program.code.len) return error.TruncatedInstruction;
                    if (self.instructions.get(@intCast(offset))) |existing| {
                        if (existing.function != function_index) return error.CrossFunctionJump;
                        break;
                    }
                    if (self.covered.isSet(offset)) return error.TargetInsideInstruction;
                    const info = try self.decode(offset);
                    const is_begin = info.flow == c.LAMA_FLOW_BEGIN or info.flow == c.LAMA_FLOW_CBEGIN;
                    if (is_begin and offset != root) return error.FallthroughIntoFunction;
                    for (offset..offset + info.size) |byte| {
                        if (self.covered.isSet(byte)) return error.OverlappingInstructions;
                        self.covered.set(byte);
                    }
                    try self.instructions.put(self.alloc, @intCast(offset), .{ .function = function_index });
                    if (info.action == c.LAMA_STACK_REFERENCE) self.has_references = true;
                    switch (info.flow) {
                        c.LAMA_FLOW_CALL => {
                            const target = try self.addFunction(@intCast(info.target), null, true);
                            if (self.functions.items[target].arity != info.arity) return error.ArgumentCountMismatch;
                        },
                        c.LAMA_FLOW_CLOSURE => {
                            _ = try self.addFunction(@intCast(info.target), info.captures, true);
                        },
                        c.LAMA_FLOW_JUMP, c.LAMA_FLOW_BRANCH => {
                            if (info.target == root) return error.JumpIntoFunctionEntry;
                            try self.pending.append(self.alloc, @intCast(info.target));
                        },
                        else => {},
                    }
                    if (info.flow == c.LAMA_FLOW_JUMP or
                        info.flow == c.LAMA_FLOW_RETURN or
                        info.flow == c.LAMA_FLOW_STOP) break;
                    offset += info.size;
                }
            }
        }
    }

    fn checkVariable(self: *const Verifier, function: Function, scope: i32, index: i32) !void {
        const bound: usize = switch (scope) {
            0 => self.program.globals_count,
            1 => function.locals,
            2 => function.arity,
            3 => function.captures,
            else => return error.InvalidCaptureScope,
        };
        if (index < 0 or @as(usize, @intCast(index)) >= bound) return error.VariableIndexOutOfBounds;
    }

    fn push(self: *Verifier, parent: u32, kind: Kind) !u32 {
        const depth = self.nodes.items[parent].depth + 1;
        if (depth > max_depth) return error.StackDepthTooLarge;
        const entry = try self.node_ids.getOrPut(self.alloc, .{ .parent = parent, .kind = kind });
        if (entry.found_existing) return entry.value_ptr.*;
        const id: u32 = @intCast(self.nodes.items.len);
        try self.nodes.append(self.alloc, .{ .parent = parent, .kind = kind, .depth = depth });
        entry.value_ptr.* = id;
        return id;
    }

    fn pop(self: *const Verifier, stack: u32, count: u32) u32 {
        var result = stack;
        for (0..count) |_| result = self.nodes.items[result].parent;
        return result;
    }

    fn join(self: *Verifier, first: u32, second: u32) !u32 {
        if (self.nodes.items[first].depth != self.nodes.items[second].depth) return error.StackDepthMismatch;
        self.join_buffer.clearRetainingCapacity();
        var left = first;
        var right = second;
        while (left != right) {
            const a = self.nodes.items[left];
            const b = self.nodes.items[right];
            try self.join_buffer.append(self.alloc, if (a.kind == b.kind) a.kind else .unknown);
            left = a.parent;
            right = b.parent;
        }
        while (self.join_buffer.pop()) |kind| left = try self.push(left, kind);
        return left;
    }

    fn merge(self: *Verifier, offset: u32, stack: u32, function_index: u32) !void {
        const instruction = self.instructions.getPtr(offset) orelse return error.InvalidTarget;
        if (instruction.function != function_index) return error.CrossFunctionJump;
        const merged = if (instruction.stack == unset) stack else try self.join(instruction.stack, stack);
        if (merged != instruction.stack) {
            instruction.stack = merged;
            try self.pending.append(self.alloc, offset);
        }
    }

    fn transfer(self: *Verifier, info: c.LamaInstructionInfo, stack: u32, offset: u32) !u32 {
        const top = self.nodes.items[stack];
        if (top.depth < info.pops) return error.StackUnderflow;
        switch (info.action) {
            c.LAMA_STACK_KEEP => return stack,
            c.LAMA_STACK_DUP => return self.push(stack, top.kind),
            c.LAMA_STACK_SWAP => {
                const below = self.nodes.items[top.parent];
                const first = try self.push(below.parent, top.kind);
                return self.push(first, below.kind);
            },
            c.LAMA_STACK_STORE_INDIRECT => return self.push(self.pop(stack, 2), top.kind),
            c.LAMA_STACK_STORE_ELEMENT => {
                const below = self.nodes.items[top.parent];
                const consumed: u32 = switch (below.kind) {
                    .reference => 2,
                    .value => 3,
                    .unknown => return error.AmbiguousStoreStackEffect,
                };
                if (top.depth < consumed) return error.StackUnderflow;
                self.instructions.getPtr(offset).?.reference_store = consumed == 2;
                return self.push(self.pop(stack, consumed), top.kind);
            },
            else => {
                var result = self.pop(stack, info.pops);
                const kind: Kind = switch (info.action) {
                    c.LAMA_STACK_REFERENCE => .reference,
                    c.LAMA_STACK_UNKNOWN => if (self.has_references) .unknown else .value,
                    else => .value,
                };
                for (0..info.pushes) |_| result = try self.push(result, kind);
                return result;
            },
        }
    }

    fn analyze(self: *Verifier) !void {
        try self.nodes.append(self.alloc, .{ .parent = 0, .depth = 0, .kind = .value });
        for (self.functions.items, 0..) |function, index| {
            try self.merge(function.offset, 0, @intCast(index));
        }
        while (self.pending.pop()) |offset| {
            const instruction = self.instructions.get(offset).?;
            const function = self.functions.items[instruction.function];
            const info = try self.decode(offset);
            if (info.scope >= 0) try self.checkVariable(function, info.scope, info.index);
            for (0..info.captures) |index| {
                var scope: i32 = undefined;
                var variable: i32 = undefined;
                try check(c.lama_capture(&self.decoder, info.captures_offset + index * 5, &scope, &variable));
                try self.checkVariable(function, scope, variable);
            }
            const depth = self.nodes.items[instruction.stack].depth;
            if (info.flow == c.LAMA_FLOW_RETURN) {
                if (depth > 1 or (function.callable and depth != 1)) return error.InvalidReturnStack;
            }
            const after = try self.transfer(info, instruction.stack, offset);
            const peak = @max(depth + info.scratch, self.nodes.items[after].depth);
            if (peak > max_depth) return error.StackDepthTooLarge;
            self.functions.items[instruction.function].max_stack = @max(function.max_stack, peak);
            if (info.flow == c.LAMA_FLOW_JUMP or info.flow == c.LAMA_FLOW_BRANCH) {
                try self.merge(@intCast(info.target), after, instruction.function);
            }
            if (info.flow != c.LAMA_FLOW_JUMP and info.flow != c.LAMA_FLOW_RETURN and info.flow != c.LAMA_FLOW_STOP) {
                try self.merge(@intCast(offset + info.size), after, instruction.function);
            }
        }
    }

    fn annotate(self: *Verifier) void {
        var instructions = self.instructions.iterator();
        while (instructions.next()) |entry| {
            if (entry.value_ptr.reference_store) c.lama_store_reference(self.program.code.ptr, entry.key_ptr.*);
        }
        for (self.functions.items) |function| {
            const value = (function.max_stack << 16) | function.locals;
            std.mem.writeInt(u32, self.program.code[function.locals_offset..][0..4], value, .little);
        }
    }
};

pub fn verify(alloc: std.mem.Allocator, program: Bytecode) !void {
    var verifier = Verifier{
        .alloc = alloc,
        .program = program,
        .decoder = .{
            .code = program.code.ptr,
            .code_size = program.code.len,
            .strings_size = program.strings.len,
            .terminated_strings_size = program.terminatedStringsSize(),
        },
        .covered = try std.bit_set.Dynamic.initEmpty(alloc, program.code.len),
    };
    defer verifier.deinit();
    errdefer std.debug.print("Verification failed at code offset {d}\n", .{verifier.at});
    try verifier.discover();
    try verifier.analyze();
    verifier.annotate();
}
