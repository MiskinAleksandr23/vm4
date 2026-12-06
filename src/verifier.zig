const std = @import("std");
const Bytecode = @import("bytecode.zig").Bytecode;
const c = @import("lama_disassembler");

const unset = std.math.maxInt(u32);
const max_depth = std.math.maxInt(u16);
const instruction: u32 = 1 << 31;
const finished_code = instruction + max_depth + 1;
const function_entry = finished_code + 1;
const no_offset = std.math.maxInt(i32);

const Function = extern struct {
    locals_offset: u32,
    arity: u32,
    locals: u32,
    captures: u32,
    callable: bool,
    closure: bool,
    empty_return: bool = false,
    invalid_return: bool = false,
    max_stack: u32 = 0,
    required_captures: u32 = 0,
    next: u32 = no_offset,
};

comptime {
    std.debug.assert(@sizeOf(Function) == 8 * @sizeOf(u32));
}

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
    program: Bytecode,
    decoder: c.LamaBytecode,
    marks: []u32,
    pending: std.ArrayList(u32),
    last_function: u32 = no_offset,
    at: usize = 0,

    fn decode(self: *Verifier, offset: usize) !c.LamaInstructionInfo {
        self.at = offset;
        var info: c.LamaInstructionInfo = undefined;
        try check(c.lama_disassemble_instruction(null, &self.decoder, offset, &info, null));
        return info;
    }

    fn functionAt(self: *Verifier, offset: u32) *Function {
        return @ptrCast(self.marks[offset + 1 ..][0..8]);
    }

    fn claimOperands(self: *Verifier, offset: u32, size: usize) !void {
        const operands = self.marks[offset..][1..size];
        for (operands) |mark| if (mark != unset) return error.OverlappingInstructions;
        @memset(operands, 0);
    }

    fn addFunction(self: *Verifier, offset: u32, captures: ?u32, callable: bool) !*Function {
        const count = captures orelse 0;
        if (self.marks[offset] != function_entry) {
            if (self.marks[offset] < instruction) return error.TargetInsideInstruction;
            if (self.marks[offset] != unset) return error.TargetNotFunction;
            const info = try self.decode(offset);
            if (info.flow != c.LAMA_FLOW_BEGIN and info.flow != c.LAMA_FLOW_CBEGIN) return error.TargetNotFunction;
            if (info.locals > max_depth) return error.TooManyLocals;
            try self.claimOperands(offset, info.size);
            self.marks[offset] = function_entry;
            self.functionAt(offset).* = .{
                .locals_offset = @intCast(info.locals_offset),
                .arity = info.arity,
                .locals = info.locals,
                .captures = count,
                .callable = callable,
                .closure = info.flow == c.LAMA_FLOW_CBEGIN,
            };
            if (self.last_function != no_offset) self.functionAt(self.last_function).next = offset;
            self.last_function = offset;
        }
        const function = self.functionAt(offset);
        if (!function.closure and count != 0) return error.InvalidCaptureCount;
        if (function.closure and captures == null) return error.MissingClosureEnvironment;
        function.captures = @min(function.captures, count);
        function.callable = function.callable or callable;
        if (function.required_captures > function.captures) return error.VariableIndexOutOfBounds;
        return function;
    }

    fn discover(self: *Verifier) !void {
        _ = try self.addFunction(@intCast(self.program.entry_point), null, false);
        for (0..self.program.publics.len / 9) |index| {
            const symbol = self.program.publics[index * 9 ..][0..9];
            if (symbol[8] != 0) continue;
            const offset: u32 = @intCast(std.mem.readInt(i32, symbol[4..8], .little));
            _ = try self.addFunction(offset, null, offset != self.program.entry_point);
        }
    }

    fn checkVariable(self: *const Verifier, function: *Function, scope: i32, index: i32) !void {
        const bound: usize = switch (scope) {
            0 => self.program.globals_count,
            1 => function.locals,
            2 => function.arity,
            3 => function.captures,
            else => return error.InvalidCaptureScope,
        };
        if (index < 0 or @as(usize, @intCast(index)) >= bound) return error.VariableIndexOutOfBounds;
        if (scope == 3) function.required_captures = @max(function.required_captures, @as(u32, @intCast(index)) + 1);
    }

    fn merge(self: *Verifier, offset: u32, depth: u32) !void {
        if (offset >= self.marks.len) return error.TruncatedInstruction;
        const mark = self.marks[offset];
        if (mark == unset) {
            self.marks[offset] = instruction + depth;
            self.pending.appendBounded(offset) catch return error.VerifierStackOverflow;
        } else if (mark < instruction) return error.TargetInsideInstruction else if (mark == finished_code) return error.CrossFunctionJump else if (mark == function_entry) return error.FallthroughIntoFunction else if (mark != instruction + depth) return error.StackDepthMismatch;
    }

    fn transfer(function: *Function, info: c.LamaInstructionInfo, depth: u32) !u32 {
        if (depth < info.pops) return error.StackUnderflow;
        const after = depth - info.pops + info.pushes;
        const peak = @max(depth + info.scratch, after);
        if (peak > max_depth) return error.StackDepthTooLarge;
        function.max_stack = @max(function.max_stack, peak);
        return after;
    }

    fn finishBlock(self: *Verifier, start: u32) void {
        for (self.marks[start..]) |*mark| {
            if (mark.* < instruction) continue;
            if (mark.* >= finished_code) break;
            mark.* = finished_code;
        }
    }

    fn analyze(self: *Verifier) !void {
        var root: u32 = @intCast(self.program.entry_point);
        while (root != no_offset) {
            const function = self.functionAt(root);
            var first_jump: u32 = no_offset;
            try self.merge(root + 9, 0);
            while (self.pending.pop()) |offset| {
                const info = try self.decode(offset);
                const is_begin = info.flow == c.LAMA_FLOW_BEGIN or info.flow == c.LAMA_FLOW_CBEGIN;
                if (is_begin) return error.FallthroughIntoFunction;
                try self.claimOperands(offset, info.size);
                if (info.scope >= 0) try self.checkVariable(function, info.scope, info.index);
                if (info.captures != 0) {
                    for (info.capture_bounds, 0..) |bound, scope| {
                        if (bound != 0) try self.checkVariable(function, @intCast(scope), @intCast(bound - 1));
                    }
                }
                const depth = self.marks[offset] - instruction;
                if (info.flow == c.LAMA_FLOW_RETURN) {
                    if (depth == 0) function.empty_return = true;
                    if (depth > 1) function.invalid_return = true;
                }
                const after = try transfer(function, info, depth);
                switch (info.flow) {
                    c.LAMA_FLOW_CALL => {
                        const target = try self.addFunction(@intCast(info.target), null, true);
                        if (target.arity != info.arity) return error.ArgumentCountMismatch;
                    },
                    c.LAMA_FLOW_CLOSURE => {
                        _ = try self.addFunction(@intCast(info.target), info.captures, true);
                    },
                    c.LAMA_FLOW_JUMP, c.LAMA_FLOW_BRANCH => {
                        if (self.marks[@intCast(info.target)] == function_entry) return error.JumpIntoFunctionEntry;
                        self.marks[offset + 1] = first_jump;
                        first_jump = offset;
                        try self.merge(@intCast(info.target), after);
                    },
                    else => {},
                }
                if (info.flow != c.LAMA_FLOW_JUMP and info.flow != c.LAMA_FLOW_RETURN and info.flow != c.LAMA_FLOW_STOP) {
                    try self.merge(@intCast(offset + info.size), after);
                }
            }
            if (function.next == no_offset) break;
            self.finishBlock(root + 9);
            while (first_jump != no_offset) {
                const argument = first_jump + 1;
                self.finishBlock(std.mem.readInt(u32, self.program.code[argument..][0..4], .little));
                first_jump = self.marks[argument];
            }
            root = function.next;
        }

        root = @intCast(self.program.entry_point);
        while (root != no_offset) {
            const function = self.functionAt(root);
            if (function.invalid_return or (function.callable and function.empty_return)) {
                self.at = root;
                return error.InvalidReturnStack;
            }
            root = function.next;
        }
    }

    fn annotate(self: *Verifier) void {
        var root: u32 = @intCast(self.program.entry_point);
        while (root != no_offset) {
            const function = self.functionAt(root);
            const value = (function.max_stack << 16) | function.locals;
            std.mem.writeInt(u32, self.program.code[function.locals_offset..][0..4], value, .little);
            root = function.next;
        }
    }
};

pub fn verify(program: Bytecode, marks: []u32, work: []usize) !void {
    if (marks.len != program.code.len) return error.InvalidWorkspace;
    @memset(marks, unset);
    var verifier = Verifier{
        .program = program,
        .decoder = .{
            .code = program.code.ptr,
            .code_size = program.code.len,
            .strings_size = program.strings.len,
            .terminated_strings_size = program.terminatedStringsSize(),
        },
        .marks = marks,
        .pending = .initBuffer(std.mem.bytesAsSlice(u32, std.mem.sliceAsBytes(work))),
    };
    errdefer std.debug.print("Verification failed at code offset {d}\n", .{verifier.at});
    try verifier.discover();
    try verifier.analyze();
    verifier.annotate();
}
