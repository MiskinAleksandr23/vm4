const std = @import("std");

pub const Bytecode = struct {
    code: []u8,
    strings: []const u8,
    publics: []const u8,
    globals_count: usize,
    entry_point: usize,

    pub fn terminatedStringsSize(self: Bytecode) usize {
        return if (std.mem.findScalarLast(u8, self.strings, 0)) |last| last + 1 else 0;
    }
};

pub fn parse(bytes: []u8) !Bytecode {
    if (bytes.len < 12) return error.TruncatedBytecodeHeader;
    const strings_size = std.mem.readInt(i32, bytes[0..4], .little);
    const globals_count = std.mem.readInt(i32, bytes[4..8], .little);
    const public_count = std.mem.readInt(i32, bytes[8..12], .little);
    if (strings_size < 0 or globals_count < 0 or public_count < 0) return error.NegativeHeaderField;
    const pubs: usize = @intCast(public_count);
    const strs: usize = @intCast(strings_size);
    if (pubs > (bytes.len - 12) / 9) return error.TruncatedPublicSymbolTable;
    const strings_start = 12 + pubs * 9;
    if (strs > bytes.len - strings_start) return error.TruncatedStringTable;
    const strings = bytes[strings_start..][0..strs];
    const terminated_size = if (std.mem.findScalarLast(u8, strings, 0)) |last| last + 1 else 0;
    const code = bytes[strings_start + strs ..];
    if (code.len == 0) return error.EmptyBytecode;
    const publics = bytes[12..strings_start];
    var entry_point: usize = 0;
    for (0..pubs) |index| {
        const symbol = publics[index * 9 ..][0..9];
        const name_offset = std.mem.readInt(i32, symbol[0..4], .little);
        const value = std.mem.readInt(i32, symbol[4..8], .little);
        if (name_offset < 0 or name_offset >= strings_size) return error.PublicSymbolNameOffsetOutOfBounds;
        if (name_offset >= terminated_size) return error.UnterminatedPublicSymbolName;
        const name = strings[@intCast(name_offset)..];
        if (value < 0) return error.NegativePublicSymbolOffset;
        switch (symbol[8]) {
            0 => {
                if (@as(usize, @intCast(value)) >= code.len) return error.PublicFunctionAddressOutOfBounds;
                if (std.mem.startsWith(u8, name, "main\x00")) entry_point = @intCast(value);
            },
            1 => if (value >= globals_count) return error.PublicGlobalIndexOutOfBounds,
            else => return error.InvalidPublicSymbolType,
        }
    }
    return .{
        .code = code,
        .strings = strings,
        .publics = publics,
        .globals_count = @intCast(globals_count),
        .entry_point = entry_point,
    };
}
