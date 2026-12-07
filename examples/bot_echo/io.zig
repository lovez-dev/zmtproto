const std = @import("std");

/// Generate integers using external entropy; never fall back to a weak seed.
pub fn randomInt(comptime T: type, io: std.Io) std.Io.RandomSecureError!T {
    const bits = @typeInfo(T).int.bits;
    const byte_count = @divCeil(bits, 8);
    var bytes: [byte_count]u8 = undefined;
    try io.randomSecure(&bytes);
    const value = std.mem.readInt(@Int(.unsigned, byte_count * 8), &bytes, .little);
    const truncated: @Int(.unsigned, bits) = @truncate(value);
    return @bitCast(truncated);
}
