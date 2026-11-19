//! Bounded Abridged header validation shared by the standalone probe and offline tests.
const std = @import("std");
pub fn headerLength(first: u8) error{InvalidFrameHeader}!usize {
    if (first == 0 or first & 0x80 != 0) return error.InvalidFrameHeader;
    return if (first == 0x7f) 4 else 1;
}

pub fn frameLength(header: []const u8, max_payload_bytes: usize) error{ InvalidFrameHeader, ResponseTooLarge }!usize {
    if (header.len == 0) return error.InvalidFrameHeader;
    const n = try headerLength(header[0]);
    if (header.len != n) return error.InvalidFrameHeader;
    const words: usize = if (n == 1) header[0] else @as(usize, header[1]) | (@as(usize, header[2]) << 8) | (@as(usize, header[3]) << 16);
    if (n == 4 and words < 127) return error.InvalidFrameHeader;
    const bytes = std.math.mul(usize, words, 4) catch return error.ResponseTooLarge;
    if (bytes > max_payload_bytes) return error.ResponseTooLarge;
    return std.math.add(usize, n, bytes) catch error.ResponseTooLarge;
}

test "probe header rejects unsupported and noncanonical lengths before reading body" {
    try std.testing.expectError(error.InvalidFrameHeader, headerLength(0));
    try std.testing.expectError(error.InvalidFrameHeader, headerLength(0x80));
    try std.testing.expectError(error.InvalidFrameHeader, frameLength(&.{}, 4096));
    try std.testing.expectError(error.InvalidFrameHeader, frameLength(&.{0x7f}, 4096));
    try std.testing.expectError(error.InvalidFrameHeader, frameLength(&.{ 0x7f, 1, 0, 0 }, 4096));
    try std.testing.expectError(error.ResponseTooLarge, frameLength(&.{ 0x7f, 0xff, 0xff, 0xff }, 4096));
    try std.testing.expectError(error.ResponseTooLarge, frameLength(&.{2}, 4));
    try std.testing.expectEqual(@as(usize, 5), try frameLength(&.{1}, 4096));
    try std.testing.expectEqual(@as(usize, 4100), try frameLength(&.{ 0x7f, 0, 4, 0 }, 4096));
}
