const std = @import("std");

pub const marker = [4]u8{ 0xee, 0xee, 0xee, 0xee };
pub const default_max_frame_bytes: usize = 1024 * 1024;
pub const Error = error{ NoSpace, InvalidLength, LengthLimit, UnexpectedQuickAck };
pub const ParseResult = union(enum) {
    need_more,
    frame: struct { payload: []const u8, consumed: usize },
    transport_error: struct { code: i32, consumed: usize },
};

/// Encodes one frame; input/output must be disjoint. Send the marker separately once.
pub fn encodeFrame(payload: []const u8, output: []u8, max_frame_bytes: usize) Error![]const u8 {
    if (payload.len == 0 or payload.len % 4 != 0) return error.InvalidLength;
    if (payload.len > max_frame_bytes or payload.len >= 0x80000000) return error.LengthLimit;
    if (output.len < 4 or payload.len > output.len - 4) return error.NoSpace;
    std.mem.writeInt(u32, output[0..4], @intCast(payload.len), .little);
    @memcpy(output[4..][0..payload.len], payload);
    return output[0 .. 4 + payload.len];
}

/// Parses one frame; returned payload borrows input, which must remain alive and unchanged.
pub fn parseFrame(input: []const u8, max_frame_bytes: usize) Error!ParseResult {
    if (input.len < 4) return .need_more;
    const word = std.mem.readInt(u32, input[0..4], .little);
    if ((word & 0x80000000) != 0) return error.UnexpectedQuickAck;
    const length: usize = word;
    if (length == 0 or length % 4 != 0) return error.InvalidLength;
    if (length > max_frame_bytes) return error.LengthLimit;
    if (input.len - 4 < length) return .need_more;
    const payload = input[4 .. 4 + length];
    if (length == 4) {
        const code = std.mem.readInt(i32, payload[0..4], .little);
        if (code < 0) return .{ .transport_error = .{ .code = code, .consumed = 8 } };
    }
    return .{ .frame = .{ .payload = payload, .consumed = 4 + length } };
}

test "intermediate marker and frame encoding golden bytes, truncation and coalescing" {
    try std.testing.expectEqualSlices(u8, &.{ 0xee, 0xee, 0xee, 0xee }, &marker);
    var output: [32]u8 = undefined;
    const payload = [_]u8{ 1, 2, 3, 4 };
    const frame = try encodeFrame(&payload, &output, 32);
    try std.testing.expectEqualSlices(u8, &.{ 4, 0, 0, 0, 1, 2, 3, 4 }, frame);
    for (0..frame.len) |split| try std.testing.expectEqual(ParseResult.need_more, try parseFrame(frame[0..split], 32));
    const result = try parseFrame(frame, 32);
    try std.testing.expectEqualSlices(u8, &payload, result.frame.payload);
    try std.testing.expectEqual(frame.len, result.frame.consumed);
    var combined: [16]u8 = undefined;
    @memcpy(combined[0..8], frame);
    @memcpy(combined[8..], frame);
    try std.testing.expectEqual(@as(usize, 8), (try parseFrame(&combined, 32)).frame.consumed);
}

test "intermediate bounded lengths, quick ack and output capacity" {
    try std.testing.expectError(error.InvalidLength, parseFrame(&.{ 0, 0, 0, 0 }, 32));
    try std.testing.expectError(error.InvalidLength, parseFrame(&.{ 2, 0, 0, 0 }, 32));
    try std.testing.expectError(error.LengthLimit, parseFrame(&.{ 36, 0, 0, 0 }, 32));
    try std.testing.expectError(error.UnexpectedQuickAck, parseFrame(&.{ 4, 0, 0, 0x80 }, 32));
    try std.testing.expectError(error.NoSpace, encodeFrame(&.{ 1, 2, 3, 4 }, &.{}, 32));
    var output: [4]u8 = undefined;
    try std.testing.expectError(error.LengthLimit, encodeFrame(&.{ 1, 2, 3, 4 }, &output, 3));
    var short_output: [7]u8 = undefined;
    try std.testing.expectError(error.InvalidLength, encodeFrame(&.{ 1, 2, 3 }, &short_output, 32));
}

test "intermediate negative four-byte transport errors and exact frame cap" {
    const error_frame = [_]u8{ 4, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff };
    const result = try parseFrame(&error_frame, 4);
    try std.testing.expectEqual(@as(i32, -2), result.transport_error.code);
    try std.testing.expectEqual(@as(usize, 8), result.transport_error.consumed);
    try std.testing.expectError(error.LengthLimit, parseFrame(&error_frame, 3));
    var output: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 8), (try encodeFrame(error_frame[4..], &output, 4)).len);
}
