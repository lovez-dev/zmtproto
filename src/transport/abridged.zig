const std = @import("std");

pub const marker = [1]u8{0xef};
pub const default_max_frame_bytes: usize = 1024 * 1024;
pub const Error = error{ NoSpace, InvalidLength, LengthLimit, UnexpectedQuickAck };
pub const ParseResult = union(enum) {
    need_more,
    frame: struct { payload: []const u8, consumed: usize },
    transport_error: struct { code: i32, consumed: usize },
};

/// Encodes an abridged frame in 32-bit words. Input/output must be disjoint.
pub fn encodeFrame(payload: []const u8, output: []u8, max_frame_bytes: usize) Error![]const u8 {
    const header = try headerSize(payload.len, max_frame_bytes);
    if (output.len < header or payload.len > output.len - header) return error.NoSpace;
    writeHeader(output[0..header], payload.len);
    @memcpy(output[header..][0..payload.len], payload);
    return output[0 .. header + payload.len];
}

/// Prepend a header to the payload in storage[4..]. No payload bytes move.
pub fn frameInPlace(storage: []u8, max_frame_bytes: usize) Error![]const u8 {
    if (storage.len < 4) return error.NoSpace;
    const length = storage.len - 4;
    const start = 4 - try headerSize(length, max_frame_bytes);
    writeHeader(storage[start..4], length);
    return storage[start..];
}

fn headerSize(length: usize, max_frame_bytes: usize) Error!usize {
    if (length == 0 or length % 4 != 0) return error.InvalidLength;
    if (length > max_frame_bytes or length / 4 > 0xffffff) return error.LengthLimit;
    return if (length / 4 < 127) 1 else 4;
}

fn writeHeader(output: []u8, length: usize) void {
    const words = length / 4;
    if (output.len == 1) {
        output[0] = @intCast(words);
    } else {
        output[0] = 0x7f;
        output[1] = @truncate(words);
        output[2] = @truncate(words >> 8);
        output[3] = @intCast(words >> 16);
    }
}

/// Parses one frame without consuming caller storage; incomplete input is need_more.
pub fn parseFrame(input: []const u8, max_frame_bytes: usize) Error!ParseResult {
    if (input.len == 0) return .need_more;
    const first = input[0];
    if ((first & 0x80) != 0) return error.UnexpectedQuickAck;
    const header: usize = if (first < 127) 1 else 4;
    if (input.len < header) return .need_more;
    const words: usize = if (header == 1) first else @as(usize, input[1]) | (@as(usize, input[2]) << 8) | (@as(usize, input[3]) << 16);
    if (header == 4 and words < 127) return error.InvalidLength;
    if (words == 0) return error.InvalidLength;
    if (words > std.math.maxInt(usize) / 4) return error.InvalidLength;
    const length = words * 4;
    if (length > max_frame_bytes) return error.LengthLimit;
    if (input.len - header < length) return .need_more;
    const payload = input[header .. header + length];
    if (length == 4) {
        const code = std.mem.readInt(i32, payload[0..4], .little);
        if (code < 0) return .{ .transport_error = .{ .code = code, .consumed = header + length } };
    }
    return .{ .frame = .{ .payload = payload, .consumed = header + length } };
}

test "abridged short and long frame encoding, fragmentation and coalescing" {
    var out: [1030]u8 = undefined;
    var short_out: [5]u8 = undefined;
    const payload = [_]u8{ 1, 2, 3, 4 };
    const short = try encodeFrame(&payload, &short_out, default_max_frame_bytes);
    try std.testing.expectEqualSlices(u8, &.{ 1, 1, 2, 3, 4 }, short);
    for (0..short.len) |split| try std.testing.expectEqual(ParseResult.need_more, try parseFrame(short[0..split], default_max_frame_bytes));
    const parsed = try parseFrame(short, default_max_frame_bytes);
    try std.testing.expectEqualSlices(u8, &payload, parsed.frame.payload);
    try std.testing.expectEqual(short.len, parsed.frame.consumed);
    const long_payload = out[0..508];
    @memset(long_payload, 0x5a);
    const long = try encodeFrame(long_payload, out[508..], default_max_frame_bytes);
    try std.testing.expectEqual(@as(u8, 0x7f), long[0]);
    try std.testing.expectEqual(@as(u8, 127), long[1]);
    const long_result = try parseFrame(long, default_max_frame_bytes);
    try std.testing.expectEqual(@as(usize, 508), long_result.frame.payload.len);

    var boundary_payload: [1024]u8 = @splat(0x5a);
    var boundary_frame: [1028]u8 = undefined;
    const boundary = try encodeFrame(&boundary_payload, &boundary_frame, default_max_frame_bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0x7f, 0x00, 0x01, 0x00 }, boundary[0..4]);
    const boundary_result = try parseFrame(boundary, default_max_frame_bytes);
    try std.testing.expectEqualSlices(u8, &boundary_payload, boundary_result.frame.payload);

    var combined: [10]u8 = undefined;
    @memcpy(combined[0..short.len], short);
    @memcpy(combined[short.len..][0..short.len], short);
    const first = try parseFrame(&combined, default_max_frame_bytes);
    try std.testing.expectEqual(short.len, first.frame.consumed);
    try std.testing.expectEqual(short.len, combined.len - first.frame.consumed);
    const second = try parseFrame(combined[first.frame.consumed..], default_max_frame_bytes);
    try std.testing.expectEqual(short.len, second.frame.consumed);
}

test "abridged in-place headers match the disjoint encoder at the word boundary" {
    var buffer: [1028]u8 = @splat(0x55);
    var expected: [1028]u8 = undefined;
    for ([_]usize{ 4, 504, 508, 1024 }) |length| {
        const bytes = try encodeFrame(buffer[4..][0..length], &expected, length);
        const framed = try frameInPlace(buffer[0 .. 4 + length], length);
        try std.testing.expectEqualSlices(u8, bytes, framed);
        try std.testing.expect((try parseFrame(framed, length)).frame.payload.ptr == buffer[4..].ptr);
    }
    try std.testing.expectError(error.NoSpace, frameInPlace(buffer[0..3], 64));
    try std.testing.expectError(error.InvalidLength, frameInPlace(buffer[0..4], 64));
    try std.testing.expectError(error.InvalidLength, frameInPlace(buffer[0..7], 64));
    try std.testing.expectError(error.LengthLimit, frameInPlace(buffer[0..12], 4));
}

test "abridged rejects malformed lengths, quick ack, limit, and short output" {
    try std.testing.expectError(error.UnexpectedQuickAck, parseFrame(&.{0x80}, 100));
    try std.testing.expectError(error.InvalidLength, parseFrame(&.{0}, 100));
    try std.testing.expectError(error.InvalidLength, parseFrame(&.{ 0x7f, 1, 0, 0 }, 100));
    try std.testing.expectError(error.LengthLimit, parseFrame(&.{25}, 96));
    try std.testing.expectError(error.NoSpace, encodeFrame(&.{ 1, 2, 3, 4 }, &.{}, 4));
    var output: [4]u8 = undefined;
    try std.testing.expectError(error.InvalidLength, encodeFrame(&.{ 1, 2, 3 }, &output, 8));
    var out: [4]u8 = undefined;
    try std.testing.expectError(error.LengthLimit, encodeFrame(&.{ 1, 2, 3, 4 }, &out, 3));
    try std.testing.expectError(error.InvalidLength, parseFrame(&.{ 0x7f, 0, 0, 0 }, 100));
}

test "abridged negative four-byte transport errors are distinguished" {
    const error_frame = [_]u8{ 1, 0xfe, 0xff, 0xff, 0xff };
    const result = try parseFrame(&error_frame, 100);
    try std.testing.expectEqual(@as(i32, -2), result.transport_error.code);
    try std.testing.expectEqual(error_frame.len, result.transport_error.consumed);
}
