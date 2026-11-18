const std = @import("std");
const MessageId = @import("message_id.zig").MessageId;

pub const Error = error{
    NoSpace,
    Truncated,
    InvalidAuthKeyId,
    InvalidBodyLength,
    UnalignedBody,
    TrailingData,
};

pub const View = struct {
    message_id: MessageId,
    body: []const u8,
};

/// Encodes an unencrypted MTProto envelope. Body and output must be disjoint.
pub fn encode(view: View, output: []u8) Error![]const u8 {
    if (view.body.len == 0 or view.body.len % 4 != 0) return error.UnalignedBody;
    if (view.body.len > std.math.maxInt(i32)) return error.InvalidBodyLength;
    if (output.len < 20 or view.body.len > output.len - 20) return error.NoSpace;
    std.mem.writeInt(u64, output[0..8], 0, .little);
    std.mem.writeInt(u64, output[8..16], view.message_id.value, .little);
    std.mem.writeInt(i32, output[16..20], @intCast(view.body.len), .little);
    @memcpy(output[20..][0..view.body.len], view.body);
    return output[0 .. 20 + view.body.len];
}

/// Parses an exact unencrypted envelope; the returned body borrows input.
pub fn parse(input: []const u8, max_body_bytes: usize) Error!View {
    if (input.len < 20) return error.Truncated;
    if (std.mem.readInt(u64, input[0..8], .little) != 0) return error.InvalidAuthKeyId;
    const signed_len = std.mem.readInt(i32, input[16..20], .little);
    if (signed_len <= 0) return error.InvalidBodyLength;
    const body_len: usize = @intCast(signed_len);
    if (body_len % 4 != 0) return error.UnalignedBody;
    if (body_len > max_body_bytes) return error.InvalidBodyLength;
    if (body_len > input.len - 20) return error.Truncated;
    if (body_len < input.len - 20) return error.TrailingData;
    return .{
        .message_id = .{ .value = std.mem.readInt(u64, input[8..16], .little) },
        .body = input[20..],
    };
}

test "plain envelope has exact wire offsets and borrows TL body" {
    const body = [_]u8{ 0xf1, 0x8e, 0x7e, 0xbe, 0x99, 0xaa, 0xbb, 0xcc };
    var output: [28]u8 = undefined;
    const wire = try encode(.{ .message_id = .{ .value = 0x0102030405060708 }, .body = &body }, &output);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0 }, wire[0..8]);
    try std.testing.expectEqualSlices(u8, &.{ 8, 7, 6, 5, 4, 3, 2, 1 }, wire[8..16]);
    try std.testing.expectEqualSlices(u8, &.{ 8, 0, 0, 0 }, wire[16..20]);
    const view = try parse(wire, 1024);
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), view.message_id.value);
    try std.testing.expectEqualSlices(u8, &body, view.body);
}

test "probe server boundary checks plain envelope message-id parity" {
    const body = [_]u8{ 1, 2, 3, 4 };
    var output: [24]u8 = undefined;
    const even = try encode(.{ .message_id = .{ .value = 4 }, .body = &body }, &output);
    const even_view = try parse(even, 100);
    try std.testing.expectError(error.InvalidParity, @import("message_id.zig").validateParity(even_view.message_id, .server));

    const odd = try encode(.{ .message_id = .{ .value = 5 }, .body = &body }, &output);
    const odd_view = try parse(odd, 100);
    try @import("message_id.zig").validateParity(odd_view.message_id, .server);
}

test "plain envelope rejects invalid identifiers and lengths" {
    const body = [_]u8{ 1, 2, 3, 4 };
    var output: [24]u8 = undefined;
    const wire = try encode(.{ .message_id = .{ .value = 4 }, .body = &body }, &output);
    try std.testing.expectError(error.Truncated, parse(wire[0..19], 100));
    var wrong_id: [24]u8 = undefined;
    @memcpy(&wrong_id, wire);
    wrong_id[0] = 1;
    try std.testing.expectError(error.InvalidAuthKeyId, parse(&wrong_id, 100));
    var trailing: [25]u8 = undefined;
    @memcpy(trailing[0..24], wire);
    trailing[24] = 0;
    try std.testing.expectError(error.TrailingData, parse(&trailing, 100));
    try std.testing.expectError(error.NoSpace, encode(.{ .message_id = .{ .value = 4 }, .body = &body }, &.{}));
}
