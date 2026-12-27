//! Run `zig build test -Dcore-only=true` in this directory to use the offline codecs.
const std = @import("std");
const zmt = @import("zmtproto");
const testing = std.testing;
const GetHistory = zmt.api.full.MessagesGetHistory;

test "encode a Saved Messages history request into caller storage" {
    const request: GetHistory = .{
        .peer = .{ .inputPeerSelf = .{} },
        .offset_id = 120,
        .offset_date = 0,
        .add_offset = 0,
        .limit = 10,
        .max_id = 0,
        .min_id = 0,
        .hash = 0x123456789,
    };
    var buffer: [64]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &buffer };
    try request.encode(&writer);

    const body = try writer.written();
    try testing.expectEqualSlices(u8, &.{ 0xc5, 0xe6, 0x23, 0x44 }, body[0..4]);
    try testing.expectEqualDeep(request, try GetHistory.decode(body, .{}));
}

test "decode a cached history result and reject a truncated count" {
    // messages.messagesNotModified#74535f21 count:int
    const reply = [_]u8{ 0x21, 0x5f, 0x53, 0x74, 42, 0, 0, 0 };
    const result = try GetHistory.Result.decode(&reply, .{});

    try testing.expect(result == .messagesNotModified);
    try testing.expectEqual(@as(i32, 42), result.messagesNotModified.count);
    try testing.expectError(error.EndOfInput, GetHistory.Result.decode(reply[0..7], .{}));
}
