const std = @import("std");
const tl = @import("../tl/root.zig");
const channel = @import("channel_sync.zig");
const updates = @import("updates.zig");

// Real channel#7ad15240 with flags=0 (no access_hash), empty photo, no extras.
test "real channel decodes with required photo and rejects unsupported optional fields" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    for ([_]u32{ 0x7ad15240, 0, 0, 7, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0x37c1011c, 1000 }) |word| try w.writeInt(u32, word);
    // id is long; rebuild precisely below instead of relying on the u32 shortcut.
    w.position = 0;
    try w.writeInt(u32, 0x7ad15240);
    try w.writeInt(u32, 0); // flags
    try w.writeInt(u32, 0); // flags2
    try w.writeInt(i64, 7); // id
    try w.writeString("chan"); // title
    try w.writeInt(u32, 0x37c1011c); // chatPhotoEmpty
    try w.writeInt(i32, 1000); // date
    var r: tl.Reader = .{ .input = try w.written() };
    const value = try updates.Chat.decodePrefix(&r, .{});
    try r.finish();
    try std.testing.expect(value.isChannel());
    try std.testing.expectEqual(@as(?i64, 7), value.channelId());
    try std.testing.expectEqualStrings("chan", value.channel.title);
    try std.testing.expectEqual(@as(?i64, null), value.channelAccessHash());
}

test "channel chat refuses admin rights and access hash flags stays fail-closed" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, 0x7ad15240);
    try w.writeInt(u32, 1 << 14); // admin_rights, outside this subset
    try w.writeInt(u32, 0);
    const body = try w.written();
    var r: tl.Reader = .{ .input = body };
    try std.testing.expectError(error.UnknownFlags, updates.Chat.decodePrefix(&r, .{}));
    try std.testing.expectEqual(@as(usize, 0), r.position);
}

test "channel messages and delete updates decode into the shared update union" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    // updateNewChannelMessage#62ba04d9 with a messageEmpty payload.
    try w.writeInt(u32, 0x62ba04d9);
    try w.writeInt(u32, 0x90a6ca84); // messageEmpty
    try w.writeInt(u32, 0); // flags
    try w.writeInt(i32, 42); // id
    try w.writeInt(i32, 12); // pts
    try w.writeInt(i32, 1); // pts_count
    var r: tl.Reader = .{ .input = try w.written() };
    const update = try updates.Update.decodePrefix(&r, .{});
    try r.finish();
    try std.testing.expectEqual(@as(i32, 42), update.new_channel_message.message.empty.id);
    try std.testing.expectEqual(@as(i32, 12), update.new_channel_message.pts);
}

test "channel difference too-long requires a decodable dialog and stays bounded" {
    var storage: [512]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, 0xa4bcc6fe);
    try w.writeInt(u32, 1); // final
    try w.writeInt(u32, 0xfc89f7f3); // dialog
    try w.writeInt(u32, 1); // pts flag
    try w.writeInt(u32, 0x59511722); // peerUser
    try w.writeInt(i64, 100);
    for ([_]i32{ 5, 5, 5, 2, 0, 0, 0 }) |value| try w.writeInt(i32, value);
    try w.writeInt(u32, 0x99622c0c); // peerNotifySettings
    try w.writeInt(u32, 0); // no optional fields
    try w.writeInt(i32, 77); // dialog.pts
    for (0..3) |_| try w.writeVectorHeader(0);
    const body = try w.written();
    const value = try channel.Difference.decode(body, .{});
    try std.testing.expect(value.too_long.final);
    try std.testing.expectEqual(@as(i32, 77), value.too_long.dialog.pts.?);
    try std.testing.expectEqual(@as(i32, 5), value.too_long.dialog.top_message);
    try std.testing.expectEqual(@as(u32, 0), value.too_long.messages.count);
    for (0..body.len) |end| try std.testing.expectError(error.EndOfInput, channel.Difference.decode(body[0..end], .{}));
}
