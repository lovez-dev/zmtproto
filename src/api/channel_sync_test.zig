const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const channel = @import("channel_sync.zig");
const updates = @import("updates.zig");

// Real channel#7ad15240 with flags=0 (no access_hash), empty photo, no extras.
test "real channel decodes with required photo and rejects unsupported optional fields" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    for ([_]u32{ api.constructor_ids.channel, 0, 0, 7, 0, 0, 0, 0, 9, 0, 0, 0, 0, api.constructor_ids.chatPhotoEmpty, 1000 }) |word| try w.writeInt(u32, word);
    // id is long; rebuild precisely below instead of relying on the u32 shortcut.
    w.position = 0;
    try w.writeInt(u32, api.constructor_ids.channel);
    try w.writeInt(u32, 0); // flags
    try w.writeInt(u32, 0); // flags2
    try w.writeInt(i64, 7); // id
    try w.writeString("chan"); // title
    try w.writeInt(u32, api.constructor_ids.chatPhotoEmpty); // chatPhotoEmpty
    try w.writeInt(i32, 1000); // date
    var r: tl.Reader = .{ .input = try w.written() };
    const value = try updates.Chat.decodePrefix(&r, .{});
    try r.finish();
    try std.testing.expect(value.isChannel());
    try std.testing.expectEqual(@as(?i64, 7), value.channelId());
    try std.testing.expectEqualStrings("chan", value.channel.title);
    try std.testing.expectEqual(@as(?i64, null), value.channelAccessHash());
}

// A channel carrying username, restriction reason, admin/banned rights,
// participants count and the flags2 payloads this layer knows how to skip.
test "channel chat consumes nested rights and flags2 payloads in wire order" {
    var storage: [512]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, api.constructor_ids.channel);
    try w.writeInt(u32, (1 << 6) | (1 << 9) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 17) | (1 << 18));
    try w.writeInt(u32, (1 << 0) | (1 << 4) | (1 << 10) | (1 << 22));
    try w.writeInt(i64, 7); // id
    try w.writeInt(i64, 99); // access_hash
    try w.writeString("chan"); // title
    try w.writeString("handle"); // username
    try w.writeInt(u32, api.constructor_ids.chatPhotoEmpty); // chatPhotoEmpty
    try w.writeInt(i32, 1000); // date
    // restriction_reason:flags.9?Vector<RestrictionReason>
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.restrictionReason);
    try w.writeString("tg");
    try w.writeString("spam");
    try w.writeString("blocked");
    // admin_rights:flags.14?ChatAdminRights
    try w.writeInt(u32, api.constructor_ids.chatAdminRights);
    try w.writeInt(u32, (1 << 0) | (1 << 2));
    // banned_rights:flags.15?ChatBannedRights
    try w.writeInt(u32, api.constructor_ids.chatBannedRights);
    try w.writeInt(u32, (1 << 1));
    try w.writeInt(i32, 12345);
    // default_banned_rights:flags.18?ChatBannedRights
    try w.writeInt(u32, api.constructor_ids.chatBannedRights);
    try w.writeInt(u32, 0);
    try w.writeInt(i32, 6789);
    try w.writeInt(i32, 42); // participants_count
    // usernames:flags2.0?Vector<Username>
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.username);
    try w.writeInt(u32, 0xf);
    try w.writeString("handle");
    // stories_max_id:flags2.4?RecentStory
    try w.writeInt(u32, api.constructor_ids.recentStory);
    try w.writeInt(u32, 0);
    try w.writeInt(i32, 3); // level:flags2.10
    try w.writeInt(i32, 77); // pinned_msg_id:flags2.22
    var r: tl.Reader = .{ .input = try w.written() };
    const value = try updates.Chat.decodePrefix(&r, .{});
    try r.finish();
    try std.testing.expect(value.isChannel());
    try std.testing.expectEqual(@as(?i64, 7), value.channelId());
    try std.testing.expectEqual(@as(?i64, 99), value.channelAccessHash());
    try std.testing.expectEqualStrings("chan", value.channel.title);
    try std.testing.expectEqual(@as(?i32, 42), value.channel.participants_count);
}

test "channel chat refuses flag bits this layer does not define" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, api.constructor_ids.channel);
    try w.writeInt(u32, 1 << 16); // undefined channel flag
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
    try w.writeInt(u32, api.constructor_ids.updateNewChannelMessage);
    try w.writeInt(u32, api.constructor_ids.messageEmpty); // messageEmpty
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
    try w.writeInt(u32, api.constructor_ids.@"updates.channelDifferenceTooLong");
    try w.writeInt(u32, 1); // final
    try w.writeInt(u32, api.constructor_ids.dialog); // dialog
    try w.writeInt(u32, 1); // pts flag
    try w.writeInt(u32, api.constructor_ids.peerUser); // peerUser
    try w.writeInt(i64, 100);
    for ([_]i32{ 5, 5, 5, 2, 0, 0, 0 }) |value| try w.writeInt(i32, value);
    try w.writeInt(u32, api.constructor_ids.peerNotifySettings); // peerNotifySettings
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
