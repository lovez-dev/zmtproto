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
    try w.writeInt(u32, (1 << 0) | (1 << 4) | (1 << 10) | (1 << 22) | (1 << 23));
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
    try std.testing.expect(value.channel.flags2 & (1 << 23) != 0);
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
    try w.writeInt(u32, 5); // final and topics
    try w.writeVectorHeader(1);
    try w.writeInt(u32, 0x023f109b); // forumTopicDeleted
    try w.writeInt(i32, 42);
    try w.writeInt(u32, api.constructor_ids.dialog); // dialog
    try w.writeInt(u32, 3); // pts and draft flags
    try w.writeInt(u32, api.constructor_ids.peerUser); // peerUser
    try w.writeInt(i64, 100);
    for ([_]i32{ 5, 5, 5, 2, 0, 0, 0 }) |value| try w.writeInt(i32, value);
    try w.writeInt(u32, api.constructor_ids.peerNotifySettings); // peerNotifySettings
    try w.writeInt(u32, 0); // no optional fields
    try w.writeInt(i32, 77); // dialog.pts
    try w.writeInt(u32, 0x22c44bc8); // draftMessageEmpty
    try w.writeInt(u32, 2); // ai_style
    try w.writeInt(u32, 0xa82101f0); // inputAiComposeStyle
    try w.writeInt(u32, 12); // emojify and proofread
    for (0..3) |_| try w.writeVectorHeader(0);
    const body = try w.written();
    const value = try channel.Difference.decode(body, .{});
    try std.testing.expect(value.too_long.final);
    var topics = value.too_long.topics.?.iterator();
    try std.testing.expectEqual(@as(i32, 42), (try topics.next()).?.forumTopicDeleted.id);
    try std.testing.expectEqual(@intFromPtr(&body[16]), @intFromPtr(value.too_long.topics.?.bytes.ptr));
    try std.testing.expectEqual(@as(i32, 77), value.too_long.dialog.pts.?);
    try std.testing.expectEqual(@as(i32, 5), value.too_long.dialog.top_message);
    try std.testing.expectEqual(@as(u32, 0), value.too_long.messages.count);
    for (0..body.len) |end| {
        var reader: tl.Reader = .{ .input = body[0..end] };
        try std.testing.expectError(error.EndOfInput, channel.Difference.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    std.mem.writeInt(u32, storage[16..20], 0, .little);
    var reader: tl.Reader = .{ .input = body };
    try std.testing.expectError(
        error.UnexpectedConstructor,
        channel.Difference.decodePrefix(&reader, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 234 channel difference topics align timeout messages and tail and reject malformed topics atomically" {
    var storage: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    for ([_]u32{ 0xd29de13d, 7, 17, 60, 0x1cb5c415, 1, 0x023f109b, 42 }) |word| {
        try writer.writeInt(u32, word);
    }
    for (0..4) |_| {
        try writer.writeVectorHeader(0);
    }
    const end = writer.position;
    try writer.writeInt(u32, 0xaabbccdd);
    var reader: tl.Reader = .{ .input = try writer.written() };
    const page = (try channel.Difference.decodePrefix(&reader, .{})).complete;
    try std.testing.expect(page.final);
    try std.testing.expectEqual(@as(i32, 17), page.pts);
    try std.testing.expectEqual(@as(?i32, 60), page.timeout);
    try std.testing.expectEqual(@as(u32, 0), page.other_updates.count);
    var topics = page.topics.?.iterator();
    try std.testing.expectEqual(@as(i32, 42), (try topics.next()).?.forumTopicDeleted.id);
    try std.testing.expect((try topics.next()) == null);
    try std.testing.expectEqual(@intFromPtr(&storage[24]), @intFromPtr(page.topics.?.bytes.ptr));
    try std.testing.expectEqual(end, reader.position);
    try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
    try reader.finish();
    for (0..end) |length| {
        reader = .{ .input = storage[0..length] };
        try std.testing.expectError(error.EndOfInput, channel.Difference.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    reader = .{ .input = storage[0..end] };
    try std.testing.expectError(
        error.LengthLimit,
        channel.Difference.decodePrefix(&reader, .{ .max_vector_items = 0 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    std.mem.writeInt(u32, storage[24..28], 0, .little);
    try std.testing.expectError(
        error.UnexpectedConstructor,
        channel.Difference.decodePrefix(&reader, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    std.mem.writeInt(u32, storage[4..8], 8, .little);
    try std.testing.expectError(error.UnknownFlags, channel.Difference.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 238 channel too-long message snapshot and paired fields decode independently" {
    for ([_]u32{ 0, 1, 2, 3, 4, 5, 6, 7 }) |flags| {
        var storage: [48]u8 = undefined;
        var writer: tl.Writer = .{ .output = &storage };
        try writer.writeInt(u32, 0x97926e24);
        try writer.writeInt(u32, flags);
        try writer.writeInt(i64, 99);
        if (flags & 1 != 0) {
            try writer.writeInt(i32, 17);
        }
        if (flags & 2 != 0) {
            try writer.writeInt(i32, 42);
            try writer.writeInt(i32, 1000);
        }
        if (flags & 4 != 0) {
            try writer.writeInt(u32, 0x90a6ca84); // messageEmpty
            try writer.writeInt(u32, 0);
            try writer.writeInt(i32, 42);
        }
        const end = writer.position;
        try writer.writeInt(u32, 0xaabbccdd);
        var reader: tl.Reader = .{ .input = try writer.written() };
        const decoded = try updates.Update.decodePrefix(&reader, .{});
        const value = decoded.channel_too_long;
        try std.testing.expectEqual(@as(i64, 99), value.channel_id);
        try std.testing.expectEqual(@as(?i32, if (flags & 1 != 0) 17 else null), value.pts);
        try std.testing.expectEqual(@as(?i32, if (flags & 2 != 0) 42 else null), value.last_msg_id);
        try std.testing.expectEqual(@as(?i32, if (flags & 2 != 0) 1000 else null), value.last_msg_date);
        if (flags & 4 != 0) {
            try std.testing.expectEqual(@as(i32, 42), value.last_message.?.empty.id);
        } else {
            try std.testing.expect(value.last_message == null);
        }
        try std.testing.expect((try decoded.cursor()) == .none);
        try std.testing.expectEqual(end, reader.position);
        try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
        for (0..end) |length| {
            reader = .{ .input = storage[0..length] };
            try std.testing.expectError(error.EndOfInput, updates.Update.decodePrefix(&reader, .{}));
            try std.testing.expectEqual(@as(usize, 0), reader.position);
        }
        std.mem.writeInt(u32, storage[4..8], 8, .little);
        reader = .{ .input = storage[0..end] };
        try std.testing.expectError(error.UnknownFlags, updates.Update.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
}
