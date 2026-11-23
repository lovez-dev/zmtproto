const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const updates = @import("updates.zig");

test "full and combined updates expose text, reply, forward, users and stable send IDs" {
    for ([_][]const u8{ &full, &combined }) |body| {
        const decoded = try updates.Updates.decode(body, .{});
        const container = switch (decoded) {
            .updates, .combined => |value| value,
            else => return error.WrongContainer,
        };
        try std.testing.expectEqual(@as(i32, 7), container.seq);
        try std.testing.expectEqual(@as(i32, 1000), container.date);
        try std.testing.expectEqual(@as(?i32, if (decoded == .combined) 6 else null), container.seq_start);
        var it = container.updates.iterator();
        const first = (try it.next()).?.new_message;
        const message = first.message.text;
        try std.testing.expectEqual(@as(i32, 42), message.id);
        try std.testing.expectEqual(@as(i64, 100), message.from_id.?.user);
        try std.testing.expectEqual(@as(i64, 200), message.peer_id.user);
        try std.testing.expectEqualStrings("hello", message.message);
        try std.testing.expectEqual(@as(i32, 10), first.pts);
        try std.testing.expectEqual(@as(i32, 1), first.pts_count);
        try std.testing.expectEqual(@as(i64, 300), message.fwd_from.?.from_id.?.user);
        try std.testing.expectEqual(@as(?i32, 41), message.reply_to.?.message.message_id);
        try std.testing.expectEqual(@as(?i64, 77), message.effect);
        var entities = message.entities.?.iterator();
        try std.testing.expectEqual(@as(i32, 5), (try entities.next()).?.message_entity_bold.length);
        const sent = (try it.next()).?.message_id;
        try std.testing.expectEqual(@as(i64, 0x0102030405060708), sent.random_id);
        try std.testing.expectEqual(@as(i32, 42), sent.id);
        try std.testing.expect((try it.next()) == null);
        var users = container.users.iterator();
        try std.testing.expectEqual(@as(i64, 100), (try users.next()).?.user_empty.id);
        try std.testing.expectEqual(@as(u32, 0), container.chats.count);
        const start = @intFromPtr(body.ptr);
        try std.testing.expect(@intFromPtr(message.message.ptr) >= start and @intFromPtr(message.message.ptr) + message.message.len <= start + body.len);
    }
    const chat = (try updates.Updates.decode(&short_chat, .{})).short_chat_message;
    try std.testing.expectEqual(@as(i64, 100), chat.user_id);
    try std.testing.expectEqual(@as(?i64, 200), chat.chat_id);
    try std.testing.expectEqualStrings("hi", chat.message);
}

test "update containers reject truncation, unknown fields and oversized vectors atomically" {
    for ([_][]const u8{ &full, &combined, &short_chat }) |body| {
        for (0..body.len) |end| {
            var reader: tl.Reader = .{ .input = body[0..end] };
            try std.testing.expectError(error.EndOfInput, updates.Updates.decodePrefix(&reader, .{}));
            try std.testing.expectEqual(@as(usize, 0), reader.position);
        }
    }
    try std.testing.expectError(error.LengthLimit, updates.Updates.decode(&full, .{ .max_vector_items = 1 }));
    try std.testing.expectError(error.LengthLimit, updates.Updates.decode(&full, .{ .max_string_bytes = 4 }));
    var unknown = full;
    unknown[21] |= 0x10; // Undefined Message flag 12, not an optional field we can skip.
    try std.testing.expectError(error.UnknownFlags, updates.Updates.decode(&unknown, .{}));
    unknown = full;
    unknown[24] |= 8; // FactCheck family is outside this subset.
    try std.testing.expectError(error.UnknownFlags, updates.Updates.decode(&unknown, .{}));
    unknown = full;
    unknown[12] ^= 1; // Unknown Update constructor inside the first vector.
    try std.testing.expectError(error.UnexpectedConstructor, updates.Updates.decode(&unknown, .{}));
    var trailing: [full.len + 4]u8 = @splat(0);
    @memcpy(trailing[0..full.len], &full);
    try std.testing.expectError(error.TrailingData, updates.Updates.decode(&trailing, .{}));
}

test "short updates cover status, typing, reads, deletes, edits and message mappings" {
    var storage: [128]u8 = undefined;
    for ([_]u32{ api.constructor_ids.updateUserTyping, api.constructor_ids.updateUserStatus, api.constructor_ids.updateDeleteMessages, api.constructor_ids.updateReadHistoryInbox, api.constructor_ids.updateReadHistoryOutbox, api.constructor_ids.updateReadMessagesContents, api.constructor_ids.updateEditMessage, api.constructor_ids.updateMessageID }) |tag| {
        var w: tl.Writer = .{ .output = &storage };
        try w.writeInt(u32, api.constructor_ids.updateShort);
        try w.writeInt(u32, tag);
        switch (tag) {
            api.constructor_ids.updateUserTyping => {
                try w.writeInt(u32, 1);
                try w.writeInt(i64, 100);
                try w.writeInt(i32, 5);
                try w.writeInt(u32, api.constructor_ids.sendMessageTypingAction);
            },
            api.constructor_ids.updateUserStatus => {
                try w.writeInt(i64, 100);
                try w.writeInt(u32, api.constructor_ids.userStatusEmpty);
            }, // userStatusEmpty
            api.constructor_ids.updateDeleteMessages, api.constructor_ids.updateReadMessagesContents => {
                if (tag == api.constructor_ids.updateReadMessagesContents) try w.writeInt(u32, 1);
                try w.writeVectorHeader(1);
                try w.writeInt(i32, 42);
                try w.writeInt(i32, 10);
                try w.writeInt(i32, 1);
                if (tag == api.constructor_ids.updateReadMessagesContents) try w.writeInt(i32, 1000);
            },
            api.constructor_ids.updateReadHistoryInbox, api.constructor_ids.updateReadHistoryOutbox => {
                if (tag == api.constructor_ids.updateReadHistoryInbox) {
                    try w.writeInt(u32, 3);
                    try w.writeInt(i32, 1);
                }
                try w.writeInt(u32, api.constructor_ids.peerUser);
                try w.writeInt(i64, 100);
                if (tag == api.constructor_ids.updateReadHistoryInbox) try w.writeInt(i32, 5);
                try w.writeInt(i32, 42);
                if (tag == api.constructor_ids.updateReadHistoryInbox) try w.writeInt(i32, 2);
                try w.writeInt(i32, 10);
                try w.writeInt(i32, 1);
            },
            api.constructor_ids.updateEditMessage => {
                try w.writeInt(u32, api.constructor_ids.messageEmpty);
                try w.writeInt(u32, 0);
                try w.writeInt(i32, 42);
                try w.writeInt(i32, 10);
                try w.writeInt(i32, 1);
            },
            api.constructor_ids.updateMessageID => {
                try w.writeInt(i32, 42);
                try w.writeInt(i64, 77);
            },
            else => unreachable,
        }
        try w.writeInt(i32, 1000);
        const decoded = (try updates.Updates.decode(try w.written(), .{})).short;
        try std.testing.expectEqual(@as(i32, 1000), decoded.date);
        switch (decoded.update) {
            .user_typing => |value| {
                try std.testing.expectEqual(@as(i64, 100), value.user_id);
                try std.testing.expect(value.action == .typing);
            },
            .user_status => |value| try std.testing.expect(value.status == .user_status_empty),
            .delete_messages => |value| {
                var it = value.messages.iterator();
                try std.testing.expectEqual(@as(i32, 42), (try it.next()).?);
            },
            .read_history_inbox => |value| try std.testing.expectEqual(@as(?i32, 1), value.folder_id),
            .read_history_outbox => |value| try std.testing.expectEqual(@as(i32, 42), value.max_id),
            .read_messages_contents => |value| try std.testing.expectEqual(@as(?i32, 1000), value.date),
            .edit_message => |value| try std.testing.expectEqual(@as(i32, 42), value.message.empty.id),
            .message_id => |value| try std.testing.expectEqual(@as(i64, 77), value.random_id),
            else => return error.WrongUpdate,
        }
    }
}

test "chat subset validates optional fields and refuses full chat objects explicitly" {
    const bytes = [_]u8{ 0xd5, 0x93, 0xd4, 0x17, 0x20, 0x01, 0x01, 0, 4, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 2, 'h', 'i', 0, 9, 0, 0, 0 };
    var reader: tl.Reader = .{ .input = &bytes };
    const value = (try updates.Chat.decodePrefix(&reader, .{})).channel_forbidden;
    try reader.finish();
    try std.testing.expectEqual(@as(i64, 4), value.id);
    try std.testing.expectEqual(@as(?i32, 9), value.until_date);
    try std.testing.expectEqualStrings("hi", value.title);
    reader = .{ .input = &.{ 0x56, 0xf2, 0xcb, 0x41 } };
    try std.testing.expectError(error.UnexpectedConstructor, updates.Chat.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

// Independent TL fixtures serialized with Python struct, using the pinned schema.
const full = [_]u8{
    0x40, 0x42, 0xae, 0x74, 0x15, 0xc4, 0xb5, 0x1c, 0x02, 0x00, 0x00, 0x00, 0xfd, 0x0a, 0x2b, 0x1f,
    0xd3, 0xb9, 0x00, 0x76, 0x8c, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00,
    0x22, 0x17, 0x51, 0x59, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x17, 0x51, 0x59,
    0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbb, 0xf4, 0x4d, 0x4e, 0x01, 0x00, 0x00, 0x00,
    0x22, 0x17, 0x51, 0x59, 0x2c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0x03, 0x00, 0x00,
    0x75, 0xab, 0xb5, 0xdd, 0x10, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00,
    0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x00, 0x00, 0x15, 0xc4, 0xb5, 0x1c, 0x01, 0x00, 0x00, 0x00,
    0xc9, 0x0b, 0x61, 0xbd, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd6, 0xbf, 0x90, 0x4e,
    0x2a, 0x00, 0x00, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x15, 0xc4, 0xb5, 0x1c,
    0x01, 0x00, 0x00, 0x00, 0x7a, 0x4b, 0xbc, 0xd3, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x15, 0xc4, 0xb5, 0x1c, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
};

const combined = [_]u8{
    0xc3, 0x04, 0x5b, 0x72, 0x15, 0xc4, 0xb5, 0x1c, 0x02, 0x00, 0x00, 0x00, 0xfd, 0x0a, 0x2b, 0x1f,
    0xd3, 0xb9, 0x00, 0x76, 0x8c, 0x01, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00,
    0x22, 0x17, 0x51, 0x59, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x17, 0x51, 0x59,
    0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbb, 0xf4, 0x4d, 0x4e, 0x01, 0x00, 0x00, 0x00,
    0x22, 0x17, 0x51, 0x59, 0x2c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0x03, 0x00, 0x00,
    0x75, 0xab, 0xb5, 0xdd, 0x10, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00,
    0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x00, 0x00, 0x15, 0xc4, 0xb5, 0x1c, 0x01, 0x00, 0x00, 0x00,
    0xc9, 0x0b, 0x61, 0xbd, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x4d, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd6, 0xbf, 0x90, 0x4e,
    0x2a, 0x00, 0x00, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x15, 0xc4, 0xb5, 0x1c,
    0x01, 0x00, 0x00, 0x00, 0x7a, 0x4b, 0xbc, 0xd3, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x15, 0xc4, 0xb5, 0x1c, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
    0x07, 0x00, 0x00, 0x00,
};

// Independent layer-232 words: messageService with messageActionSetMessagesTTL.
test "TTL service message decodes without requiring text or allocating" {
    var storage: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    for ([_]u32{ api.constructor_ids.messageService, 0, 42, api.constructor_ids.peerUser, 100, 0, 1000, api.constructor_ids.messageActionSetMessagesTTL, 0, 0 }) |word| try writer.writeInt(u32, word);
    var reader: tl.Reader = .{ .input = try writer.written() };
    const value = try updates.Message.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expectEqualStrings("service", @tagName(value));
    try std.testing.expectEqual(@as(i32, 0), value.service.action.set_messages_ttl.period);
    try std.testing.expectEqual(@as(?i64, null), value.service.action.set_messages_ttl.auto_setting_from);
    try std.testing.expectEqual(@as(?i32, null), value.service.ttl_period);
}

// messageService with messageActionChannelCreate#95d2ac92, the first service
// message every channel history carries.
test "channel create service message decodes its title" {
    var storage: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    for ([_]u32{ api.constructor_ids.messageService, 0, 7, api.constructor_ids.peerChannel, 0xe7458491, 0, 0x6b0319b1 }) |word| try writer.writeInt(u32, word);
    try writer.writeInt(u32, api.constructor_ids.messageActionChannelCreate);
    try writer.writeString("sample");
    var reader: tl.Reader = .{ .input = try writer.written() };
    const value = (try updates.Message.decodePrefix(&reader, .{})).service;
    try reader.finish();
    try std.testing.expectEqualStrings("channel_create", @tagName(value.action));
    try std.testing.expectEqualStrings("sample", value.action.channel_create.title);
}

test "TTL service fields preserve alignment, borrowed replies and atomic failure boundaries" {
    var storage: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    // Full messageService shell except unsupported reactions; exact pinned field order.
    const flags = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 13) | (1 << 14) | (1 << 19) | (1 << 25) | (1 << 28);
    for ([_]u32{ api.constructor_ids.messageService, flags, 42, api.constructor_ids.peerUser, 100, 0, api.constructor_ids.peerUser, 200, 0, api.constructor_ids.peerUser, 300, 0, api.constructor_ids.messageReplyHeader, 1 << 6 }) |word| try writer.writeInt(u32, word);
    try writer.writeString("ttl");
    for ([_]u32{ 1000, api.constructor_ids.messageActionSetMessagesTTL, 1, 86400, 100, 1, 60 }) |word| try writer.writeInt(u32, word);
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const value = (try updates.Message.decodePrefix(&reader, .{})).service;
    try reader.finish();
    try std.testing.expectEqual(@as(u32, flags), value.flags);
    try std.testing.expectEqual(@as(i32, 42), value.id);
    try std.testing.expectEqual(@as(i64, 100), value.from_id.?.user);
    try std.testing.expectEqual(@as(i64, 200), value.peer_id.user);
    try std.testing.expectEqual(@as(i64, 300), value.saved_peer_id.?.user);
    try std.testing.expectEqual(@as(i32, 1000), value.date);
    try std.testing.expectEqual(@as(i32, 86400), value.action.set_messages_ttl.period);
    try std.testing.expectEqual(@as(?i64, 0x100000064), value.action.set_messages_ttl.auto_setting_from);
    try std.testing.expectEqual(@as(?i32, 60), value.ttl_period);
    const quote = value.reply_to.?.message.quote_text.?;
    try std.testing.expectEqualStrings("ttl", quote);
    try std.testing.expectEqual(@intFromPtr(body.ptr) + 57, @intFromPtr(quote.ptr));
    for (0..body.len) |end| {
        reader = .{ .input = body[0..end] };
        try std.testing.expectError(error.EndOfInput, updates.Message.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    reader = .{ .input = body };
    try std.testing.expectError(error.LengthLimit, updates.Message.decodePrefix(&reader, .{ .max_string_bytes = 2 }));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    for ([_]struct { offset: usize, bit: u8, err: anyerror }{
        .{ .offset = 4, .bit = 1, .err = error.UnknownFlags },
        .{ .offset = 6, .bit = 0x10, .err = error.UnknownFlags }, // Reactions are unsupported.
        .{ .offset = 12, .bit = 1, .err = error.UnexpectedConstructor },
        .{ .offset = 64, .bit = 1, .err = error.UnexpectedConstructor },
        .{ .offset = 68, .bit = 2, .err = error.UnknownFlags },
    }) |case| {
        var bad = storage;
        bad[case.offset] ^= case.bit;
        reader = .{ .input = bad[0..body.len] };
        try std.testing.expectError(case.err, updates.Message.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
}

const short_chat = [_]u8{
    0xa5, 0xee, 0x6d, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x68, 0x69, 0x00,
    0x0a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00,
};
