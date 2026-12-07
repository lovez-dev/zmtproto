const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const updates = @import("updates.zig");

test {
    _ = @import("updates_extra_test.zig");
}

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
        try std.testing.expectEqual(@as(i32, 5), (try entities.next()).?.messageEntityBold.length);
        const sent = (try it.next()).?.message_id;
        try std.testing.expectEqual(@as(i64, 0x0102030405060708), sent.random_id);
        try std.testing.expectEqual(@as(i32, 42), sent.id);
        try std.testing.expect((try it.next()) == null);
        var users = container.users.iterator();
        try std.testing.expectEqual(@as(i64, 100), (try users.next()).?.userEmpty.id);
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
    unknown[25] |= 0x40; // Undefined flags2 bit 14.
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
            .user_status => |value| try std.testing.expect(value.status == .userStatusEmpty),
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

test "chat placeholders validate optional fields and reject unknown constructors atomically" {
    const bytes = [_]u8{ 0xd5, 0x93, 0xd4, 0x17, 0x20, 0x01, 0x01, 0, 4, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 2, 'h', 'i', 0, 9, 0, 0, 0 };
    var reader: tl.Reader = .{ .input = &bytes };
    const value = (try updates.Chat.decodePrefix(&reader, .{})).channel_forbidden;
    try reader.finish();
    try std.testing.expectEqual(@as(i64, 4), value.id);
    try std.testing.expectEqual(@as(?i32, 9), value.until_date);
    try std.testing.expectEqualStrings("hi", value.title);
    reader = .{ .input = &.{ 0x57, 0xf2, 0xcb, 0x41 } };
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
    // Full messageService shell without optional reactions; exact pinned field order.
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
        .{ .offset = 6, .bit = 0x20, .err = error.UnknownFlags },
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

// Independent layer-232 fixtures use primitive TL writes, never generated encoders.
const MediaKind = enum {
    absent,
    empty,
    photo,
    document,
    webpage,
    geo,
    contact,
    venue,
    live,
    poll,
    dice,
    unsupported,
};
const MediaWire = struct {
    storage: [2048]u8 = @splat(0),
    end: usize = 0,
    media: usize = 0,
    child: usize = 0,
    child_flags: usize = 0,
    vector: usize = 0,
    nested: usize = 0,
    blob: usize = 0,
    markup: usize = 0,
    row: usize = 0,
    button: usize = 0,
    replies: usize = 0,
    reactions: usize = 0,
    reaction: usize = 0,
};

fn wireWords(writer: *tl.Writer, words: []const u32) !void {
    for (words) |word| try writer.writeInt(u32, word);
}

fn wirePhoto(writer: *tl.Writer, fixture: *MediaWire) !void {
    try wireWords(writer, &.{ 0xfb197a65, 0, 101, 0, 202, 0 });
    fixture.blob = writer.position;
    try writer.writeBytes("reference-12");
    try writer.writeInt(i32, 900);
    fixture.vector = writer.position;
    try writer.writeVectorHeader(2);
    fixture.nested = writer.position;
    try writer.writeInt(u32, 0x021e1ad6); // photoCachedSize
    try writer.writeString("s");
    try wireWords(writer, &.{ 40, 30 });
    try writer.writeBytes("thumb-data");
    try writer.writeInt(u32, 0x75c78e60); // photoSize
    try writer.writeString("large-preview");
    try wireWords(writer, &.{ 640, 480, 9000, 2 }); // Includes Photo.dc_id.
}

fn wireMedia(writer: *tl.Writer, fixture: *MediaWire, kind: MediaKind) !void {
    fixture.media = writer.position;
    switch (kind) {
        .geo, .live => {
            try writer.writeInt(u32, if (kind == .geo) 0x56e0d474 else 0xb940c666);
            if (kind == .live) try writer.writeInt(u32, 3);
            try wireWords(writer, &.{ 0xb2a2f663, 1 });
            try writer.writeInt(u64, @bitCast(@as(f64, 12.5)));
            try writer.writeInt(u64, @bitCast(@as(f64, -3.25)));
            try wireWords(writer, &.{ 606, 0, 40 });
            if (kind == .live) try wireWords(writer, &.{ 90, 60, 500 });
        },
        .contact => {
            try writer.writeInt(u32, 0x70322949);
            for ([_][]const u8{ "+123456", "First", "Last", "vcard" }) |value| {
                try writer.writeString(value);
            }
            try wireWords(writer, &.{ 303, 0 });
        },
        .venue => {
            try wireWords(writer, &.{ 0x2ec0533f, 0x1117dd5f });
            for ([_][]const u8{ "Place", "Street", "provider", "venue-id", "park" }) |value| {
                try writer.writeString(value);
            }
        },
        .poll => {
            try wireWords(writer, &.{ 0x773f4e66, 1 });
            try wirePoll(writer, fixture);
            try wirePollResults(writer, fixture);
            fixture.reactions = writer.position;
            try wireWords(writer, &.{ 0x08cbec07, 0, 6 });
            try writer.writeString("dice");
        },
        .dice => {
            try wireWords(writer, &.{ 0x08cbec07, 0, 6 });
            try writer.writeString("dice");
        },
        .unsupported => try writer.writeInt(u32, 0x9f84f49e),
        .absent => {},
        .empty => try writer.writeInt(u32, 0x3ded6320),
        .photo => {
            try wireWords(writer, &.{ 0xe216eb63, 5 });
            fixture.child = writer.position;
            fixture.child_flags = writer.position + 4;
            try wirePhoto(writer, fixture);
            try writer.writeInt(i32, 60);
        },
        .document => {
            try wireWords(writer, &.{ 0x52d8ccd9, 5 });
            fixture.child = writer.position;
            fixture.child_flags = writer.position + 4;
            try wireWords(writer, &.{ 0x8fd4c4d8, 1, 303, 0, 404, 0 });
            fixture.blob = writer.position;
            try writer.writeBytes("reference-12");
            try writer.writeInt(i32, 901);
            try writer.writeString("application/pdf");
            try wireWords(writer, &.{ 12345, 0 });
            fixture.vector = writer.position;
            try writer.writeVectorHeader(1);
            fixture.nested = writer.position;
            try writer.writeInt(u32, 0x021e1ad6);
            try writer.writeString("s");
            try wireWords(writer, &.{ 40, 30 });
            try writer.writeBytes("thumb-data");
            try writer.writeInt(i32, 4);
            try writer.writeVectorHeader(1);
            try writer.writeInt(u32, 0x15590068); // documentAttributeFilename
            try writer.writeString("report.pdf");
            try writer.writeInt(i32, 61);
        },
        .webpage => {
            try wireWords(writer, &.{ 0xddf10c3b, 9 });
            fixture.child = writer.position;
            fixture.child_flags = writer.position + 4;
            try wireWords(writer, &.{ 0xe89c45b2, (1 << 2) | (1 << 4) | (1 << 10), 505, 0 });
            try writer.writeString("https://example.test/page");
            try writer.writeString("example.test/page");
            try writer.writeInt(i32, 606);
            try writer.writeString("Preview title");
            try wirePhoto(writer, fixture);
            try wireWords(writer, &.{ 0x98657f0d, 0 }); // Page
            try writer.writeString("https://example.test/page");
            try writer.writeVectorHeader(1);
            try wireWords(writer, &.{ 0x467a0766, 0x6724abc4, 0x6724abc4, 0x6724abc4, 0x744694e0 });
            try writer.writeString("cached paragraph");
            try writer.writeVectorHeader(0); // Page.photos
            try writer.writeVectorHeader(0); // Page.documents
        },
    }
}

fn wireAttachments(writer: *tl.Writer, fixture: *MediaWire) !void {
    fixture.markup = writer.position;
    try wireWords(writer, &.{ 0x85dd99d1, 9 }); // resize + placeholder
    try writer.writeVectorHeader(1);
    fixture.row = writer.position;
    try writer.writeInt(u32, 0x77608b83);
    try writer.writeVectorHeader(1);
    fixture.button = writer.position;
    try wireWords(writer, &.{ 0x2f67a72f, 0 });
    try writer.writeString("Open details");
    try writer.writeInt(u32, 0xc9dd90e9); // buttonTypeDefault
    try writer.writeString("choose");
}

fn wireEntities(writer: *tl.Writer) !void {
    try writer.writeVectorHeader(1);
    try wireWords(writer, &.{ 0xbd610bc9, 0, 7 });
}

fn finishMediaWire(writer: *tl.Writer, fixture: *MediaWire) !void {
    fixture.end = writer.position;
    try writer.writeInt(u32, 0xaabbccdd);
}

fn messageMediaWire(kind: MediaKind, attached: bool) !MediaWire {
    var fixture: MediaWire = .{};
    var writer: tl.Writer = .{ .output = &fixture.storage };
    const flags: u32 = (1 << 7) | (1 << 10) | (1 << 15) | (1 << 16) |
        (1 << 17) | (1 << 25) | @as(u32, if (kind == .absent) 0 else 1 << 9) |
        @as(u32, if (attached) (1 << 6) | (1 << 23) | (1 << 20) else 0);
    try wireWords(&writer, &.{
        0x11223344, 0x78d4dec1, 0x1f2b0afd, 0x7600b9d3, flags, 1 << 2,
        42,         0x59511722, 200,        0,          1000,
    });
    try writer.writeString("caption");
    try wireMedia(&writer, &fixture, kind);
    if (attached) try wireAttachments(&writer, &fixture);
    try wireEntities(&writer);
    try wireWords(&writer, &.{ 11, 12 }); // views + forwards
    if (attached) {
        fixture.replies = writer.position;
        try wireWords(&writer, &.{ 0x83d60fc2, 15, 3, 17 });
        try writer.writeVectorHeader(1);
        try wireWords(&writer, &.{ 0x59511722, 88, 0, 99, 0, 42, 40 });
    }
    try writer.writeInt(i32, 1001);
    try writer.writeString("author");
    try wireWords(&writer, &.{ 707, 0 });
    if (attached) {
        fixture.reactions = writer.position;
        try wireWords(&writer, &.{ 0x0a339f0b, 4 });
        try writer.writeVectorHeader(1);
        fixture.reaction = writer.position;
        try wireWords(&writer, &.{ 0xa3d1cb80, 1, 2, 0x1b2286b8 });
        try writer.writeString("+1");
        try writer.writeInt(i32, 7);
    }
    try wireWords(&writer, &.{ 3600, 808, 0, 19, 1, 1002 }); // ttl, effect, pts, count, date
    try finishMediaWire(&writer, &fixture);
    return fixture;
}

fn shortSentMediaWire(kind: MediaKind) !MediaWire {
    var fixture: MediaWire = .{};
    var writer: tl.Writer = .{ .output = &fixture.storage };
    const flags: u32 = (1 << 1) | (1 << 7) | (1 << 25) |
        @as(u32, if (kind == .absent) 0 else 1 << 9);
    try wireWords(&writer, &.{ 0x11223344, 0x9015e101, flags, 42, 19, 1, 1000 });
    try wireMedia(&writer, &fixture, kind);
    try wireEntities(&writer);
    try writer.writeInt(i32, 3600);
    try finishMediaWire(&writer, &fixture);
    return fixture;
}

fn expectBorrowed(input: []const u8, value: []const u8) !void {
    try std.testing.expect(@intFromPtr(value.ptr) >= @intFromPtr(input.ptr));
    try std.testing.expect(
        @intFromPtr(value.ptr) + value.len <= @intFromPtr(input.ptr) + input.len,
    );
}

fn expectMediaTail(message: updates.TextMessage) !void {
    try std.testing.expectEqualStrings("caption", message.message);
    try std.testing.expectEqual(@as(i32, 42), message.id);
    try std.testing.expectEqual(@as(i64, 200), message.peer_id.user);
    var entities = message.entities.?.iterator();
    try std.testing.expectEqual(@as(i32, 7), (try entities.next()).?.messageEntityBold.length);
    try std.testing.expect((try entities.next()) == null);
    try std.testing.expectEqual(@as(?i32, 11), message.views);
    try std.testing.expectEqual(@as(?i32, 12), message.forwards);
    try std.testing.expectEqual(@as(?i32, 1001), message.edit_date);
    try std.testing.expectEqualStrings("author", message.post_author.?);
    try std.testing.expectEqual(@as(?i64, 707), message.grouped_id);
    try std.testing.expectEqual(@as(?i32, 3600), message.ttl_period);
    try std.testing.expectEqual(@as(?i64, 808), message.effect);
}

fn expectMediaError(
    fixture: *const MediaWire,
    expected: anyerror,
    limits: @import("response_tl.zig").Limits,
) !void {
    var reader: tl.Reader = .{ .input = fixture.storage[0 .. fixture.end + 4], .position = 4 };
    const before = reader;
    try std.testing.expectError(expected, updates.Updates.decodePrefix(&reader, limits));
    try std.testing.expectEqual(before.position, reader.position);
    try std.testing.expectEqual(@intFromPtr(before.input.ptr), @intFromPtr(reader.input.ptr));
    try std.testing.expectEqual(before.input.len, reader.input.len);
}

fn corruptWireWord(fixture: *MediaWire, offset: usize, value: u32) void {
    std.mem.writeInt(u32, fixture.storage[offset..][0..4], value, .little);
}

fn expectPhotoBorrowed(input: []const u8, photo: api.full.Photo) !void {
    const value = photo.photo;
    try std.testing.expectEqual(@as(i64, 101), value.id);
    try std.testing.expectEqual(@as(i64, 202), value.access_hash);
    try std.testing.expectEqualStrings("reference-12", value.file_reference);
    try expectBorrowed(input, value.file_reference);
    try std.testing.expectEqual(@as(i32, 2), value.dc_id);
    var sizes = value.sizes.iterator();
    const cached = (try sizes.next()).?.photoCachedSize;
    try std.testing.expectEqual(@as(i32, 40), cached.w);
    try std.testing.expectEqualStrings("thumb-data", cached.bytes);
    try expectBorrowed(input, cached.bytes);
    const large = (try sizes.next()).?.photoSize;
    try std.testing.expectEqualStrings("large-preview", large.type);
    try std.testing.expectEqual(@as(i32, 640), large.w);
    try std.testing.expect((try sizes.next()) == null);
}

fn expectMediaValue(input: []const u8, media: updates.Media, kind: MediaKind) !void {
    try expectBorrowed(input, media.bytes);
    const value = try media.value();
    switch (kind) {
        .photo => {
            try std.testing.expectEqual(@as(?i32, 60), value.messageMediaPhoto.ttl_seconds);
            try expectPhotoBorrowed(input, value.messageMediaPhoto.photo.?);
        },
        .document => {
            const document = value.messageMediaDocument.document.?.document;
            try std.testing.expectEqual(@as(?i32, 61), value.messageMediaDocument.ttl_seconds);
            try std.testing.expectEqual(@as(i64, 303), document.id);
            try std.testing.expectEqual(@as(i64, 404), document.access_hash);
            try std.testing.expectEqual(@as(i64, 12345), document.size);
            try std.testing.expectEqualStrings("application/pdf", document.mime_type);
            try expectBorrowed(input, document.mime_type);
            try std.testing.expectEqualStrings("reference-12", document.file_reference);
            try expectBorrowed(input, document.file_reference);
            var thumbs = document.thumbs.?.iterator();
            const thumb = (try thumbs.next()).?.photoCachedSize;
            try std.testing.expectEqualStrings("thumb-data", thumb.bytes);
            try expectBorrowed(input, thumb.bytes);
            var attributes = document.attributes.iterator();
            const name = (try attributes.next()).?.documentAttributeFilename.file_name;
            try std.testing.expectEqualStrings("report.pdf", name);
            try expectBorrowed(input, name);
            try std.testing.expect((try attributes.next()) == null);
        },
        .webpage => {
            const webpage = value.messageMediaWebPage.webpage.webPage;
            try std.testing.expect(value.messageMediaWebPage.manual);
            try std.testing.expectEqual(@as(i64, 505), webpage.id);
            try std.testing.expectEqualStrings("https://example.test/page", webpage.url);
            try expectBorrowed(input, webpage.url);
            try std.testing.expectEqualStrings("Preview title", webpage.title.?);
            try expectBorrowed(input, webpage.title.?);
            try expectPhotoBorrowed(input, webpage.photo.?);
            var blocks = webpage.cached_page.?.blocks.iterator();
            var text = (try blocks.next()).?.pageBlockParagraph.text;
            for (0..3) |_| text = try text.textBold.text.value();
            try std.testing.expectEqualStrings("cached paragraph", text.textPlain.text);
            try expectBorrowed(input, text.textPlain.text);
            try std.testing.expect((try blocks.next()) == null);
        },
        else => unreachable,
    }
}

const common_media_kinds = [_]MediaKind{ .photo, .document, .webpage };

test "common media photo document and webpage fixtures borrow nested data and align tails" {
    for (common_media_kinds) |kind| {
        const fixture = try messageMediaWire(kind, false);
        var reader: tl.Reader = .{ .input = fixture.storage[0 .. fixture.end + 4], .position = 4 };
        const decoded = (try updates.Updates.decodePrefix(&reader, .{})).short;
        const update = decoded.update.new_message;
        const message = update.message.media;
        try std.testing.expectEqual(@as(i32, 19), update.pts);
        try std.testing.expectEqual(@as(i32, 1), update.pts_count);
        try std.testing.expectEqual(@as(i32, 1002), decoded.date);
        try expectMediaTail(message);
        try expectBorrowed(reader.input, message.message);
        try expectMediaValue(reader.input, message.media.?, kind);
        try std.testing.expect(message.reply_markup == null);
        try std.testing.expect(message.replies == null);
        try std.testing.expect(message.reactions == null);
        try std.testing.expectEqual(fixture.end, reader.position);
        try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
        try reader.finish();
    }
}

test "common media absent and empty objects retain text classification" {
    for ([_]MediaKind{ .absent, .empty }) |kind| {
        const fixture = try messageMediaWire(kind, false);
        const decoded = (try updates.Updates.decode(fixture.storage[4..fixture.end], .{})).short;
        const message = decoded.update.new_message.message.text;
        try std.testing.expect(message.media == null);
        try expectMediaTail(message);
        try std.testing.expectEqual(@as(i32, 19), decoded.update.new_message.pts);
        try std.testing.expectEqual(@as(i32, 1002), decoded.date);
    }
}

test "common media full and combined iterators continue to the next update" {
    for (common_media_kinds) |kind| {
        const fixture = try messageMediaWire(kind, false);
        for ([_]u32{ 0x74ae4240, 0x725b04c3 }) |tag| {
            var storage: [2048]u8 = undefined;
            var writer: tl.Writer = .{ .output = &storage };
            try writer.writeInt(u32, tag);
            try writer.writeVectorHeader(2);
            // Reuse the independent updateNewMessage bytes, excluding updateShort.date.
            const update_bytes = fixture.storage[8 .. fixture.end - 4];
            @memcpy(writer.output[writer.position..][0..update_bytes.len], update_bytes);
            writer.position += update_bytes.len;
            try wireWords(&writer, &.{ 0x4e90bfd6, 42, 77, 0 });
            try writer.writeVectorHeader(0); // users
            try writer.writeVectorHeader(0); // chats
            try writer.writeInt(i32, 1002);
            if (tag == 0x725b04c3) try writer.writeInt(i32, 6);
            try writer.writeInt(i32, 7);

            const decoded = try updates.Updates.decode(try writer.written(), .{});
            const container = switch (decoded) {
                .updates, .combined => |container| container,
                else => return error.WrongContainer,
            };
            var iterator = container.updates.iterator();
            const media = (try iterator.next()).?.new_message.message.media;
            try expectMediaValue(try writer.written(), media.media.?, kind);
            try expectMediaTail(media);
            const mapping = (try iterator.next()).?.message_id;
            try std.testing.expectEqual(@as(i32, 42), mapping.id);
            try std.testing.expectEqual(@as(i64, 77), mapping.random_id);
            try std.testing.expect((try iterator.next()) == null);
            try std.testing.expectEqual(@as(i32, 7), container.seq);
            try std.testing.expectEqual(@as(i32, 1002), container.date);
            const expected_seq_start: ?i32 = if (tag == 0x725b04c3) 6 else null;
            try std.testing.expectEqual(expected_seq_start, container.seq_start);
        }
    }
}

test "common media attached keyboard replies and reactions borrow data and align tails" {
    for ([_]MediaKind{ .empty, .photo }) |kind| {
        const fixture = try messageMediaWire(kind, true);
        const decoded = (try updates.Updates.decode(fixture.storage[4..fixture.end], .{})).short;
        const message = switch (decoded.update.new_message.message) {
            .text, .media => |message| message,
            else => return error.WrongMessage,
        };
        try expectMediaTail(message);
        const markup = (try message.reply_markup.?.value()).replyKeyboardMarkup;
        try expectBorrowed(&fixture.storage, message.reply_markup.?.bytes);
        try std.testing.expect(markup.resize);
        try std.testing.expectEqualStrings("choose", markup.placeholder.?);
        try expectBorrowed(&fixture.storage, markup.placeholder.?);
        var rows = markup.rows.iterator();
        var buttons = (try rows.next()).?.buttons.iterator();
        const button = (try buttons.next()).?;
        try std.testing.expectEqualStrings("Open details", button.text);
        try expectBorrowed(&fixture.storage, button.text);
        try std.testing.expect(button.type == .buttonTypeDefault);
        try std.testing.expect((try buttons.next()) == null);
        try std.testing.expect((try rows.next()) == null);

        const replies = try message.replies.?.value();
        try expectBorrowed(&fixture.storage, message.replies.?.bytes);
        try std.testing.expect(replies.comments);
        try std.testing.expectEqual(@as(i32, 3), replies.replies);
        try std.testing.expectEqual(@as(i32, 17), replies.replies_pts);
        try std.testing.expectEqual(@as(?i64, 99), replies.channel_id);
        try std.testing.expectEqual(@as(?i32, 42), replies.max_id);
        try std.testing.expectEqual(@as(?i32, 40), replies.read_max_id);
        var repliers = replies.recent_repliers.?.iterator();
        try std.testing.expectEqual(@as(i64, 88), (try repliers.next()).?.peerUser.user_id);
        try std.testing.expect((try repliers.next()) == null);

        const reactions = try message.reactions.?.value();
        try expectBorrowed(&fixture.storage, message.reactions.?.bytes);
        try std.testing.expect(reactions.can_see_list);
        var results = reactions.results.iterator();
        const result = (try results.next()).?;
        try std.testing.expectEqual(@as(?i32, 2), result.chosen_order);
        try std.testing.expectEqual(@as(i32, 7), result.count);
        try std.testing.expectEqualStrings("+1", result.reaction.reactionEmoji.emoticon);
        try expectBorrowed(&fixture.storage, result.reaction.reactionEmoji.emoticon);
        try std.testing.expect((try results.next()) == null);
        try std.testing.expectEqual(@as(i32, 19), decoded.update.new_message.pts);
        try std.testing.expectEqual(@as(i32, 1002), decoded.date);
    }
}

test "common media short sent messages decode media before entities and ttl" {
    for ([_]MediaKind{ .absent, .empty, .photo, .document, .webpage }) |kind| {
        const fixture = try shortSentMediaWire(kind);
        var reader: tl.Reader = .{ .input = fixture.storage[0 .. fixture.end + 4], .position = 4 };
        const sent = (try updates.Updates.decodePrefix(&reader, .{})).short_sent_message;
        try std.testing.expect(sent.out);
        try std.testing.expectEqual(@as(i32, 42), sent.id);
        try std.testing.expectEqual(@as(i32, 19), sent.pts);
        try std.testing.expectEqual(@as(i32, 1), sent.pts_count);
        try std.testing.expectEqual(@as(i32, 1000), sent.date);
        if (kind == .absent or kind == .empty) {
            try std.testing.expect(sent.media == null);
        } else {
            try expectMediaValue(reader.input, sent.media.?, kind);
        }
        var entities = sent.entities.?.iterator();
        try std.testing.expectEqual(@as(i32, 7), (try entities.next()).?.messageEntityBold.length);
        try std.testing.expect((try entities.next()) == null);
        try std.testing.expectEqual(@as(?i32, 3600), sent.ttl_period);
        try std.testing.expectEqual(fixture.end, reader.position);
        try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
        try reader.finish();
    }
}

test "common media short sent unknown flags fail without advancing the reader" {
    var fixture = try shortSentMediaWire(.photo);
    corruptWireWord(&fixture, 8, 1 << 31);
    try expectMediaError(&fixture, error.UnknownFlags, .{});
}

test "common media every truncated message attachment and short sent prefix fails atomically" {
    for ([_]MediaKind{ .empty, .photo, .document, .webpage } ++ additional_media) |kind| {
        const fixtures = [_]MediaWire{
            try messageMediaWire(kind, true),
            try shortSentMediaWire(kind),
        };
        for (fixtures) |fixture| {
            for (4..fixture.end) |end| {
                var reader: tl.Reader = .{ .input = fixture.storage[0..end], .position = 4 };
                const before = reader;
                try std.testing.expectError(
                    error.EndOfInput,
                    updates.Updates.decodePrefix(&reader, .{}),
                );
                try std.testing.expectEqual(before.position, reader.position);
                try std.testing.expectEqual(
                    @intFromPtr(before.input.ptr),
                    @intFromPtr(reader.input.ptr),
                );
                try std.testing.expectEqual(before.input.len, reader.input.len);
            }
        }
    }
}

test "common media direct Message prefixes preserve reader position on every truncation" {
    for (common_media_kinds) |kind| {
        const fixture = try messageMediaWire(kind, true);
        const message_end = fixture.end - 12; // Exclude Update.pts, pts_count and updateShort.date.
        var reader: tl.Reader = .{ .input = fixture.storage[0..fixture.end], .position = 12 };
        const message = (try updates.Message.decodePrefix(&reader, .{})).media;
        try expectMediaTail(message);
        try std.testing.expectEqual(message_end, reader.position);
        try std.testing.expectEqual(@as(i32, 19), try reader.readInt(i32));

        for (12..message_end) |end| {
            reader = .{ .input = fixture.storage[0..end], .position = 12 };
            try std.testing.expectError(
                error.EndOfInput,
                updates.Message.decodePrefix(&reader, .{}),
            );
            try std.testing.expectEqual(@as(usize, 12), reader.position);
        }
        var bad = fixture;
        corruptWireWord(&bad, fixture.child_flags, 1 << 31);
        reader = .{ .input = bad.storage[0..bad.end], .position = 12 };
        try std.testing.expectError(error.UnknownFlags, updates.Message.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 12), reader.position);
    }
}

test "common media malformed nested fields fail before publication" {
    for (common_media_kinds) |kind| {
        const fixtures = [_]MediaWire{
            try messageMediaWire(kind, false),
            try shortSentMediaWire(kind),
        };
        for (fixtures) |fixture| {
            for ([_]struct { offset: usize, value: u32, err: anyerror }{
                .{
                    .offset = fixture.media,
                    .value = 0xfdb19009,
                    .err = error.UnexpectedConstructor,
                },
                .{
                    .offset = fixture.media,
                    .value = 0x12345678,
                    .err = error.UnexpectedConstructor,
                },
                .{ .offset = fixture.media + 4, .value = 1 << 31, .err = error.UnknownFlags },
                .{
                    .offset = fixture.child,
                    .value = 0x12345678,
                    .err = error.UnexpectedConstructor,
                },
                .{ .offset = fixture.child_flags, .value = 1 << 31, .err = error.UnknownFlags },
                .{
                    .offset = fixture.nested,
                    .value = 0x12345678,
                    .err = error.UnexpectedConstructor,
                },
                .{ .offset = fixture.vector, .value = 0, .err = error.UnexpectedConstructor },
                .{ .offset = fixture.vector + 4, .value = 0xffffffff, .err = error.InvalidLength },
                .{ .offset = fixture.vector + 4, .value = 1025, .err = error.LengthLimit },
            }) |case| {
                var bad = fixture;
                corruptWireWord(&bad, case.offset, case.value);
                try expectMediaError(&bad, case.err, .{});
            }
            var bad = fixture;
            bad.storage[fixture.blob + 13] = 1; // Nonzero padding after the 12-byte reference.
            try expectMediaError(&bad, error.InvalidPadding, .{});
        }
    }
}

test "common media attached objects reject invalid nested tags flags and counts atomically" {
    const fixture = try messageMediaWire(.empty, true);
    for ([_]struct { offset: usize, value: u32, err: anyerror }{
        .{ .offset = fixture.markup, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.markup + 4, .value = 1 << 31, .err = error.UnknownFlags },
        .{ .offset = fixture.markup + 12, .value = 1025, .err = error.LengthLimit },
        .{ .offset = fixture.row, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.button, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.button + 4, .value = 1 << 31, .err = error.UnknownFlags },
        .{ .offset = fixture.replies, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.replies + 4, .value = 1 << 31, .err = error.UnknownFlags },
        .{ .offset = fixture.replies + 20, .value = 1025, .err = error.LengthLimit },
        .{ .offset = fixture.replies + 24, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.reactions, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.reactions + 4, .value = 1 << 31, .err = error.UnknownFlags },
        .{ .offset = fixture.reactions + 12, .value = 1025, .err = error.LengthLimit },
        .{ .offset = fixture.reaction, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = fixture.reaction + 4, .value = 1 << 31, .err = error.UnknownFlags },
        .{ .offset = fixture.reaction + 12, .value = 0, .err = error.UnexpectedConstructor },
        .{ .offset = 16, .value = 1 << 12, .err = error.UnknownFlags },
        .{ .offset = 20, .value = 1 << 14, .err = error.UnknownFlags },
        .{ .offset = 20, .value = 1 << 15, .err = error.UnknownFlags },
    }) |case| {
        var bad = fixture;
        corruptWireWord(&bad, case.offset, case.value);
        try expectMediaError(&bad, case.err, .{});
    }
}

test "common media nested strings blobs vectors and recursive webpage obey configured limits" {
    for (common_media_kinds) |kind| {
        const fixtures = [_]MediaWire{
            try messageMediaWire(kind, false),
            try shortSentMediaWire(kind),
        };
        for (fixtures) |fixture| {
            try expectMediaError(&fixture, error.LengthLimit, .{ .max_string_bytes = 7 });
            try expectMediaError(&fixture, error.LengthLimit, .{ .max_blob_bytes = 11 });
            try expectMediaError(&fixture, error.LengthLimit, .{ .max_vector_items = 0 });
            try expectMediaError(&fixture, error.DepthLimit, .{ .max_depth = 1 });
            const decoded = try updates.Updates.decode(fixture.storage[4..fixture.end], .{
                .max_blob_bytes = 12,
                .max_vector_items = 2,
                .max_depth = 64,
            });
            try std.testing.expect(decoded == .short or decoded == .short_sent_message);
        }
    }
    const webpage = try messageMediaWire(.webpage, false);
    try expectMediaError(&webpage, error.DepthLimit, .{ .max_depth = 6 });
    const attached = try messageMediaWire(.empty, true);
    try expectMediaError(&attached, error.LengthLimit, .{ .max_string_bytes = 7 });
    try expectMediaError(&attached, error.LengthLimit, .{ .max_vector_items = 0 });
    try expectMediaError(&attached, error.DepthLimit, .{ .max_depth = 2 });
}

fn wirePoll(writer: *tl.Writer, fixture: *MediaWire) !void {
    fixture.child = writer.position;
    fixture.child_flags = writer.position + 12;
    try wireWords(writer, &.{ 0x966e2dbf, 707, 0, 48, 0x751f3146 });
    try writer.writeString("Question?");
    try writer.writeVectorHeader(0);
    fixture.vector = writer.position;
    try writer.writeVectorHeader(1);
    fixture.nested = writer.position;
    try wireWords(writer, &.{ 0x4b7d786a, 0, 0x751f3146 });
    try writer.writeString("Answer");
    try writer.writeVectorHeader(0);
    fixture.blob = writer.position;
    try writer.writeBytes("option-a");
    try wireWords(writer, &.{ 60, 2000, 808, 0 }); // close_period, close_date, hash
}

fn wirePollResults(writer: *tl.Writer, fixture: *MediaWire) !void {
    fixture.replies = writer.position;
    try wireWords(writer, &.{ 0xba7bb15e, 20, 7 });
    try writer.writeString("Solution");
    try writer.writeVectorHeader(0);
}

fn wireReactionCount(writer: *tl.Writer, fixture: *MediaWire) !void {
    fixture.nested = writer.position;
    try wireWords(writer, &.{ 0xa3d1cb80, 1, 2, 0x1b2286b8 });
    fixture.blob = writer.position;
    try writer.writeString("+1");
    try writer.writeInt(i32, 7);
}

const independent_events = [_]u32{ 0xd64c522b, 0x7699f014, 0x1e297bfa, 0xac21d3ce, 0x09cb7759 };

fn independentEventWire(tag: u32, optional: bool) !MediaWire {
    var fixture: MediaWire = .{};
    var writer: tl.Writer = .{ .output = &fixture.storage };
    try wireWords(&writer, &.{ 0x11223344, 0x78d4dec1, tag });
    switch (tag) {
        0xd64c522b => {
            try writer.writeInt(u32, if (optional) 7 else 0);
            if (optional) try wireWords(&writer, &.{ 0x59511722, 200, 0, 42, 41 });
            try wireWords(&writer, &.{ 707, 0 });
            if (optional) try wirePoll(&writer, &fixture);
            try wirePollResults(&writer, &fixture);
        },
        0x7699f014 => {
            try wireWords(&writer, &.{ 707, 0, 0x59511722, 200, 0 });
            fixture.vector = writer.position;
            try writer.writeVectorHeader(if (optional) 2 else 0);
            if (optional) {
                fixture.blob = writer.position;
                try writer.writeBytes("option-a");
                try writer.writeBytes("b");
            }
            try writer.writeVectorHeader(if (optional) 2 else 0);
            if (optional) try wireWords(&writer, &.{ 0, 2 });
        },
        0x1e297bfa => {
            try wireWords(&writer, &.{ if (optional) @as(u32, 3) else 0, 0x59511722, 200, 0, 42 });
            if (optional) try wireWords(&writer, &.{ 41, 0x36c6019a, 300, 0 });
            fixture.child = writer.position;
            fixture.child_flags = writer.position + 4;
            try wireWords(&writer, &.{ 0x0a339f0b, 4 });
            fixture.vector = writer.position;
            try writer.writeVectorHeader(1);
            try wireReactionCount(&writer, &fixture);
        },
        0xac21d3ce, 0x09cb7759 => {
            try wireWords(&writer, &.{ 0x59511722, 200, 0, 42, 999 });
            if (tag == 0xac21d3ce) {
                try wireWords(&writer, &.{ 0xa2a5371e, 300, 0 });
                try writer.writeVectorHeader(if (optional) 1 else 0);
                if (optional) try writer.writeInt(u32, 0x79f5d419);
            }
            fixture.vector = writer.position;
            const count: u32 = if (!optional) 0 else if (tag == 0xac21d3ce) 3 else 1;
            try writer.writeVectorHeader(count);
            if (optional and tag == 0xac21d3ce) {
                fixture.nested = writer.position;
                try writer.writeInt(u32, 0x1b2286b8);
                fixture.blob = writer.position;
                try writer.writeString("+1");
                try wireWords(&writer, &.{ 0x8935fc73, 909, 0, 0x523da4eb });
            } else if (optional) {
                try wireReactionCount(&writer, &fixture);
            }
        },
        else => unreachable,
    }
    if (tag != 0xd64c522b and tag != 0x1e297bfa) try writer.writeInt(i32, 73);
    try writer.writeInt(i32, 1002);
    try finishMediaWire(&writer, &fixture);
    return fixture;
}

fn expectError(
    comptime T: type,
    input: []const u8,
    start: usize,
    expected: anyerror,
    limits: api.ResponseLimits,
) !void {
    var reader: tl.Reader = .{ .input = input, .position = start };
    try std.testing.expectError(expected, T.decodePrefix(&reader, limits));
    try std.testing.expectEqual(start, reader.position);
    try std.testing.expectEqual(@intFromPtr(input.ptr), @intFromPtr(reader.input.ptr));
    try std.testing.expectEqual(input.len, reader.input.len);
}

fn expectPoll(input: []const u8, poll: api.full.Poll) !void {
    try std.testing.expectEqual(@as(i64, 707), poll.id);
    try std.testing.expectEqualStrings("Question?", poll.question.text);
    try expectBorrowed(input, poll.question.text);
    try std.testing.expectEqual(@as(?i32, 60), poll.close_period);
    try std.testing.expectEqual(@as(?i32, 2000), poll.close_date);
    try std.testing.expectEqual(@as(i64, 808), poll.hash);
    var answers = poll.answers.iterator();
    const answer = (try answers.next()).?.pollAnswer;
    try std.testing.expectEqualStrings("Answer", answer.text.text);
    try expectBorrowed(input, answer.text.text);
    try std.testing.expectEqualStrings("option-a", answer.option);
    try expectBorrowed(input, answer.option);
    try std.testing.expect((try answers.next()) == null);
}

const additional_media = [_]MediaKind{ .geo, .contact, .venue, .live, .poll, .dice, .unsupported };

test "additional media preserve captions nested fields borrowed data and following wire words" {
    for (additional_media) |kind| {
        const fixture = try messageMediaWire(kind, false);
        var reader: tl.Reader = .{ .input = fixture.storage[0 .. fixture.end + 4], .position = 4 };
        const short = (try updates.Updates.decodePrefix(&reader, .{})).short;
        const message = short.update.new_message.message.media;
        try expectMediaTail(message);
        const media = message.media.?;
        try expectBorrowed(reader.input, media.bytes);
        const value = try media.value();
        switch (kind) {
            .geo, .live => {
                const geo = if (kind == .geo)
                    value.messageMediaGeo.geo
                else
                    value.messageMediaGeoLive.geo;
                try std.testing.expectEqual(@as(f64, 12.5), geo.geoPoint.long);
                try std.testing.expectEqual(@as(f64, -3.25), geo.geoPoint.lat);
                try std.testing.expectEqual(@as(?i32, 40), geo.geoPoint.accuracy_radius);
                if (kind == .live) {
                    try std.testing.expectEqual(@as(?i32, 90), value.messageMediaGeoLive.heading);
                    try std.testing.expectEqual(@as(i32, 60), value.messageMediaGeoLive.period);
                    try std.testing.expectEqual(
                        @as(?i32, 500),
                        value.messageMediaGeoLive.proximity_notification_radius,
                    );
                }
            },
            .contact => {
                try std.testing.expectEqual(@as(i64, 303), value.messageMediaContact.user_id);
                try std.testing.expectEqualStrings(
                    "+123456",
                    value.messageMediaContact.phone_number,
                );
                try expectBorrowed(reader.input, value.messageMediaContact.vcard);
            },
            .venue => {
                try std.testing.expectEqualStrings("venue-id", value.messageMediaVenue.venue_id);
                try std.testing.expectEqualStrings("Street", value.messageMediaVenue.address);
                try expectBorrowed(reader.input, value.messageMediaVenue.title);
            },
            .poll => {
                try expectPoll(reader.input, value.messageMediaPoll.poll);
                const results = try value.messageMediaPoll.results.value();
                try std.testing.expectEqual(@as(?i32, 7), results.total_voters);
                try std.testing.expectEqualStrings("Solution", results.solution.?);
                try expectBorrowed(reader.input, results.solution.?);
                const attached = try value.messageMediaPoll.attached_media.?.value();
                try std.testing.expectEqual(@as(i32, 6), attached.messageMediaDice.value);
            },
            .dice => {
                try std.testing.expectEqual(@as(i32, 6), value.messageMediaDice.value);
                try std.testing.expectEqualStrings("dice", value.messageMediaDice.emoticon);
                try expectBorrowed(reader.input, value.messageMediaDice.emoticon);
            },
            .unsupported => try std.testing.expect(value == .messageMediaUnsupported),
            else => unreachable,
        }
        try std.testing.expectEqual(@as(i32, 19), short.update.new_message.pts);
        try std.testing.expectEqual(@as(i32, 1002), short.date);
        try std.testing.expectEqual(fixture.end, reader.position);
        try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
        try reader.finish();
        const sent = try shortSentMediaWire(kind);
        const decoded = (try updates.Updates.decode(sent.storage[4..sent.end], .{}))
            .short_sent_message;
        try std.testing.expectEqual(@as(?i32, 3600), decoded.ttl_period);
        try std.testing.expectEqualSlices(u8, media.bytes, decoded.media.?.bytes);
    }
}

test "independent poll vote and bot reaction events decode options and align update boundaries" {
    for (independent_events) |tag| {
        for ([_]bool{ false, true }) |optional| {
            const fixture = try independentEventWire(tag, optional);
            const input = fixture.storage[0 .. fixture.end + 4];
            var reader: tl.Reader = .{ .input = input, .position = 4 };
            const short = (try updates.Updates.decodePrefix(&reader, .{})).short;
            switch (short.update) {
                .message_poll => |event| {
                    try std.testing.expectEqual(@as(i64, 707), event.poll_id);
                    const expected_id: ?i32 = if (optional) 42 else null;
                    try std.testing.expectEqual(expected_id, event.msg_id);
                    const expected_top: ?i32 = if (optional) 41 else null;
                    try std.testing.expectEqual(expected_top, event.top_msg_id);
                    try std.testing.expectEqual(optional, event.peer != null);
                    try std.testing.expectEqual(optional, event.poll != null);
                    if (event.poll) |poll| {
                        try expectBorrowed(reader.input, poll.bytes);
                        try expectPoll(reader.input, try poll.value());
                        try std.testing.expectEqual(@as(i64, 200), event.peer.?.user);
                    }
                    try expectBorrowed(reader.input, event.results.bytes);
                    const results = try event.results.value();
                    try std.testing.expectEqual(@as(?i32, 7), results.total_voters);
                },
                .message_poll_vote => |event| {
                    try std.testing.expectEqual(@as(i64, 707), event.poll_id);
                    try std.testing.expectEqual(@as(i64, 200), event.peer.user);
                    try std.testing.expectEqual(@as(i32, 73), event.qts);
                    const expected_count: u32 = if (optional) 2 else 0;
                    try std.testing.expectEqual(expected_count, event.options.count);
                    try std.testing.expectEqual(event.options.count, event.positions.count);
                    var options = event.options.iterator();
                    var positions = event.positions.iterator();
                    if (optional) {
                        const option = (try options.next()).?;
                        try std.testing.expectEqualStrings("option-a", option);
                        try expectBorrowed(reader.input, option);
                        try std.testing.expectEqualStrings("b", (try options.next()).?);
                        try std.testing.expectEqual(@as(i32, 0), (try positions.next()).?);
                        try std.testing.expectEqual(@as(i32, 2), (try positions.next()).?);
                    }
                    try std.testing.expect((try options.next()) == null);
                    try std.testing.expect((try positions.next()) == null);
                },
                .message_reactions => |event| {
                    try std.testing.expectEqual(@as(i64, 200), event.peer.user);
                    try std.testing.expectEqual(@as(i32, 42), event.msg_id);
                    const expected_top: ?i32 = if (optional) 41 else null;
                    try std.testing.expectEqual(expected_top, event.top_msg_id);
                    try std.testing.expectEqual(optional, event.saved_peer_id != null);
                    if (optional) {
                        try std.testing.expectEqual(@as(i64, 300), event.saved_peer_id.?.chat);
                    }
                    try expectBorrowed(reader.input, event.reactions.bytes);
                    var counts = (try event.reactions.value()).results.iterator();
                    try std.testing.expectEqual(@as(i32, 7), (try counts.next()).?.count);
                    try std.testing.expect((try counts.next()) == null);
                },
                .bot_message_reaction => |event| {
                    try std.testing.expectEqual(@as(i64, 200), event.peer.user);
                    try std.testing.expectEqual(@as(i64, 300), event.actor.channel);
                    try std.testing.expectEqual(@as(i32, 42), event.msg_id);
                    try std.testing.expectEqual(@as(i32, 999), event.date);
                    try std.testing.expectEqual(@as(i32, 73), event.qts);
                    var old = event.old_reactions.iterator();
                    var new = event.new_reactions.iterator();
                    if (optional) {
                        try std.testing.expect((try old.next()).? == .reactionEmpty);
                        const emoji = (try new.next()).?.reactionEmoji.emoticon;
                        try std.testing.expectEqualStrings("+1", emoji);
                        try expectBorrowed(reader.input, emoji);
                        const custom = (try new.next()).?.reactionCustomEmoji;
                        try std.testing.expectEqual(@as(i64, 909), custom.document_id);
                        try std.testing.expect((try new.next()).? == .reactionPaid);
                    }
                    try std.testing.expect((try old.next()) == null);
                    try std.testing.expect((try new.next()) == null);
                },
                .bot_message_reactions => |event| {
                    try std.testing.expectEqual(@as(i64, 200), event.peer.user);
                    try std.testing.expectEqual(@as(i32, 42), event.msg_id);
                    try std.testing.expectEqual(@as(i32, 999), event.date);
                    try std.testing.expectEqual(@as(i32, 73), event.qts);
                    var counts = event.reactions.iterator();
                    if (optional) {
                        const count = (try counts.next()).?;
                        try std.testing.expectEqual(@as(?i32, 2), count.chosen_order);
                        try std.testing.expectEqual(@as(i32, 7), count.count);
                        try expectBorrowed(reader.input, count.reaction.reactionEmoji.emoticon);
                    }
                    try std.testing.expect((try counts.next()) == null);
                },
                else => return error.WrongUpdate,
            }
            try std.testing.expectEqual(@as(i32, 1002), short.date);
            try std.testing.expectEqual(fixture.end, reader.position);
            try std.testing.expectEqual(@as(u32, 0xaabbccdd), try reader.readInt(u32));
            try reader.finish();
            reader = .{ .input = fixture.storage[0..fixture.end], .position = 8 };
            _ = try updates.Update.decodePrefix(&reader, .{});
            try std.testing.expectEqual(fixture.end - 4, reader.position);
            try std.testing.expectEqual(@as(i32, 1002), try reader.readInt(i32));
        }
    }
}

test "additional media and independent events reject every truncated public prefix atomically" {
    for (additional_media) |kind| {
        const fixture = try messageMediaWire(kind, false);
        for (4..fixture.end) |end| {
            try expectError(updates.Updates, fixture.storage[0..end], 4, error.EndOfInput, .{});
        }
        for (12..fixture.end - 12) |end| {
            try expectError(updates.Message, fixture.storage[0..end], 12, error.EndOfInput, .{});
        }
    }
    for (independent_events) |tag| {
        for ([_]bool{ false, true }) |optional| {
            const fixture = try independentEventWire(tag, optional);
            for (4..fixture.end) |end| {
                try expectError(updates.Updates, fixture.storage[0..end], 4, error.EndOfInput, .{});
            }
            for (8..fixture.end - 4) |end| {
                try expectError(updates.Update, fixture.storage[0..end], 8, error.EndOfInput, .{});
            }
        }
    }
}

test "poll attached media rejects nested tags flags padding and resource limits before publication" {
    const fixtures = [_]MediaWire{
        try messageMediaWire(.poll, false),
        try shortSentMediaWire(.poll),
    };
    for (fixtures) |fixture| {
        for ([_]struct { offset: usize, value: u32, err: anyerror }{
            .{ .offset = fixture.media + 4, .value = 1 << 31, .err = error.UnknownFlags },
            .{ .offset = fixture.child_flags, .value = 1 << 31, .err = error.UnknownFlags },
            .{ .offset = fixture.nested, .value = 0, .err = error.UnexpectedConstructor },
            .{ .offset = fixture.replies, .value = 0, .err = error.UnexpectedConstructor },
            .{ .offset = fixture.replies + 4, .value = 1 << 31, .err = error.UnknownFlags },
            .{ .offset = fixture.reactions, .value = 0, .err = error.UnexpectedConstructor },
            .{ .offset = fixture.reactions + 4, .value = 1 << 31, .err = error.UnknownFlags },
        }) |case| {
            var bad = fixture;
            corruptWireWord(&bad, case.offset, case.value);
            try expectMediaError(&bad, case.err, .{});
        }
        var bad = fixture;
        bad.storage[fixture.blob + 9] = 1;
        try expectMediaError(&bad, error.InvalidPadding, .{});
        try expectMediaError(&fixture, error.LengthLimit, .{ .max_string_bytes = 7 });
        try expectMediaError(&fixture, error.LengthLimit, .{ .max_blob_bytes = 7 });
        try expectMediaError(&fixture, error.LengthLimit, .{ .max_vector_items = 0 });
        try expectMediaError(&fixture, error.DepthLimit, .{ .max_depth = 2 });
    }
}

test "independent events reject unknown fields invalid vectors and limits atomically" {
    for (independent_events) |tag| {
        const fixture = try independentEventWire(tag, true);
        for ([_]struct { offset: usize, value: u32, err: anyerror }{
            .{ .offset = 8, .value = 0, .err = error.UnexpectedConstructor },
            .{ .offset = fixture.vector, .value = 0, .err = error.UnexpectedConstructor },
            .{ .offset = fixture.vector + 4, .value = 0xffffffff, .err = error.InvalidLength },
            .{ .offset = fixture.vector + 4, .value = 1025, .err = error.LengthLimit },
            .{
                .offset = if (fixture.nested != 0) fixture.nested else 20,
                .value = 0,
                .err = error.UnexpectedConstructor,
            },
        }) |case| {
            var bad = fixture;
            corruptWireWord(&bad, case.offset, case.value);
            try expectMediaError(&bad, case.err, .{});
            try expectError(updates.Update, bad.storage[0..bad.end], 8, case.err, .{});
        }
        if (tag == 0xd64c522b or tag == 0x1e297bfa) {
            var bad = fixture;
            corruptWireWord(&bad, 12, 1 << 31);
            try expectMediaError(&bad, error.UnknownFlags, .{});
            try expectError(updates.Update, bad.storage[0..bad.end], 8, error.UnknownFlags, .{});
        }
        var bad = fixture;
        bad.storage[fixture.blob + 1 + bad.storage[fixture.blob]] = 1;
        try expectMediaError(&bad, error.InvalidPadding, .{});
        try expectMediaError(&fixture, error.LengthLimit, .{ .max_vector_items = 0 });
        if (tag == 0xd64c522b or tag == 0x7699f014) {
            try expectMediaError(&fixture, error.LengthLimit, .{ .max_blob_bytes = 7 });
        } else {
            try expectMediaError(&fixture, error.LengthLimit, .{ .max_string_bytes = 1 });
        }
        if (tag != 0x7699f014) {
            try expectMediaError(&fixture, error.DepthLimit, .{ .max_depth = 0 });
        }
    }
}
