const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const updates = @import("updates.zig");

fn words(writer: *tl.Writer, values: []const u32) !void {
    for (values) |value| try writer.writeInt(u32, value);
}

fn peer(writer: *tl.Writer, tag: u32, id: i64) !void {
    try writer.writeInt(u32, tag);
    try writer.writeInt(i64, id);
}

fn emptyVector(writer: *tl.Writer) !void {
    try writer.writeVectorHeader(0);
}

fn textWithEntities(writer: *tl.Writer, text: []const u8) !void {
    try writer.writeInt(u32, 0x751f3146);
    try writer.writeString(text);
    try emptyVector(writer);
}

fn expectBorrowed(input: []const u8, value: []const u8) !void {
    try std.testing.expect(@intFromPtr(value.ptr) >= @intFromPtr(input.ptr));
    try std.testing.expect(
        @intFromPtr(value.ptr) + value.len <= @intFromPtr(input.ptr) + input.len,
    );
}

fn expectTruncations(comptime T: type, body: []const u8) !void {
    for (0..body.len) |end| {
        var reader: tl.Reader = .{ .input = body[0..end] };
        try std.testing.expectError(error.EndOfInput, T.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
}

// Primitive independent fixtures exercise every remaining pinned media constructor.
const MediaKind = enum { game, invoice, story, giveaway, giveaway_results, paid, todo, stream, widget };

fn remainingMedia(writer: *tl.Writer, kind: MediaKind) !void {
    switch (kind) {
        .game => {
            try words(writer, &.{ 0xfdb19008, 0xbdf9653b, 0 });
            try writer.writeInt(i64, 11);
            try writer.writeInt(i64, 22);
            try writer.writeString("mini-game");
            try writer.writeString("Game");
            try writer.writeString("Description");
            try writer.writeInt(u32, 0x2331b22d);
            try writer.writeInt(i64, 33);
        },
        .invoice => {
            try words(writer, &.{ 0xf6a548d3, 1 << 4 });
            try writer.writeString("Invoice");
            try writer.writeString("Description");
            try writer.writeString("USD");
            try writer.writeInt(i64, 123);
            try writer.writeString("start");
            try words(writer, &.{ 0xee479c64, 0x9f84f49e });
        },
        .story => {
            try words(writer, &.{ 0x68cb6283, 2 });
            try peer(writer, 0xa2a5371e, 99);
            try writer.writeInt(i32, 42);
        },
        .giveaway => {
            try words(writer, &.{ 0xaa073beb, 0x3b });
            try writer.writeVectorHeader(1);
            try writer.writeInt(i64, 99);
            try writer.writeVectorHeader(1);
            try writer.writeString("GB");
            try writer.writeString("Prize");
            try writer.writeInt(i32, 2);
            try writer.writeInt(i32, 3);
            try writer.writeInt(i64, 100);
            try writer.writeInt(i32, 1000);
        },
        .giveaway_results => {
            try words(writer, &.{ 0xceaa3ea1, 0x3b });
            try writer.writeInt(i64, 99);
            try words(writer, &.{ 2, 42, 3, 1 });
            try writer.writeVectorHeader(1);
            try writer.writeInt(i64, 100);
            try writer.writeInt(i32, 3);
            try writer.writeInt(i64, 101);
            try writer.writeString("Prize");
            try writer.writeInt(i32, 1000);
        },
        .paid => {
            try writer.writeInt(u32, 0xa8852491);
            try writer.writeInt(i64, 123);
            try writer.writeVectorHeader(1);
            try words(writer, &.{ 0xee479c64, 0x9f84f49e });
        },
        .todo => {
            try words(writer, &.{ 0x8a53b014, 1, 0x49b92a26, 3 });
            try textWithEntities(writer, "Tasks");
            try writer.writeVectorHeader(1);
            try words(writer, &.{ 0xcba9a52f, 42 });
            try textWithEntities(writer, "Item");
            try writer.writeVectorHeader(1);
            try words(writer, &.{ 0x221bb5e4, 42 });
            try peer(writer, 0x59511722, 100);
            try writer.writeInt(i32, 1000);
        },
        .stream => {
            try words(writer, &.{ 0xca5cab89, 1, 0xd8aa840f });
            try writer.writeInt(i64, 11);
            try writer.writeInt(i64, 22);
        },
        .widget => {
            try words(writer, &.{ 0x2238f214, 0x3f, 320, 240 });
            try writer.writeBytes("widget-payload");
            try writer.writeString("public");
            try writer.writeInt(i64, 123);
            try writer.writeString("chat");
            try writer.writeInt(i64, 456);
        },
    }
}

fn mediaMessage(writer: *tl.Writer, kind: MediaKind) !void {
    try words(writer, &.{ 0x7600b9d3, 1 << 9, 0, 42 });
    try peer(writer, 0x59511722, 100);
    try writer.writeInt(i32, 1000);
    try writer.writeString("caption");
    try remainingMedia(writer, kind);
}

test "all remaining media decode in messages and short sent responses with borrowed fields" {
    const kinds = [_]MediaKind{
        .game, .invoice, .story, .giveaway, .giveaway_results, .paid, .todo, .stream, .widget,
    };
    inline for (kinds) |kind| {
        var storage: [1024]u8 = undefined;
        var writer: tl.Writer = .{ .output = &storage };
        try mediaMessage(&writer, kind);
        const body = try writer.written();
        var reader: tl.Reader = .{ .input = body };
        const message = (try updates.Message.decodePrefix(&reader, .{})).media;
        try reader.finish();
        try std.testing.expectEqualStrings("caption", message.message);
        try expectBorrowed(body, message.message);
        try expectBorrowed(body, message.media.?.bytes);
        const media = try message.media.?.value();
        switch (kind) {
            .game => try std.testing.expectEqualStrings(
                "mini-game",
                media.messageMediaGame.game.short_name,
            ),
            .invoice => try std.testing.expectEqual(
                @as(i64, 123),
                media.messageMediaInvoice.total_amount,
            ),
            .story => try std.testing.expectEqual(@as(i32, 42), media.messageMediaStory.id),
            .giveaway => try std.testing.expectEqual(
                @as(?i64, 100),
                media.messageMediaGiveaway.stars,
            ),
            .giveaway_results => try std.testing.expectEqual(
                @as(i32, 3),
                media.messageMediaGiveawayResults.winners_count,
            ),
            .paid => try std.testing.expectEqual(
                @as(i64, 123),
                media.messageMediaPaidMedia.stars_amount,
            ),
            .todo => try std.testing.expectEqualStrings(
                "Tasks",
                media.messageMediaToDo.todo.title.text,
            ),
            .stream => try std.testing.expectEqual(
                @as(i64, 11),
                media.messageMediaVideoStream.call.inputGroupCall.id,
            ),
            .widget => {
                const widget = media.messageMediaWidget;
                try std.testing.expect(widget.is_copy and widget.can_query and widget.background_query);
                try std.testing.expectEqual(@as(i32, 320), widget.width);
                try std.testing.expectEqual(@as(i32, 240), widget.height);
                try std.testing.expectEqualStrings("widget-payload", widget.payload);
                try expectBorrowed(body, widget.payload);
                try std.testing.expectEqualStrings("public", widget.public_data.?);
                try expectBorrowed(body, widget.public_data.?);
                try std.testing.expectEqual(@as(?i64, 123), widget.public_data_hash);
                try std.testing.expectEqualStrings("chat", widget.chat_data.?);
                try expectBorrowed(body, widget.chat_data.?);
                try std.testing.expectEqual(@as(?i64, 456), widget.widget_id);
            },
        }
        try expectTruncations(updates.Message, body);

        writer = .{ .output = &storage };
        try words(&writer, &.{ 0x9015e101, 1 << 9, 42, 17, 1, 1000 });
        try remainingMedia(&writer, kind);
        const sent = (try updates.Updates.decode(try writer.written(), .{})).short_sent_message;
        try std.testing.expectEqual(@as(i32, 17), sent.pts);
        try std.testing.expectEqualStrings(@tagName(media), @tagName(try sent.media.?.value()));
        try expectTruncations(updates.Updates, try writer.written());
    }
}

fn groupWire(writer: *tl.Writer) !void {
    try words(writer, &.{ 0x41cbf256, 0x3844065 });
    try writer.writeInt(i64, 100);
    try writer.writeString("Group");
    try words(writer, &.{ 0x37c1011c, 7, 1000, 3, 0xf35aec28 });
    try writer.writeInt(i64, 200);
    try writer.writeInt(i64, 300);
    try words(writer, &.{ 0x5fb224d5, 1, 0x9f120418, 1, 1234 });
}

test "ordinary groups expose full payload and migrated channel access hash" {
    var storage: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try groupWire(&writer);
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const decoded = try updates.Chat.decodePrefix(&reader, .{});
    try reader.finish();
    const group = decoded.group;
    try std.testing.expectEqual(@as(i64, 100), group.id);
    try std.testing.expectEqualStrings("Group", group.title);
    try expectBorrowed(body, group.title);
    try std.testing.expectEqual(@as(i32, 7), group.participants_count);
    try std.testing.expectEqual(@as(i32, 3), group.version);
    try std.testing.expect(group.creator and group.left and group.noforwards);
    try std.testing.expectEqual(@as(i64, 200), group.migrated_to.?.inputChannel.channel_id);
    try std.testing.expectEqual(@as(i64, 300), group.migrated_to.?.inputChannel.access_hash);
    try std.testing.expect(group.admin_rights.?.change_info);
    try std.testing.expectEqual(@as(i32, 1234), group.default_banned_rights.?.until_date);
    try std.testing.expect(!decoded.isChannel());
    try std.testing.expect(decoded.channelId() == null);
    try expectTruncations(updates.Chat, body);

    reader = .{ .input = body };
    try std.testing.expectError(
        error.LengthLimit,
        updates.Chat.decodePrefix(&reader, .{ .max_string_bytes = 4 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    storage[7] |= 0x80;
    try std.testing.expectError(error.UnknownFlags, updates.Chat.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

fn richMessageWire(writer: *tl.Writer) !void {
    const flags: u32 = (1 << 1) | (1 << 3) | (1 << 8) | (1 << 28) | (1 << 29);
    const flags2: u32 = 0x83fff;
    try words(writer, &.{ 0x7600b9d3, flags, flags2, 42 });
    try peer(writer, 0x59511722, 11);
    try writer.writeInt(i32, 3);
    try writer.writeString("admin");
    try peer(writer, 0xa2a5371e, 99);
    try peer(writer, 0x36c6019a, 22);
    try writer.writeInt(i64, 33);
    try peer(writer, 0x59511722, 44);
    // Reply media must remain present even when its constructor is messageMediaEmpty.
    try words(writer, &.{ 0xddb5ab75, 0x7fff, 41 });
    try peer(writer, 0x59511722, 55);
    try words(writer, &.{ 0x4e4df4bb, 0, 999, 0x3ded6320, 40 });
    try writer.writeString("quote");
    try emptyVector(writer);
    try words(writer, &.{ 2, 7 });
    try writer.writeBytes("option");
    try writer.writeVectorHeader(1);
    try writer.writeInt(u32, 0x744694e0);
    try writer.writeString("rich quote");
    try writer.writeInt(i32, 1000);
    try writer.writeString("message");
    try writer.writeInt(i64, 66); // effect
    try words(writer, &.{ 0xb89bfccf, 3 });
    try writer.writeString("GB");
    try textWithEntities(writer, "fact");
    try writer.writeInt(i64, 77);
    try writer.writeInt(i32, 1001);
    try writer.writeInt(i64, 88);
    try words(writer, &.{ 0x0e8e37e5, 3, 1002, 3600 });
    try writer.writeString("en");
    try words(writer, &.{ 0xbaf39d8b, 3 });
    try writer.writeVectorHeader(1);
    try words(writer, &.{ 0x467a0766, 0x744694e0 });
    try writer.writeString("rich body");
    try emptyVector(writer);
    try emptyVector(writer);
}

test "rich replies embedded media quote and every newly supported message metadata align" {
    var storage: [2048]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try richMessageWire(&writer);
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const value = (try updates.Message.decodePrefix(&reader, .{})).text;
    try reader.finish();
    try std.testing.expect(value.out and value.offline and value.video_processing_pending);
    try std.testing.expect(value.paid_suggested_post_stars and value.paid_suggested_post_ton);
    try std.testing.expectEqualStrings("admin", value.from_rank.?);
    try std.testing.expectEqual(@as(?i64, 33), value.via_business_bot_id);
    try std.testing.expectEqual(@as(i64, 44), value.guestchat_via_from.?.user);
    try std.testing.expectEqual(@as(?i32, 3), value.from_boosts_applied);
    const reply = value.reply_to.?.message;
    try std.testing.expect(reply.reply_to_scheduled and reply.forum_topic);
    try std.testing.expect(reply.quote and reply.reply_to_ephemeral);
    try std.testing.expectEqual(@as(?i32, 41), reply.message_id);
    try std.testing.expectEqual(@as(?i32, 40), reply.top_id);
    try std.testing.expectEqual(@as(?i32, 2), reply.quote_offset);
    try std.testing.expectEqual(@as(?i32, 7), reply.todo_item_id);
    try std.testing.expectEqualStrings("option", reply.poll_option.?);
    try std.testing.expect((try reply.reply_media.?.value()) == .messageMediaEmpty);
    var quote = reply.quote_rich.?.iterator();
    const rich_quote = (try quote.next()).?.textPlain.text;
    try std.testing.expectEqualStrings("rich quote", rich_quote);
    try expectBorrowed(body, rich_quote);
    const fact = try value.factcheck.?.value();
    try std.testing.expectEqualStrings("GB", fact.country.?);
    try std.testing.expectEqualStrings("fact", fact.text.?.text);
    try std.testing.expectEqual(@as(i64, 77), fact.hash);
    try std.testing.expectEqual(@as(?i32, 1001), value.report_delivery_until_date);
    try std.testing.expectEqual(@as(?i64, 88), value.paid_message_stars);
    try std.testing.expectEqual(
        @as(?i32, 1002),
        (try value.suggested_post.?.value()).schedule_date,
    );
    try std.testing.expectEqual(@as(?i32, 3600), value.schedule_repeat_period);
    try std.testing.expectEqualStrings("en", value.summary_from_language.?);
    var blocks = (try value.rich_message.?.value()).blocks.iterator();
    const rich_body = (try blocks.next()).?.pageBlockParagraph.text.textPlain.text;
    try std.testing.expectEqualStrings("rich body", rich_body);
    try expectBorrowed(body, rich_body);
    try expectTruncations(updates.Message, body);

    reader = .{ .input = body };
    try std.testing.expectError(
        error.DepthLimit,
        updates.Message.decodePrefix(&reader, .{ .max_depth = 1 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    reader = .{ .input = body };
    try std.testing.expectError(
        error.LengthLimit,
        updates.Message.decodePrefix(&reader, .{ .max_vector_items = 0 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "service action other validates borrowed group creation and reactions" {
    var storage: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try words(&writer, &.{ 0x7a800e0a, (1 << 9) | (1 << 20) | (1 << 25), 42 });
    try peer(&writer, 0x36c6019a, 100);
    try words(&writer, &.{ 1000, 0xbd47cbad });
    try writer.writeString("Group");
    try writer.writeVectorHeader(1);
    try writer.writeInt(i64, 11);
    try words(&writer, &.{ 0x0a339f0b, 0 });
    try emptyVector(&writer);
    try writer.writeInt(i32, 60);
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const value = (try updates.Message.decodePrefix(&reader, .{})).service;
    try reader.finish();
    try std.testing.expect(value.reactions_are_possible);
    const action = (try value.action.other.value()).messageActionChatCreate;
    try std.testing.expectEqualStrings("Group", action.title);
    try expectBorrowed(body, action.title);
    var users = action.users.iterator();
    try std.testing.expectEqual(@as(i64, 11), (try users.next()).?);
    try std.testing.expect((try users.next()) == null);
    try std.testing.expectEqual(@as(u32, 0), (try value.reactions.?.value()).results.count);
    try std.testing.expectEqual(@as(?i32, 60), value.ttl_period);
    try expectTruncations(updates.Message, body);
}

fn decodedOther(value: api.full.Update, storage: []u8) !updates.Update {
    var writer: tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    const decoded = try updates.Update.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expect(decoded == .other);
    try expectBorrowed(try writer.written(), decoded.other.bytes);
    return decoded;
}

test "other update cursors distinguish global pts channel pts qts and unordered families" {
    var storage: [2048]u8 = undefined;
    const empty_ids = try response.Vector(i32).fromSlice(&.{}, .{});
    const global = try decodedOther(.{ .updatePinnedMessages = .{
        .flags = 1,
        .pinned = true,
        .peer = .{ .peerChannel = .{ .channel_id = 99 } },
        .messages = empty_ids,
        .pts = 17,
        .pts_count = 2,
    } }, &storage);
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .pts = .{ .pts = 17, .count = 2 } },
        try global.cursor(),
    );
    const channel = try decodedOther(.{ .updatePinnedChannelMessages = .{
        .flags = 0,
        .channel_id = 99,
        .messages = empty_ids,
        .pts = 18,
        .pts_count = 3,
    } }, &storage);
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .channel = .{ .id = 99, .pts = 18, .count = 3 } },
        try channel.cursor(),
    );
    const inbox = try decodedOther(.{ .updateReadChannelInbox = .{
        .flags = 0,
        .channel_id = 99,
        .max_id = 42,
        .still_unread_count = 1,
        .pts = 19,
    } }, &storage);
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .channel = .{ .id = 99, .pts = 19, .count = 0 } },
        try inbox.cursor(),
    );
    const participant = try decodedOther(.{ .updateChannelParticipant = .{
        .flags = 0,
        .channel_id = 99,
        .date = 1000,
        .actor_id = 11,
        .user_id = 22,
        .qts = 23,
    } }, &storage);
    try std.testing.expectEqualDeep(updates.Update.Cursor{ .qts = 23 }, try participant.cursor());
    const typing = try decodedOther(.{ .updateUserTyping = .{
        .flags = 0,
        .user_id = 11,
        .action = .{ .sendMessageUploadPhotoAction = .{ .progress = 70 } },
    } }, &storage);
    try std.testing.expectEqual(
        @as(i32, 70),
        (try typing.other.value()).updateUserTyping.action.sendMessageUploadPhotoAction.progress,
    );
    try std.testing.expect((try typing.cursor()) == .none);
    const too_long: updates.Update = .{ .channel_too_long = .{ .channel_id = 99, .pts = 50 } };
    try std.testing.expect((try too_long.cursor()) == .none);
}

test "existing update cursors retain global qts and channel ordering contracts" {
    const empty: updates.Message = .{ .empty = .{ .id = 42, .peer = .{ .channel = 99 } } };
    const global: updates.Update = .{ .new_message = .{
        .message = empty,
        .pts = 17,
        .pts_count = 1,
    } };
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .pts = .{ .pts = 17, .count = 1 } },
        try global.cursor(),
    );
    const channel: updates.Update = .{ .new_channel_message = .{
        .message = empty,
        .pts = 18,
        .pts_count = 2,
    } };
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .channel = .{ .id = 99, .pts = 18, .count = 2 } },
        try channel.cursor(),
    );
    const invalid: updates.Update = .{ .new_channel_message = .{
        .message = .{ .empty = .{ .id = 42, .peer = null } },
        .pts = 19,
        .pts_count = 1,
    } };
    try std.testing.expectError(error.InvalidFlags, invalid.cursor());
    const qts: updates.Update = .{ .bot_message_reactions = .{
        .peer = .{ .channel = 99 },
        .msg_id = 42,
        .date = 1000,
        .reactions = try response.Vector(api.full.ReactionCount).fromSlice(&.{}, .{}),
        .qts = 20,
    } };
    try std.testing.expectEqualDeep(updates.Update.Cursor{ .qts = 20 }, try qts.cursor());
}

test "other known families validate complete payloads flags bounds and truncations atomically" {
    var storage: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try writer.writeInt(u32, 0xb9cfc48d); // updateBotCallbackQuery
    try writer.writeInt(u32, 1);
    try writer.writeInt(i64, 11);
    try writer.writeInt(i64, 22);
    try peer(&writer, 0x59511722, 33);
    try writer.writeInt(i32, 42);
    try writer.writeInt(i64, 44);
    try writer.writeBytes("callback");
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const value = try updates.Update.decodePrefix(&reader, .{});
    try reader.finish();
    const callback = (try value.other.value()).updateBotCallbackQuery;
    try std.testing.expectEqualStrings("callback", callback.data.?);
    try expectBorrowed(body, callback.data.?);
    try std.testing.expect((try value.cursor()) == .none);
    try expectTruncations(updates.Update, body);

    reader = .{ .input = body };
    try std.testing.expectError(
        error.LengthLimit,
        updates.Update.decodePrefix(&reader, .{ .max_blob_bytes = 7 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    try std.testing.expectError(
        error.DepthLimit,
        updates.Update.decodePrefix(&reader, .{ .max_depth = 0 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    storage[7] |= 0x80;
    try std.testing.expectError(error.UnknownFlags, updates.Update.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    storage[0] ^= 1;
    try std.testing.expectError(
        error.UnexpectedConstructor,
        updates.Update.decodePrefix(&reader, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "cursor propagates revalidation errors after borrowed update storage changes" {
    var storage: [128]u8 = undefined;
    const value = try decodedOther(.{ .updateBotStopped = .{
        .user_id = 11,
        .date = 1000,
        .stopped = true,
        .qts = 20,
    } }, &storage);
    try std.testing.expectEqualDeep(updates.Update.Cursor{ .qts = 20 }, try value.cursor());
    // A caller must copy an object before reusing its receive buffer.
    storage[16] = 0;
    try std.testing.expectError(error.UnexpectedConstructor, value.cursor());
}

test "other updates in full and combined containers preserve following updates and dates" {
    for ([_]u32{ 0x74ae4240, 0x725b04c3 }) |tag| {
        var storage: [512]u8 = undefined;
        var writer: tl.Writer = .{ .output = &storage };
        try writer.writeInt(u32, tag);
        try writer.writeVectorHeader(2);
        try words(&writer, &.{ 0xebe46819, 7, 999 });
        try writer.writeString("notice");
        try writer.writeString("notification");
        try remainingMedia(&writer, .game);
        try emptyVector(&writer);
        try words(&writer, &.{ 0x4e90bfd6, 42 });
        try writer.writeInt(i64, 123);
        try emptyVector(&writer);
        try writer.writeVectorHeader(1);
        try groupWire(&writer);
        try writer.writeInt(i32, 1000);
        if (tag == 0x725b04c3) try writer.writeInt(i32, 6);
        try writer.writeInt(i32, 7);
        const body = try writer.written();
        const decoded = try updates.Updates.decode(body, .{});
        const container = switch (decoded) {
            .updates, .combined => |v| v,
            else => return error.WrongContainer,
        };
        var events = container.updates.iterator();
        const first = (try events.next()).?;
        const notice = (try first.other.value()).updateServiceNotification;
        try std.testing.expectEqualStrings("notification", notice.message);
        try expectBorrowed(body, notice.message);
        try std.testing.expectEqualStrings("Game", notice.media.messageMediaGame.game.title);
        try std.testing.expect((try first.cursor()) == .none);
        try std.testing.expectEqual(@as(i64, 123), (try events.next()).?.message_id.random_id);
        try std.testing.expect((try events.next()) == null);
        var chats = container.chats.iterator();
        try std.testing.expectEqual(@as(i64, 100), (try chats.next()).?.group.id);
        try std.testing.expect((try chats.next()) == null);
        try std.testing.expectEqual(@as(i32, 1000), container.date);
        try std.testing.expectEqual(@as(i32, 7), container.seq);
        try expectTruncations(updates.Updates, body);
    }
}

test "community chat variants validate complete generated payloads and remain distinct" {
    var storage: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try words(&writer, &.{ 0x65efe954, 1 << 13, 1 << 20 });
    try writer.writeInt(i64, 100);
    try writer.writeInt(i64, 200);
    try writer.writeString("Community");
    try words(&writer, &.{ 0x37c1011c, 1000 });
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const value = try updates.Chat.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expect(value.community.collapsed_in_dialogs);
    try std.testing.expectEqual(@as(i64, 100), value.community.id);
    try std.testing.expectEqual(@as(?i64, 200), value.community.access_hash);
    try std.testing.expectEqualStrings("Community", value.community.title);
    try expectBorrowed(body, value.community.title);
    try std.testing.expect(!value.isChannel());
    try expectTruncations(updates.Chat, body);

    writer = .{ .output = &storage };
    try words(&writer, &.{ 0xfd3cdab8, 0 });
    try writer.writeInt(i64, 100);
    try writer.writeString("Forbidden");
    reader = .{ .input = try writer.written() };
    const forbidden = (try updates.Chat.decodePrefix(&reader, .{})).community_forbidden;
    try reader.finish();
    try std.testing.expectEqual(@as(i64, 100), forbidden.id);
    try std.testing.expect(forbidden.access_hash == null);
    try std.testing.expectEqualStrings("Forbidden", forbidden.title);
}

test "layer 234 widget and transcription updates expose borrowed payloads and correct cursors" {
    var storage: [512]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try words(&writer, &.{ 0xbbb078dd, 3 }); // updateMessageWidgetData
    try peer(&writer, 0x59511722, 100);
    try writer.writeInt(i32, 42);
    try writer.writeString("public");
    try writer.writeInt(i64, 123);
    try writer.writeString("chat");
    try words(&writer, &.{ 17, 2 });
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const decoded = try updates.Update.decodePrefix(&reader, .{});
    try reader.finish();
    const widget = (try decoded.other.value()).updateMessageWidgetData;
    try std.testing.expectEqualStrings("public", widget.public_data.?);
    try expectBorrowed(body, widget.public_data.?);
    try std.testing.expectEqual(@as(?i64, 123), widget.public_data_hash);
    try std.testing.expectEqualStrings("chat", widget.chat_data.?);
    try expectBorrowed(body, widget.chat_data.?);
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .pts = .{ .pts = 17, .count = 2 } },
        try decoded.cursor(),
    );
    const sync = @import("update_sync.zig");
    var state: sync.State = .{ .pts = 15, .qts = 4, .date = 1000, .seq = 3, .unread_count = 0 };
    try std.testing.expectEqual(sync.Decision.apply, try sync.advanceUpdate(&state, decoded));
    try std.testing.expectEqual(@as(i32, 17), state.pts);
    try std.testing.expectEqual(@as(i32, 4), state.qts);
    try expectTruncations(updates.Update, body);

    // A missing public_data_hash must not publish even the leading pts metadata.
    reader = .{ .input = body[0..32] };
    const initial_state = state;
    try std.testing.expectError(error.EndOfInput, updates.Update.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    try std.testing.expectEqualDeep(initial_state, state);
    std.mem.writeInt(u32, storage[4..8], 4, .little);
    reader = .{ .input = body };
    try std.testing.expectError(error.UnknownFlags, updates.Update.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);

    writer.position = 0;
    try words(&writer, &.{ 0x734c2e7b, 1 }); // updateTranscribedAudioFile has no pts or qts.
    try writer.writeInt(i64, 123);
    try writer.writeString("transcript");
    reader = .{ .input = try writer.written() };
    const transcription = try updates.Update.decodePrefix(&reader, .{});
    try reader.finish();
    const audio = (try transcription.other.value()).updateTranscribedAudioFile;
    try std.testing.expect(audio.pending);
    try std.testing.expectEqual(@as(i64, 123), audio.transcription_id);
    try std.testing.expectEqualStrings("transcript", audio.text);
    try expectBorrowed(reader.input, audio.text);
    try std.testing.expect((try transcription.cursor()) == .none);
    try std.testing.expectEqual(sync.Decision.apply, try sync.advanceUpdate(&state, transcription));
    try std.testing.expectEqualDeep(initial_state, state);
    try expectTruncations(updates.Update, try writer.written());
}

test "layer 234 widget media rejects unknown flags and payload limits before publication" {
    var storage: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try mediaMessage(&writer, .widget);
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    try std.testing.expectError(
        error.LengthLimit,
        updates.Message.decodePrefix(&reader, .{ .max_blob_bytes = 1 }),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    // Message header, peer, date and padded caption precede the media flags.
    std.mem.writeInt(u32, storage[44..48], 1 << 6, .little);
    try std.testing.expectError(error.UnknownFlags, updates.Message.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "channel widget pts never advances the global recovery cursor" {
    var storage: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try words(&writer, &.{ 0xbbb078dd, 0 }); // updateMessageWidgetData without data fields
    try peer(&writer, 0xa2a5371e, 99); // peerChannel
    try words(&writer, &.{ 42, 17, 2 }); // msg_id, pts, pts_count
    const body = try writer.written();
    var reader: tl.Reader = .{ .input = body };
    const update = try updates.Update.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expectEqualDeep(
        updates.Update.Cursor{ .channel = .{ .id = 99, .pts = 17, .count = 2 } },
        try update.cursor(),
    );

    const sync = @import("update_sync.zig");
    var global: sync.State = .{
        .pts = 15,
        .qts = 4,
        .date = 1000,
        .seq = 3,
        .unread_count = 0,
    };
    const before = global;
    try std.testing.expectEqual(sync.Decision.apply, try sync.advanceUpdate(&global, update));
    try std.testing.expectEqualDeep(before, global);
}
