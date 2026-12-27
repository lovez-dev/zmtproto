//! The encrypted peer expects only the calls permitted for the current account.
//! An unexpected request from a locally rejected operation breaks the sequence.
const testing = @import("std").testing;
const zmt = @import("zmtproto");
const integration = @import("zmtproto_mox");
const full = zmt.api.full;
const Writer = zmt.tl.Writer;

const peer: zmt.api.messages.InputPeer = .{ .user = .{ .id = 201, .access_hash = -78 } };
const schedule_date: i32 = 2_100_000_000;
const commands = [_]full.BotCommand{
    .{ .flags = 0, .command = "start", .description = "Start" },
    .{ .flags = 1, .ephemeral = true, .command = "help", .description = "Help" },
};
const yes: u32 = 0x997275b5;
const no: u32 = 0xbc799737;

const Step = enum {
    rich,
    poll,
    schedule,
    queue,
    publish,
    remove,
    vote,
    refresh,
    close,
    callback,
    article,
    set,
    get,
    reset,
};

fn steps(bot: bool) []const Step {
    return if (bot)
        &.{ .rich, .poll, .close, .callback, .article, .set, .get, .reset }
    else
        &.{ .rich, .poll, .schedule, .queue, .publish, .remove, .vote, .refresh, .close };
}

pub fn count(bot: bool) usize {
    return steps(bot).len;
}

fn receipt(writer: *Writer, id: i32, random_id: i64) !void {
    const update: full.Update = .{ .updateMessageID = .{ .id = id, .random_id = random_id } };
    try batch(writer, &.{update});
}

fn batch(writer: *Writer, items: []const full.Update) !void {
    try (full.Updates{ .updates = .{
        .updates = try full.Vector(full.Update).fromSlice(items, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .date = 1007,
        .seq = 0,
    } }).encode(writer);
}

fn checkText(query: full.MessagesSendMessage, keyboard: bool) !void {
    try testing.expectEqualDeep(peer.toTl(), query.peer);
    try testing.expectEqualStrings("\u{1d11e} Hello world", query.message);
    var entities = query.entities.?.iterator();
    const bold = (try entities.next()).?.messageEntityBold;
    try testing.expect(bold.offset == 3 and bold.length == 5);
    const link = (try entities.next()).?.messageEntityTextUrl;
    try testing.expect(link.offset == 9 and link.length == 5);
    try testing.expectEqualStrings("https://example.org", link.url);
    try testing.expect(try entities.next() == null);
    try testing.expectEqual(keyboard, query.reply_markup != null);
    if (query.reply_markup) |markup| {
        var rows = markup.replyInlineMarkup.rows.iterator();
        var buttons = (try rows.next()).?.buttons.iterator();
        const button = (try buttons.next()).?;
        try testing.expectEqualStrings("Next", button.text);
        try testing.expectEqualSlices(u8, "\x00\xff", button.type.inlineButtonTypeCallback.data);
        try testing.expect(try buttons.next() == null and try rows.next() == null);
    }
}

fn checkMenu(query: anytype) !void {
    try testing.expect(query.scope == .botCommandScopeDefault);
    try testing.expectEqualStrings("en", query.lang_code);
}

pub fn answer(index: usize, body: []const u8, writer: *Writer, bot: bool) !void {
    switch (steps(bot)[index]) {
        .rich => {
            const query = try full.MessagesSendMessage.decode(body, .{});
            try checkText(query, bot);
            try testing.expectEqual(801, query.random_id);
            try testing.expect(query.schedule_date == null);
            if (!bot) return receipt(writer, 81, query.random_id);
            try batch(writer, &.{
                .{ .updateMessageID = .{ .id = 81, .random_id = query.random_id } },
                .{ .updateBotCallbackQuery = .{
                    .flags = 1,
                    .query_id = 901,
                    .user_id = 201,
                    .peer = .{ .peerUser = .{ .user_id = 201 } },
                    .msg_id = 81,
                    .chat_instance = 31,
                    .data = "\x00\xff",
                } },
                .{ .updateBotInlineQuery = .{
                    .flags = 0,
                    .query_id = 902,
                    .user_id = 201,
                    .query = "hello",
                    .offset = "",
                } },
            });
        },
        .poll => {
            const query = try full.MessagesSendMedia.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            try testing.expectEqual(802, query.random_id);
            const poll = query.media.inputMediaPoll.poll;
            try testing.expectEqualStrings("Choose", poll.question.text);
            var items = poll.answers.iterator();
            for ([_][]const u8{ "A", "B" }) |label| {
                const item = (try items.next()).?.inputPollAnswer;
                try testing.expectEqualStrings(label, item.text.text);
            }
            try testing.expect(try items.next() == null);
            try receipt(writer, 82, query.random_id);
        },
        .schedule => {
            const query = try full.MessagesSendMessage.decode(body, .{});
            try checkText(query, false);
            try testing.expectEqual(803, query.random_id);
            try testing.expectEqual(schedule_date, query.schedule_date.?);
            try receipt(writer, 83, query.random_id);
        },
        .vote => {
            const query = try full.MessagesSendVote.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            try testing.expectEqual(82, query.msg_id);
            var options = query.options.iterator();
            try testing.expectEqualSlices(u8, "\xfe\x00", (try options.next()).?);
            try testing.expect(try options.next() == null);
            try batch(writer, &.{});
        },
        .queue => {
            const query = try full.MessagesGetScheduledHistory.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            try testing.expectEqual(0, query.hash);
            try writer.writeInt(u32, zmt.api.constructor_ids.@"messages.messages");
            try writer.writeVectorHeader(2);
            for ([_]i32{ 83, 84 }) |id| {
                try writer.writeInt(u32, zmt.api.constructor_ids.messageEmpty);
                try writer.writeInt(u32, 1);
                try writer.writeInt(i32, id);
                try writer.writeInt(u32, zmt.api.constructor_ids.peerUser);
                try writer.writeInt(i64, 201);
            }
            for (0..3) |_| try writer.writeVectorHeader(0);
        },
        inline .publish, .remove => |step| {
            const Query = if (step == .publish)
                full.MessagesSendScheduledMessages
            else
                full.MessagesDeleteScheduledMessages;
            const query = try Query.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            var items = query.id.iterator();
            try testing.expectEqual(@as(i32, if (step == .publish) 83 else 84), (try items.next()).?);
            try testing.expect(try items.next() == null);
            try batch(writer, &.{});
        },
        .refresh => {
            const query = try full.MessagesGetPollResults.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            try testing.expect(query.msg_id == 82 and query.poll_hash == 64);
            try batch(writer, &.{.{ .updateMessagePoll = .{
                .flags = 0,
                .poll_id = 810,
                .results = .{ .flags = 4, .total_voters = 1 },
            } }});
        },
        .close => {
            const query = try full.MessagesEditMessage.decode(body, .{});
            try testing.expectEqualDeep(peer.toTl(), query.peer);
            const closed = query.media.?.inputMediaPoll.poll;
            try testing.expect(query.id == 82 and closed.closed);
            try testing.expect(closed.id == 810 and closed.hash == 64);
            try batch(writer, &.{});
        },
        .callback => {
            const query = try full.MessagesSetBotCallbackAnswer.decode(body, .{});
            try testing.expect(query.query_id == 901 and query.alert and query.cache_time == 5);
            try testing.expectEqualStrings("Ready", query.message.?);
            try writer.writeInt(u32, yes);
        },
        .article => {
            const query = try full.MessagesSetInlineBotResults.decode(body, .{});
            try testing.expect(query.query_id == 902 and query.private);
            try testing.expectEqualStrings("page2", query.next_offset.?);
            var results = query.results.iterator();
            const article = (try results.next()).?.inputBotInlineResult;
            try testing.expectEqualStrings("article", article.type);
            try testing.expectEqualStrings("a1", article.id);
            try testing.expectEqualStrings("Title", article.title.?);
            const message = article.send_message.inputBotInlineMessageText;
            try testing.expect(message.no_webpage);
            try testing.expectEqualStrings("Contents", message.message);
            try testing.expect(try results.next() == null);
            try writer.writeInt(u32, no);
        },
        .set => {
            const query = try full.BotsSetBotCommands.decode(body, .{});
            try checkMenu(query);
            var items = query.commands.iterator();
            for (commands) |item| try testing.expectEqualDeep(item, (try items.next()).?);
            try testing.expect(try items.next() == null);
            try writer.writeInt(u32, yes);
        },
        .get => {
            try checkMenu(try full.BotsGetBotCommands.decode(body, .{}));
            try (try full.Vector(full.BotCommand).fromSlice(&commands, .{})).encode(writer);
        },
        .reset => {
            try checkMenu(try full.BotsResetBotCommands.decode(body, .{}));
            try writer.writeInt(u32, no);
        },
    }
}

const Capture = struct {
    callback_id: i64 = 0,
    inline_id: i64 = 0,
    polls: usize = 0,

    fn callback(raw: ?*anyopaque, value: integration.events.Callback) !void {
        const self: *Capture = @ptrCast(@alignCast(raw.?));
        try testing.expect(self.callback_id == 0 and self.inline_id == 0);
        try testing.expect(value.user_id == 201 and value.target.message.id == 81);
        try testing.expectEqualSlices(u8, "\x00\xff", value.data.?);
        self.callback_id = value.query_id;
    }

    fn inlineQuery(raw: ?*anyopaque, value: integration.events.InlineQuery) !void {
        const self: *Capture = @ptrCast(@alignCast(raw.?));
        try testing.expect(self.callback_id == 901 and self.inline_id == 0);
        try testing.expectEqualStrings("hello", value.query);
        self.inline_id = value.query_id;
    }

    fn poll(raw: ?*anyopaque, value: integration.events.Poll) !void {
        const self: *Capture = @ptrCast(@alignCast(raw.?));
        try testing.expectEqual(810, value.results.poll_id);
        try testing.expectEqual(1, (try value.results.results.value()).total_voters.?);
        self.polls += 1;
    }
};

fn close(session: anytype, deadline: u64) !void {
    const entities = try full.Vector(full.MessageEntity).fromSlice(&.{}, .{});
    const answers = [_]full.PollAnswer{
        .{ .pollAnswer = .{
            .flags = 0,
            .text = .{ .text = "A", .entities = entities },
            .option = "\xfe\x00",
        } },
        .{ .pollAnswer = .{
            .flags = 0,
            .text = .{ .text = "B", .entities = entities },
            .option = "\x03",
        } },
    };
    try session.closePoll(.{
        .peer = peer,
        .message_id = 82,
        .poll = .{
            .id = 810,
            .hash = 64,
            .flags = 0,
            .answers = try full.Vector(full.PollAnswer).fromSlice(&answers, .{}),
            .question = .{ .text = "Choose", .entities = entities },
        },
    }, deadline);
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    const original = session.handlers;
    defer session.handlers = original;
    var capture: Capture = .{};
    session.handlers = .{
        .context = &capture,
        .on_callback = Capture.callback,
        .on_inline_query = Capture.inlineQuery,
        .on_poll = Capture.poll,
    };
    var output: [256]u8 = undefined;
    var rendered: [128]u8 = undefined;
    var entities: [2]full.MessageEntity = undefined;
    const parsed = try integration.formatting.parse(
        if (bot) .html else .markdown,
        if (bot)
            "\u{1d11e} <b>Hello</b> <a href=\"https://example.org\">world</a>"
        else
            "\u{1d11e} **Hello** [world](https://example.org)",
        &rendered,
        &entities,
    );
    var request: integration.rich_text.Send = .{
        .peer = peer,
        .random_id = 801,
        .message = parsed.message,
        .entities = parsed.entities,
        .keyboard = &.{&.{.{ .text = "Next", .action = .{ .callback = "\x00\xff" } }}},
    };
    if (!bot) {
        const bot_only = error.BotAccountRequired;
        try testing.expectError(bot_only, session.sendRichText(request, deadline));
        try testing.expectError(bot_only, session.scheduleText(request, schedule_date, deadline));
        try testing.expectError(bot_only, session.answerCallback(.{ .query_id = 901 }, deadline));
        try testing.expectError(bot_only, session.answerInline(.{ .query_id = 902 }, deadline));
        try testing.expectError(bot_only, session.setBotCommands(.{
            .commands = &commands,
        }, deadline));
        try testing.expectError(bot_only, session.getBotCommands(.{}, &output, deadline));
        try testing.expectError(bot_only, session.resetBotCommands(.{}, deadline));
        request.keyboard = &.{};
    }
    try testing.expectEqual(81, try session.sendRichText(request, deadline));
    const poll = try session.sendPoll(.{
        .peer = peer,
        .random_id = 802,
        .question = "Choose",
        .answers = &.{ "A", "B" },
    }, deadline);
    try testing.expectEqual(82, poll);

    request.keyboard = &.{};
    request.random_id = 803;
    const vote: zmt.interactions.Vote = .{
        .peer = peer,
        .message_id = poll,
        .options = &.{"\xfe\x00"},
    };
    if (!bot) {
        try testing.expectError(
            error.InvalidScheduleDate,
            session.scheduleText(request, 1, deadline),
        );
        try testing.expectError(error.DuplicatePollOption, session.sendVote(.{
            .peer = peer,
            .message_id = poll,
            .options = &.{ "\xfe\x00", "\xfe\x00" },
        }, deadline));
        try testing.expectEqual(83, try session.scheduleText(request, schedule_date, deadline));
        const queue = try session.getScheduledHistory(peer, &output, deadline);
        try testing.expectEqual(2, queue.messages.count);
        try testing.expectError(
            error.DuplicateMessageId,
            session.sendScheduledMessages(peer, &.{ 83, 83 }, deadline),
        );
        try session.sendScheduledMessages(peer, &.{83}, deadline);
        try session.deleteScheduledMessages(peer, &.{84}, deadline);
        try session.sendVote(vote, deadline);
        try session.refreshPoll(.{ .peer = peer, .message_id = 82, .poll_hash = 64 }, deadline);
        try testing.expectEqual(1, capture.polls);
        return close(session, deadline);
    }

    const denied = error.UserAccountRequired;
    try testing.expectError(denied, session.scheduleText(request, schedule_date, deadline));
    try testing.expectError(denied, session.sendVote(vote, deadline));
    try testing.expectError(denied, session.getScheduledHistory(peer, &output, deadline));
    try testing.expectError(denied, session.deleteScheduledMessages(peer, &.{83}, deadline));
    try testing.expectError(denied, session.sendScheduledMessages(peer, &.{83}, deadline));
    try close(session, deadline);
    try testing.expect(try session.answerCallback(.{
        .query_id = capture.callback_id,
        .message = "Ready",
        .alert = true,
        .cache_time = 5,
    }, deadline));
    try testing.expect(!try session.answerInline(.{
        .query_id = capture.inline_id,
        .results = &.{.{
            .id = "a1",
            .title = "Title",
            .message = "Contents",
            .no_webpage = true,
        }},
        .next_offset = "page2",
    }, deadline));
    try testing.expect(try session.setBotCommands(.{
        .lang_code = "en",
        .commands = &commands,
    }, deadline));
    const menu = try session.getBotCommands(.{ .lang_code = "en" }, &output, deadline);
    try testing.expect(!try session.resetBotCommands(.{ .lang_code = "en" }, deadline));
    try testing.expect(zmt.mtproto.incoming.overlaps(menu.bytes, &output));
    var items = menu.iterator();
    for (commands) |item| try testing.expectEqualDeep(item, (try items.next()).?);
    try testing.expect(try items.next() == null);
}
