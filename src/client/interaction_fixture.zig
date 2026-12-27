//! The restored loopback server expects exactly one request per step. Distinct pin
//! IDs let it detect a retried mutation after a timeout or an explicit rejection.
const std = @import("std");
const testing = std.testing;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const Writer = zmt.tl.Writer;

const peer: zmt.api.messages.InputPeer = .{ .user = .{ .id = 201, .access_hash = -78 } };
const target: full.Peer = .{ .peerUser = .{ .user_id = 201 } };
const emoji = "\u{1f44d}";
const reaction: full.Reaction = .{ .reactionEmoji = .{ .emoticon = emoji } };
const offset = "next:2";

const Step = enum {
    react,
    clear,
    timeout,
    rejected,
    pin,
    unpin,
    typing,
    cancel,
    refresh,
    list,
    more,
};
const shared = [_]Step{ .react, .clear, .timeout, .rejected, .pin, .unpin, .typing, .cancel };
const steps = shared ++ [_]Step{ .refresh, .list, .more };

pub fn count(bot: bool) usize {
    return if (bot) shared.len else steps.len;
}

fn checkPeer(input: full.InputPeer) !void {
    try testing.expect(input == .inputPeerUser);
    try testing.expectEqual(peer.user.id, input.inputPeerUser.user_id);
    try testing.expectEqual(peer.user.access_hash, input.inputPeerUser.access_hash);
}

fn updates(writer: *Writer, item: full.Update) !void {
    try (full.Updates{ .updates = .{
        .updates = try full.Vector(full.Update).fromSlice(&.{item}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .date = 1006,
        .seq = 0,
    } }).encode(writer);
}

fn answerReaction(body: []const u8, writer: *Writer, clear: bool) !void {
    const query = try full.MessagesSendReaction.decode(body, .{});
    try checkPeer(query.peer);
    try testing.expect(query.msg_id == 19 and !query.big and !query.add_to_recent);
    if (clear) {
        try testing.expect(query.reaction == null);
    } else {
        var items = query.reaction.?.iterator();
        const item = (try items.next()).?;
        try testing.expectEqualStrings(emoji, item.reactionEmoji.emoticon);
        try testing.expect(try items.next() == null);
    }

    try answerSnapshot(writer, clear);
}

fn answerSnapshot(writer: *Writer, clear: bool) !void {
    const totals = [_]full.ReactionCount{.{
        .flags = 1,
        .chosen_order = 0,
        .reaction = reaction,
        .count = 1,
    }};
    const values = if (clear) totals[0..0] else totals[0..];
    try updates(writer, .{ .updateMessageReactions = .{
        .flags = 0,
        .peer = target,
        .msg_id = 19,
        .reactions = .{
            .flags = 0,
            .results = try full.Vector(full.ReactionCount).fromSlice(values, .{}),
        },
    } });
}

fn answerList(body: []const u8, writer: *Writer, more: bool) !void {
    const query = try full.MessagesGetMessageReactionsList.decode(body, .{});
    try checkPeer(query.peer);
    try testing.expect(query.id == 19 and query.limit == 5 and query.reaction == null);
    if (more) {
        try testing.expectEqualStrings(offset, query.offset.?);
    } else {
        try testing.expect(query.offset == null);
    }
    const item: full.MessagePeerReaction = .{
        .flags = 0,
        .peer_id = .{ .peerUser = .{ .user_id = if (more) 201 else 200 } },
        .date = 1006,
        .reaction = reaction,
    };
    try (full.MessagesMessageReactionsList{
        .flags = if (more) 0 else 1,
        .count = 2,
        .reactions = try full.Vector(full.MessagePeerReaction).fromSlice(&.{item}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .next_offset = if (more) null else offset,
    }).encode(writer);
}

const Reply = enum { send, withhold };

pub fn answer(index: usize, body: []const u8, writer: *Writer) !Reply {
    const step = steps[index];
    switch (step) {
        .react, .clear => try answerReaction(body, writer, step == .clear),
        .timeout, .rejected, .pin, .unpin => {
            const query = try full.MessagesUpdatePinnedMessage.decode(body, .{});
            try checkPeer(query.peer);
            try testing.expect(!query.pm_oneside);
            try testing.expectEqual(step == .pin, query.silent);
            try testing.expectEqual(step == .unpin, query.unpin);
            if (step == .timeout) {
                try testing.expectEqual(21, query.id);
                return .withhold;
            }
            if (step == .rejected) {
                try testing.expectEqual(22, query.id);
                try writer.writeInt(u32, 0x2144ca19); // rpc_error
                try writer.writeInt(i32, 400);
                try writer.writeString("MESSAGE_ID_INVALID");
                return .send;
            }
            try testing.expectEqual(19, query.id);
            try updates(writer, .{ .updatePinnedMessages = .{
                .flags = @intFromBool(step == .pin),
                .pinned = step == .pin,
                .peer = target,
                .messages = try full.Vector(i32).fromSlice(&.{19}, .{}),
                .pts = if (step == .pin) 17 else 18,
                .pts_count = 1,
            } });
        },
        .typing, .cancel => {
            const query = try full.MessagesSetTyping.decode(body, .{});
            try checkPeer(query.peer);
            try testing.expect(query.top_msg_id == null);
            if (step == .typing) {
                try testing.expect(query.action == .sendMessageTypingAction);
                try writer.writeInt(u32, 0x997275b5); // boolTrue
            } else {
                try testing.expect(query.action == .sendMessageCancelAction);
                try writer.writeInt(u32, 0xbc799737); // boolFalse
            }
        },
        .refresh => {
            const query = try full.MessagesGetMessagesReactions.decode(body, .{});
            try checkPeer(query.peer);
            var ids = query.id.iterator();
            try testing.expectEqual(20, (try ids.next()).?);
            try testing.expectEqual(19, (try ids.next()).?);
            try testing.expect(try ids.next() == null);
            try answerSnapshot(writer, true);
        },
        .list, .more => try answerList(body, writer, step == .more),
    }
    return .send;
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [256]u8 = undefined;
    if (bot) {
        try testing.expectError(
            error.UserAccountRequired,
            session.refreshReactions(peer, &.{19}, deadline),
        );
        try testing.expectError(error.UserAccountRequired, session.getMessageReactions(.{
            .peer = peer,
            .message_id = 19,
            .limit = 5,
        }, &output, deadline));
        try testing.expectError(error.UserAccountRequired, session.pinMessage(.{
            .peer = peer,
            .message_id = 19,
            .local_only = true,
        }, deadline));
    }
    try testing.expectError(error.InvalidMessageId, session.unpinMessage(peer, 0, deadline));
    try testing.expectError(error.RpcTimeout, session.sendChatAction(.{
        .peer = peer,
        .action = .typing,
    }, session.now()));

    try session.sendReaction(.{
        .peer = peer,
        .message_id = 19,
        .reactions = &.{.{ .emoji = emoji }},
    }, deadline);
    try session.sendReaction(.{ .peer = peer, .message_id = 19, .reactions = &.{} }, deadline);

    const until = session.now() + 100 * std.time.ns_per_ms;
    try testing.expectError(error.RpcTimeout, session.pinMessage(.{
        .peer = peer,
        .message_id = 21,
    }, until));
    try testing.expectEqual(0, session.client.rpc.?.pendingCount());
    try testing.expectError(error.RpcError, session.pinMessage(.{
        .peer = peer,
        .message_id = 22,
    }, deadline));
    try testing.expectEqual(@as(?i32, 400), session.client.last_rpc_error);
    const failure = session.lastRpcFailure() orelse return error.MissingRpcFailure;
    try testing.expectEqual(.invalid_request, failure.kind);
    try testing.expectError(error.InvalidMessageId, session.unpinMessage(peer, 0, deadline));
    try testing.expect(session.lastRpcFailure() == null);
    try session.pinMessage(.{ .peer = peer, .message_id = 19, .silent = true }, deadline);
    try testing.expect(session.lastRpcFailure() == null);
    try testing.expectEqual(400, failure.code);
    try session.unpinMessage(peer, 19, deadline);

    try testing.expect(try session.sendChatAction(.{ .peer = peer, .action = .typing }, deadline));
    try testing.expect(!try session.sendChatAction(.{ .peer = peer, .action = .cancel }, deadline));
    if (bot) return;

    try testing.expectError(
        error.DuplicateMessageId,
        session.refreshReactions(peer, &.{ 19, 19 }, deadline),
    );
    try session.refreshReactions(peer, &.{ 20, 19 }, deadline);

    @memcpy(output[0..emoji.len], emoji);
    try testing.expectError(error.AliasedBuffers, session.getMessageReactions(.{
        .peer = peer,
        .message_id = 19,
        .filter = .{ .emoji = output[0..emoji.len] },
    }, &output, deadline));
    const first = try session.getMessageReactions(.{
        .peer = peer,
        .message_id = 19,
        .limit = 5,
    }, &output, deadline);
    try testing.expect(first.count == 2 and first.reactions.count == 1);
    var initial = first.reactions.iterator();
    try testing.expectEqual(200, (try initial.next()).?.peer_id.peerUser.user_id);
    const last = try session.getMessageReactions(first.next.?, &output, deadline);
    try testing.expect(last.count == 2 and last.reactions.count == 1 and last.next == null);
    var remaining = last.reactions.iterator();
    const final = (try remaining.next()).?;
    try testing.expectEqual(201, final.peer_id.peerUser.user_id);
    try testing.expectEqualStrings(emoji, final.reaction.reactionEmoji.emoticon);
}
