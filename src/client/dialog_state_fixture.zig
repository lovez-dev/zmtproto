//! Dialog state RPCs on the restored connection. The next interaction must follow
//! immediately after the last user request, or after no requests at all for Bots.
const std = @import("std");
const testing = std.testing;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const Peer = zmt.api.messages.InputPeer;
const Writer = zmt.tl.Writer;

const user: Peer = .{ .user = .{ .id = 201, .access_hash = -78 } };
const channel: Peer = .{ .channel = .{ .id = 301, .access_hash = -302 } };
const topic_id = 33;
const yes: u32 = 0x997275b5;
const no: u32 = 0xbc799737;
const account_read: full.MessagesAffectedMessages = .{ .pts = 18, .pts_count = 1 };
const mentions: full.MessagesAffectedHistory = .{ .pts = 90, .pts_count = 2, .offset = 7 };
const reactions: full.MessagesAffectedHistory = .{ .pts = 21, .pts_count = 3, .offset = 2 };

const Step = enum {
    account_history,
    channel_history,
    discussion,
    mark,
    clear,
    topic_mentions,
    dialog_reactions,
    dialog_settings,
    topic_settings,
    update_topic,
    reset_dialog,
};
const steps = std.enums.values(Step);

pub fn count(bot: bool) usize {
    return if (bot) 0 else steps.len;
}

fn checkTopic(peer: full.InputNotifyPeer) !void {
    try testing.expect(peer == .inputNotifyForumTopic);
    try testing.expectEqual(topic_id, peer.inputNotifyForumTopic.top_msg_id);
    try testing.expectEqualDeep(channel.toTl(), peer.inputNotifyForumTopic.peer);
}

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    const step = steps[index];
    switch (step) {
        .account_history => {
            const query = try full.MessagesReadHistory.decode(body, .{});
            try testing.expectEqualDeep(user.toTl(), query.peer);
            try testing.expectEqual(19, query.max_id);
            try account_read.encode(writer);
        },
        .channel_history => {
            const query = try full.ChannelsReadHistory.decode(body, .{});
            try testing.expect(query.channel == .inputChannel);
            const input = query.channel.inputChannel;
            try testing.expectEqual(channel.channel.id, input.channel_id);
            try testing.expectEqual(channel.channel.access_hash, input.access_hash);
            try testing.expectEqual(42, query.max_id);
            try writer.writeInt(u32, no);
        },
        .discussion => {
            const query = try full.MessagesReadDiscussion.decode(body, .{});
            try testing.expectEqualDeep(channel.toTl(), query.peer);
            try testing.expectEqual(topic_id, query.msg_id);
            try testing.expectEqual(41, query.read_max_id);
            try writer.writeInt(u32, yes);
        },
        .mark, .clear => {
            const query = try full.MessagesMarkDialogUnread.decode(body, .{});
            try testing.expectEqual(step == .mark, query.unread);
            try testing.expect(query.parent_peer == null and query.peer == .inputDialogPeer);
            try testing.expectEqualDeep(user.toTl(), query.peer.inputDialogPeer.peer);
            try writer.writeInt(u32, if (step == .mark) no else yes);
        },
        .topic_mentions => {
            const query = try full.MessagesReadMentions.decode(body, .{});
            try testing.expectEqualDeep(channel.toTl(), query.peer);
            try testing.expectEqual(topic_id, query.top_msg_id.?);
            try mentions.encode(writer);
        },
        .dialog_reactions => {
            const query = try full.MessagesReadReactions.decode(body, .{});
            try testing.expectEqualDeep(user.toTl(), query.peer);
            try testing.expect(query.top_msg_id == null and query.saved_peer_id == null);
            try reactions.encode(writer);
        },
        .dialog_settings => {
            const query = try full.AccountGetNotifySettings.decode(body, .{});
            try testing.expect(query.peer == .inputNotifyPeer);
            try testing.expectEqualDeep(user.toTl(), query.peer.inputNotifyPeer.peer);
            try (full.PeerNotifySettings{ .flags = 0 }).encode(writer);
        },
        .topic_settings => {
            const query = try full.AccountGetNotifySettings.decode(body, .{});
            try checkTopic(query.peer);
            try (full.PeerNotifySettings{
                .flags = 0x22,
                .silent = false,
                .other_sound = .{ .notificationSoundLocal = .{
                    .title = "Synthetic",
                    .data = "sample",
                } },
            }).encode(writer);
        },
        .update_topic => {
            const query = try full.AccountUpdateNotifySettings.decode(body, .{});
            try checkTopic(query.peer);
            try testing.expectEqual(5, query.settings.flags);
            try testing.expect(!query.settings.show_previews.?);
            try testing.expectEqual(0, query.settings.mute_until.?);
            try testing.expect(query.settings.silent == null);
            try writer.writeInt(u32, no);
        },
        .reset_dialog => {
            const query = try full.AccountUpdateNotifySettings.decode(body, .{});
            try testing.expect(query.peer == .inputNotifyPeer);
            try testing.expectEqualDeep(user.toTl(), query.peer.inputNotifyPeer.peer);
            try testing.expectEqual(0, query.settings.flags);
            try writer.writeInt(u32, yes);
        },
    }
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [256]u8 = undefined;
    if (bot) {
        const denied = error.UserAccountRequired;
        try testing.expectError(denied, session.readHistory(user, 19, deadline));
        try testing.expectError(denied, session.readHistory(channel, 42, deadline));
        try testing.expectError(denied, session.readDiscussion(channel, topic_id, 41, deadline));
        try testing.expectError(denied, session.markDialogUnread(user, true, deadline));
        try testing.expectError(denied, session.readMentions(.{ .peer = user }, deadline));
        try testing.expectError(denied, session.readReactions(.{ .peer = user }, deadline));
        try testing.expectError(denied, session.getNotifySettings(
            .{ .peer = user },
            &output,
            deadline,
        ));
        try testing.expectError(denied, session.updateNotifySettings(
            .{ .peer = user },
            .{ .show_previews = false },
            deadline,
        ));
        return;
    }

    try testing.expectError(error.InvalidMessageId, session.readHistory(user, 0, deadline));
    try testing.expectError(
        error.InvalidMessageId,
        session.readDiscussion(channel, 0, 41, deadline),
    );
    try testing.expectError(
        error.InvalidPeer,
        session.markDialogUnread(.{ .chat = 0 }, true, deadline),
    );
    try testing.expectError(error.InvalidMessageId, session.readMentions(.{
        .peer = channel,
        .top_msg_id = 0,
    }, deadline));
    try testing.expectError(error.InvalidPeer, session.getNotifySettings(
        .{ .peer = .{ .chat = -1 } },
        &output,
        deadline,
    ));
    try testing.expectError(error.InvalidMuteUntil, session.updateNotifySettings(
        .{ .peer = user },
        .{ .mute_until = -1 },
        deadline,
    ));
    try testing.expectError(error.RpcTimeout, session.updateNotifySettings(
        .{ .peer = user },
        .{ .show_previews = false },
        session.now(),
    ));

    const local = try session.readHistory(user, 19, deadline);
    try testing.expect(local == .account);
    try testing.expectEqual(account_read, local.account);
    const group = try session.readHistory(channel, 42, deadline);
    try testing.expect(group == .channel and !group.channel);
    try testing.expect(try session.readDiscussion(channel, topic_id, 41, deadline));
    try testing.expect(!try session.markDialogUnread(user, true, deadline));
    try testing.expect(try session.markDialogUnread(user, false, deadline));

    // Both positive offsets must be returned without issuing another request.
    try testing.expectEqual(mentions, try session.readMentions(.{
        .peer = channel,
        .top_msg_id = topic_id,
    }, deadline));
    try testing.expectEqual(reactions, try session.readReactions(.{ .peer = user }, deadline));

    const defaults = try session.getNotifySettings(.{ .peer = user }, &output, deadline);
    try testing.expect(defaults.show_previews == null and defaults.silent == null);
    const topic = try session.getNotifySettings(.{
        .peer = channel,
        .top_msg_id = topic_id,
    }, &output, deadline);
    try testing.expect(!topic.silent.? and topic.show_previews == null);
    try testing.expect(!try session.updateNotifySettings(
        .{ .peer = channel, .top_msg_id = topic_id },
        .{ .show_previews = false, .mute_until = 0 },
        deadline,
    ));
    const sound = topic.other_sound.?.notificationSoundLocal;
    try testing.expect(zmt.mtproto.incoming.overlaps(sound.data, &output));
    try testing.expectEqualStrings("sample", sound.data);
    try testing.expect(try session.updateNotifySettings(.{ .peer = user }, .{}, deadline));
}
