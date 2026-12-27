//! Encrypted loopback fixture for user-only reads and shared administration RPCs.
const testing = @import("std").testing;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const Writer = zmt.tl.Writer;
const InputPeer = zmt.api.messages.InputPeer;

const group: InputPeer = .{ .channel = .{ .id = 440, .access_hash = -81 } };
const applicant: InputPeer = .{ .user = .{ .id = 760, .access_hash = 64 } };

const Step = enum { topics, pending, log, ambiguous, create, edit, remove, approve, decline, defaults };

const all = [_]Step{
    .topics, .pending, .log, .ambiguous, .create, .edit, .remove, .approve, .decline, .defaults,
};

fn steps(bot: bool) []const Step {
    return if (bot) all[3..] else &all;
}

pub fn count(bot: bool) usize {
    return steps(bot).len;
}

fn updates(writer: *Writer, items: []const full.Update) !void {
    try (full.Updates{ .updates = .{
        .updates = try full.Vector(full.Update).fromSlice(items, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .date = 1007,
        .seq = 0,
    } }).encode(writer);
}

pub fn answer(index: usize, body: []const u8, writer: *Writer, bot: bool) !void {
    const step = steps(bot)[index];
    switch (step) {
        .topics => {
            const q = try full.MessagesGetForumTopics.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expectEqualStrings("About", q.q.?);
            try testing.expect(q.closed == false and q.limit == 10);
            try testing.expect(q.offset_date == 88 and q.offset_id == 23 and q.offset_topic == 20);
            const topic: full.ForumTopic = .{ .forumTopicDeleted = .{ .id = 18 } };
            try (full.MessagesForumTopics{
                .flags = 0,
                .count = 5,
                .topics = try full.Vector(full.ForumTopic).fromSlice(&.{topic}, .{}),
                .messages = try full.Vector(full.Message).fromSlice(&.{}, .{}),
                .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
                .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
                .pts = 42,
            }).encode(writer);
        },
        .pending => {
            const q = try full.MessagesGetChatInviteImporters.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expect(q.requested and q.limit == 20 and q.link == null);
            try testing.expect(q.offset_user == .inputUserEmpty and q.offset_date == 0);
            try testing.expectEqualStrings("User", q.q.?);
            const item: full.ChatInviteImporter = .{
                .flags = 1,
                .requested = true,
                .date = 91,
                .user_id = 760,
            };
            try (full.MessagesChatInviteImporters{
                .count = 1,
                .importers = try full.Vector(full.ChatInviteImporter).fromSlice(&.{item}, .{}),
                .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
            }).encode(writer);
        },
        .log => {
            const q = try full.ChannelsGetAdminLog.decode(body, .{});
            try testing.expect(q.channel.inputChannel.channel_id == 440);
            try testing.expect(q.channel.inputChannel.access_hash == -81);
            try testing.expect(q.min_id == 5 and q.max_id == 23 and q.limit == 8);
            try testing.expectEqualStrings("Join", q.q);
            const item: full.ChannelAdminLogEvent = .{
                .id = 22,
                .date = 92,
                .user_id = 760,
                .action = .{ .channelAdminLogEventActionParticipantJoin = .{} },
            };
            try (full.ChannelsAdminLogResults{
                .events = try full.Vector(full.ChannelAdminLogEvent).fromSlice(&.{item}, .{}),
                .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
                .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
            }).encode(writer);
        },
        .ambiguous => {
            const q = try full.MessagesCreateForumTopic.decode(body, .{});
            try testing.expectEqual(-619, q.random_id);
            try writer.writeInt(u32, zmt.api.constructor_ids.updateShortSentMessage);
            for ([_]i32{ 2, 124, 42, 1, 1007 }) |v| try writer.writeInt(i32, v);
        },
        .create => {
            const q = try full.MessagesCreateForumTopic.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expectEqualStrings("Topic", q.title);
            try testing.expect(q.random_id == -620 and q.icon_color == 0x6fb9f0);
            try updates(writer, &.{.{ .updateMessageID = .{ .id = 125, .random_id = -620 } }});
        },
        .edit => {
            const q = try full.MessagesEditForumTopic.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expect(q.topic_id == 125 and q.closed == false and q.icon_emoji_id == 0);
            try testing.expectEqualStrings("Reopened", q.title.?);
            try updates(writer, &.{});
        },
        .remove => {
            const q = try full.MessagesDeleteTopicHistory.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expectEqual(125, q.top_msg_id);
            try (full.MessagesAffectedHistory{
                .pts = 42,
                .pts_count = 1,
                .offset = 2,
            }).encode(writer);
        },
        .approve, .decline => {
            const q = try full.MessagesHideChatJoinRequest.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expectEqual(step == .approve, q.approved);
            try testing.expectEqual(760, q.user_id.inputUser.user_id);
            try testing.expectEqual(64, q.user_id.inputUser.access_hash);
            try updates(writer, &.{});
        },
        .defaults => {
            const q = try full.MessagesEditChatDefaultBannedRights.decode(body, .{});
            try testing.expectEqualDeep(group.toTl(), q.peer);
            try testing.expect(q.banned_rights.send_polls and q.banned_rights.manage_topics);
            try testing.expectEqual(0x40100, q.banned_rights.flags);
            try testing.expectEqual(0, q.banned_rights.until_date);
            try updates(writer, &.{});
        },
    }
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [1024]u8 = undefined;
    if (bot) {
        try testing.expectError(error.UserAccountRequired, session.getForumTopics(
            .{ .peer = group },
            &output,
            deadline,
        ));
        try testing.expectError(error.UserAccountRequired, session.getJoinRequests(
            .{ .peer = group },
            &output,
            deadline,
        ));
        try testing.expectError(error.UserAccountRequired, session.getAdminLog(
            .{ .channel = group },
            &output,
            deadline,
        ));
    } else {
        const topics = try session.getForumTopics(.{
            .peer = group,
            .query = "About",
            .closed = false,
            .offset_date = 88,
            .offset_id = 23,
            .offset_topic = 20,
            .limit = 10,
        }, &output, deadline);
        try testing.expect(topics.pts == 42 and topics.topics.count == 1);
        const pending = try session.getJoinRequests(.{
            .peer = group,
            .query = "User",
            .limit = 20,
        }, &output, deadline);
        var importers = pending.importers.iterator();
        try testing.expectEqual(760, (try importers.next()).?.user_id);
        const log = try session.getAdminLog(.{
            .channel = group,
            .query = "Join",
            .min_id = 5,
            .max_id = 23,
            .limit = 8,
        }, &output, deadline);
        var events = log.events.iterator();
        try testing.expectEqual(22, (try events.next()).?.id);
    }
    try testing.expectError(
        error.InvalidGeneralTopic,
        session.deleteForumTopic(group, 1, deadline),
    );
    try testing.expectError(error.SendOutcomeUnknown, session.createForumTopic(.{
        .peer = group,
        .title = "Other",
        .random_id = -619,
    }, deadline));
    const id = try session.createForumTopic(.{
        .peer = group,
        .title = "Topic",
        .random_id = -620,
        .icon_color = 0x6fb9f0,
    }, deadline);
    try testing.expectEqual(125, id);
    try session.editForumTopic(.{
        .peer = group,
        .topic_id = id,
        .title = "Reopened",
        .closed = false,
        .icon_emoji_id = 0,
    }, deadline);
    const affected = try session.deleteForumTopic(group, id, deadline);
    try testing.expectEqual(2, affected.offset);
    for ([_]bool{ true, false }) |approved| {
        try session.decideJoinRequest(.{
            .peer = group,
            .user = applicant,
            .approved = approved,
        }, deadline);
    }
    try session.setDefaultPermissions(.{
        .peer = group,
        .banned = .{ .send_polls = true, .manage_topics = true },
    }, deadline);
}
