//! Synthetic group and address-book RPCs on the authenticated loopback connection.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const tags = zmt.api.constructor_ids;
const Peer = zmt.api.messages.InputPeer;
const testing = std.testing;
const Writer = zmt.tl.Writer;

const channel: Peer = .{ .channel = .{ .id = 301, .access_hash = -302 } };
const chat: Peer = .{ .chat = 401 };
const user: Peer = .{ .user = .{ .id = 201, .access_hash = -202 } };
const code = "synthetic_invite-12345";
const link = "https://t.me/+" ++ code;
const person: full.User = .{ .user = .{
    .flags = 1,
    .flags2 = 0,
    .id = user.user.id,
    .access_hash = user.user.access_hash,
} };
const member: full.ChannelParticipant = .{ .channelParticipant = .{
    .flags = 0,
    .user_id = user.user.id,
    .date = 1006,
} };

const Step = enum {
    basic_info,
    channel_info,
    members,
    single,
    export_link,
    edit_admin,
    mute,
    leave_channel,
    leave_basic,
    list,
    search,
    add,
    delete,
    inspect,
    join_channel,
    join_pending,
    join_web,
};
const shared = [_]Step{
    .basic_info,
    .channel_info,
    .members,
    .single,
    .export_link,
    .edit_admin,
    .mute,
    .leave_channel,
    .leave_basic,
};
const all = shared ++ [_]Step{
    .list,
    .search,
    .add,
    .delete,
    .inspect,
    .join_channel,
    .join_pending,
    .join_web,
};

pub fn count(bot: bool) usize {
    return if (bot) shared.len else all.len;
}

fn checkChannel(value: full.InputChannel) !void {
    try testing.expect(value == .inputChannel);
    try testing.expectEqual(channel.channel.id, value.inputChannel.channel_id);
    try testing.expectEqual(channel.channel.access_hash, value.inputChannel.access_hash);
}

fn checkUser(value: full.InputUser) !void {
    try testing.expect(value == .inputUser);
    try testing.expectEqual(user.user.id, value.inputUser.user_id);
    try testing.expectEqual(user.user.access_hash, value.inputUser.access_hash);
}

fn writeInfo(writer: *Writer, info: full.ChatFull) !void {
    try (full.MessagesChatFull{
        .full_chat = info,
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    }).encode(writer);
}

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    const users = try full.Vector(full.User).fromSlice(&.{person}, .{});
    const chats = try full.Vector(full.Chat).fromSlice(&.{}, .{});
    switch (all[index]) {
        .basic_info => {
            const query = try full.MessagesGetFullChat.decode(body, .{});
            try testing.expectEqual(chat.chat, query.chat_id);
            return writeInfo(writer, .{ .chatFull = .{
                .flags = 0,
                .id = query.chat_id,
                .about = "basic",
                .participants = .{ .chatParticipantsForbidden = .{
                    .flags = 0,
                    .chat_id = query.chat_id,
                } },
                .notify_settings = .{ .flags = 0 },
            } });
        },
        .channel_info => {
            const query = try full.ChannelsGetFullChannel.decode(body, .{});
            try checkChannel(query.channel);
            return writeInfo(writer, .{ .channelFull = .{
                .flags = 0,
                .flags2 = 0,
                .id = channel.channel.id,
                .about = "supergroup",
                .read_inbox_max_id = 0,
                .read_outbox_max_id = 0,
                .unread_count = 0,
                .chat_photo = .{ .photoEmpty = .{ .id = 0 } },
                .notify_settings = .{ .flags = 0 },
                .bot_info = try full.Vector(full.BotInfo).fromSlice(&.{}, .{}),
                .pts = 42,
            } });
        },
        .members => {
            const query = try full.ChannelsGetParticipants.decode(body, .{});
            try checkChannel(query.channel);
            try testing.expect(query.filter == .channelParticipantsRecent);
            try testing.expect(query.offset == 2 and query.limit == 1 and query.hash == 0);
            return (full.ChannelsChannelParticipants{ .channelParticipants = .{
                .count = 4,
                .participants = try full.Vector(full.ChannelParticipant).fromSlice(&.{member}, .{}),
                .chats = chats,
                .users = users,
            } }).encode(writer);
        },
        .single => {
            const query = try full.ChannelsGetParticipant.decode(body, .{});
            try checkChannel(query.channel);
            try testing.expectEqualDeep(user.toTl(), query.participant);
            return (full.ChannelsChannelParticipant{
                .participant = member,
                .chats = chats,
                .users = users,
            }).encode(writer);
        },
        .export_link => {
            const query = try full.MessagesExportChatInvite.decode(body, .{});
            try testing.expectEqualDeep(channel.toTl(), query.peer);
            try testing.expect(query.flags == 2 and query.usage_limit == 3);
            return (full.ExportedChatInvite{ .chatInviteExported = .{
                .flags = 1 << 2,
                .link = link,
                .admin_id = 200,
                .date = 1006,
                .usage_limit = 3,
            } }).encode(writer);
        },
        .edit_admin => {
            const query = try full.ChannelsEditAdmin.decode(body, .{});
            try checkChannel(query.channel);
            try checkUser(query.user_id);
            const rights = query.admin_rights;
            try testing.expect(rights.flags == 8 and rights.delete_messages);
            try testing.expectEqualStrings("helper", query.rank.?);
        },
        .mute => {
            const query = try full.ChannelsEditBanned.decode(body, .{});
            try checkChannel(query.channel);
            try testing.expectEqualDeep(user.toTl(), query.participant);
            const rights = query.banned_rights;
            try testing.expect(!rights.view_messages and rights.send_messages);
            try testing.expect(query.banned_rights.until_date > 0);
        },
        .leave_channel => {
            const query = try full.ChannelsLeaveChannel.decode(body, .{});
            try checkChannel(query.channel);
        },
        .leave_basic => {
            const query = try full.MessagesDeleteChatUser.decode(body, .{});
            try testing.expect(query.chat_id == chat.chat and query.user_id == .inputUserSelf);
            try testing.expect(!query.revoke_history);
        },
        .list => {
            const query = try full.ContactsGetContacts.decode(body, .{});
            try testing.expectEqual(0, query.hash);
            const list = [_]full.Contact{.{ .user_id = user.user.id, .mutual = true }};
            return (full.ContactsContacts{ .contacts = .{
                .contacts = try full.Vector(full.Contact).fromSlice(&list, .{}),
                .saved_count = 1,
                .users = users,
            } }).encode(writer);
        },
        .search => {
            const query = try full.ContactsSearch.decode(body, .{});
            try testing.expectEqualStrings("sample", query.q);
            try testing.expect(query.limit == 7 and query.flags == 0);
            const results = [_]full.Peer{.{ .peerUser = .{ .user_id = user.user.id } }};
            return (full.ContactsFound{
                .my_results = try full.Vector(full.Peer).fromSlice(&.{}, .{}),
                .results = try full.Vector(full.Peer).fromSlice(&results, .{}),
                .chats = chats,
                .users = users,
            }).encode(writer);
        },
        .add => {
            const query = try full.ContactsAddContact.decode(body, .{});
            try checkUser(query.id);
            try testing.expectEqualStrings("Sample", query.first_name);
            try testing.expect(query.phone.len == 0 and !query.add_phone_privacy_exception);
        },
        .delete => {
            const query = try full.ContactsDeleteContacts.decode(body, .{});
            try testing.expectEqual(1, query.id.count);
            var it = query.id.iterator();
            try checkUser((try it.next()).?);
        },
        .inspect => {
            const query = try full.MessagesCheckChatInvite.decode(body, .{});
            try testing.expectEqualStrings(code, query.hash);
            return (full.ChatInvite{ .chatInviteAlready = .{
                .chat = .{ .chatEmpty = .{ .id = chat.chat } },
            } }).encode(writer);
        },
        .join_channel => {
            const query = try full.ChannelsJoinChannel.decode(body, .{});
            try checkChannel(query.channel);
            try testing.expect(!query.for_news);
            try writer.writeInt(u32, tags.@"messages.chatInviteJoinResultOk");
        },
        .join_pending, .join_web => {
            const query = try full.MessagesImportChatInvite.decode(body, .{});
            if (all[index] == .join_pending) {
                try testing.expectEqualStrings(code, query.hash);
                try writer.writeInt(u32, 0x2144ca19);
                try writer.writeInt(i32, 400);
                return writer.writeString("INVITE_REQUEST_SENT");
            }
            try testing.expectEqualStrings("synthetic_web_12345678", query.hash);
            return (full.MessagesChatInviteJoinResult{ .chatInviteJoinResultWebView = .{
                .bot_id = user.user.id,
                .query_id = 76,
                .users = users,
            } }).encode(writer);
        },
    }
    try writer.writeInt(u32, tags.updates);
    for (0..3) |_| try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 1006);
    try writer.writeInt(i32, 0);
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [2048]u8 = undefined;
    try testing.expectError(error.InvalidPeer, session.leaveChat(user, deadline));
    try testing.expectError(error.InvalidPeer, session.getChatInfo(.self, &output, deadline));
    try testing.expectError(error.InvalidExpireDate, session.exportInvite(.{
        .peer = channel,
        .expire_date = 1,
    }, &output, deadline));
    const basic = try session.getChatInfo(chat, &output, deadline);
    try testing.expectEqualStrings("basic", basic.full_chat.chatFull.about);
    const info = try session.getChatInfo(channel, &output, deadline);
    try testing.expectEqual(42, info.full_chat.channelFull.pts);
    const page = try session.getMembers(.{
        .channel = channel,
        .limit = 1,
        .offset = 2,
    }, &output, deadline);
    try testing.expectEqual(@as(?i32, 3), page.next_offset);
    const match = try session.getMember(channel, user, &output, deadline);
    try testing.expectEqualDeep(member, match.participant);
    const exported = try session.exportInvite(.{
        .peer = channel,
        .usage_limit = 3,
    }, &output, deadline);
    try testing.expectEqualStrings(link, exported.link);
    try session.editAdmin(.{
        .channel = channel,
        .user = user,
        .rights = .{ .grant = .{ .delete_messages = true } },
        .rank = "helper",
    }, deadline);
    const now = (try @import("zmtproto_mox").wallTime(testing.io)).unix_seconds;
    try session.restrictMember(.{
        .channel = channel,
        .user = user,
        .action = .{ .mute = .{ .until = @intCast(now + 3600) } },
    }, deadline);
    try session.leaveChat(channel, deadline);
    try session.leaveChat(chat, deadline);

    const add = @import("zmtproto_mox").contacts.Add{ .user = user, .first_name = "Sample" };
    if (bot) {
        const denied = error.UserAccountRequired;
        try testing.expectError(denied, session.getContacts(&output, deadline));
        try testing.expectError(denied, session.searchContacts(.{
            .query = "sample",
        }, &output, deadline));
        try testing.expectError(denied, session.addContact(add, deadline));
        try testing.expectError(denied, session.deleteContacts(&.{user}, deadline));
        try testing.expectError(denied, session.checkInvite(link, &output, deadline));
        try testing.expectError(denied, session.joinInvite(link, deadline));
        try testing.expectError(denied, session.joinChannel(channel, deadline));
        return;
    }
    const list = try session.getContacts(&output, deadline);
    try testing.expectEqual(1, list.contacts.count);
    const found = try session.searchContacts(.{ .query = "sample", .limit = 7 }, &output, deadline);
    try testing.expectEqual(1, found.results.count);
    try session.addContact(add, deadline);
    try session.deleteContacts(&.{user}, deadline);
    const preview = try session.checkInvite(link, &output, deadline);
    try testing.expectEqual(chat.chat, preview.chatInviteAlready.chat.chatEmpty.id);
    try testing.expect(try session.joinChannel(channel, deadline) == .joined);
    try testing.expect(try session.joinInvite(link, deadline) == .requested);
    const view = try session.joinInvite("synthetic_web_12345678", deadline);
    try testing.expect(view.web_view.bot_id == user.user.id and view.web_view.query_id == 76);
}
