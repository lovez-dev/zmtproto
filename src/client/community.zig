//! Forum topics, pending membership requests, admin logs and default restrictions.
//! getForumTopics, getJoinRequests and getAdminLog require a user account.
//! Both account types can manage topics, decideJoinRequest and setDefaultPermissions
//! when Telegram grants the necessary rights. All page vectors borrow the response.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");

const page_size = 100;

fn checkLimit(limit: i32) !void {
    if (limit < 1 or limit > page_size) return error.InvalidLimit;
}

fn checkPage(limit: i32, count: u32, total: i32) !void {
    try checkLimit(limit);
    if (count > limit or total < count) return error.InvalidPagination;
}

fn checkQuery(query: []const u8) !void {
    if (query.len == 0 or query.len > 256) return error.InvalidQuery;
    if (!std.unicode.utf8ValidateSlice(query)) return error.InvalidUtf8;
}

fn checkGroup(peer: InputPeer) !void {
    switch (peer) {
        .chat => try peers.validate(peer),
        .channel => _ = try peers.inputChannel(peer),
        else => return error.InvalidPeer,
    }
}

fn bit(value: bool, index: u5) u32 {
    return @as(u32, @intFromBool(value)) << index;
}

pub const Topics = struct {
    peer: InputPeer,
    query: ?[]const u8 = null,
    icon_emoji_id: ?i64 = null,
    closed: ?bool = null,
    offset_date: i32 = 0,
    offset_id: i32 = 0,
    offset_topic: i32 = 0,
    limit: i32 = 50,

    pub fn request(self: Topics) !full.MessagesGetForumTopics {
        try peers.validateTopic(self.peer, 1);
        try checkLimit(self.limit);
        if (self.query) |q| try checkQuery(q);
        if (self.offset_date < 0 or self.offset_id < 0 or self.offset_topic < 0)
            return error.InvalidOffset;
        return .{
            .flags = bit(self.query != null, 0) | bit(self.icon_emoji_id != null, 1) |
                bit(self.closed != null, 2),
            .peer = self.peer.toTl(),
            .q = self.query,
            .icon_emoji_id = self.icon_emoji_id,
            .closed = self.closed,
            .offset_date = self.offset_date,
            .offset_id = self.offset_id,
            .offset_topic = self.offset_topic,
            .limit = self.limit,
        };
    }

    pub fn decode(self: Topics, body: []const u8) !full.MessagesForumTopics {
        const page = try full.MessagesForumTopics.decode(body, zmt.api.messages.response_limits);
        try checkPage(self.limit, page.topics.count, page.count);
        if (page.pts < 0) return error.InvalidPts;
        var seen: [page_size]i32 = undefined;
        var it = page.topics.iterator();
        var n: usize = 0;
        while (try it.next()) |topic| : (n += 1) {
            const id = switch (topic) {
                .forumTopicDeleted => |deleted| deleted.id,
                .forumTopic => |item| blk: {
                    if (!matches(self.peer, item.peer)) return error.UnexpectedTopicPeer;
                    break :blk item.id;
                },
            };
            if (id <= 0 or std.mem.indexOfScalar(i32, seen[0..n], id) != null)
                return error.InvalidTopicId;
            seen[n] = id;
        }
        return page;
    }

    fn matches(expected: InputPeer, actual: full.Peer) bool {
        return switch (expected) {
            .user => |u| actual == .peerUser and actual.peerUser.user_id == u.id,
            .channel => |c| actual == .peerChannel and actual.peerChannel.channel_id == c.id,
            else => false,
        };
    }
};

fn checkTitle(title: []const u8) !void {
    if (title.len == 0 or title.len > 512) return error.InvalidTopicTitle;
    if (try std.unicode.utf8CountCodepoints(title) > 128) return error.InvalidTopicTitle;
}

pub const CreateTopic = struct {
    peer: InputPeer,
    title: []const u8,
    random_id: i64,
    icon_color: ?i32 = null,
    icon_emoji_id: ?i64 = null,

    pub fn request(self: CreateTopic) !full.MessagesCreateForumTopic {
        try peers.validateTopic(self.peer, 1);
        try checkTitle(self.title);
        if (self.random_id == 0) return error.InvalidRandomId;
        if (self.icon_color) |color| switch (color) {
            0x6fb9f0, 0xffd67e, 0xcb86db, 0x8eee98, 0xff93b2, 0xfb6f5f => {},
            else => return error.InvalidIconColor,
        };
        if (self.icon_emoji_id == 0) return error.InvalidIconEmoji;
        return .{
            .flags = bit(self.icon_color != null, 0) | bit(self.icon_emoji_id != null, 3),
            .peer = self.peer.toTl(),
            .title = self.title,
            .random_id = self.random_id,
            .icon_color = self.icon_color,
            .icon_emoji_id = self.icon_emoji_id,
        };
    }
};

pub const EditTopic = struct {
    peer: InputPeer,
    topic_id: i32,
    title: ?[]const u8 = null,
    /// Zero restores the fallback icon. Null preserves the current icon.
    icon_emoji_id: ?i64 = null,
    closed: ?bool = null,
    hidden: ?bool = null,

    pub fn request(self: EditTopic) !full.MessagesEditForumTopic {
        try peers.validateTopic(self.peer, self.topic_id);
        if (self.title) |title| try checkTitle(title);
        if (self.hidden != null and self.topic_id != 1) return error.InvalidGeneralTopic;
        const flags = bit(self.title != null, 0) | bit(self.icon_emoji_id != null, 1) |
            bit(self.closed != null, 2) | bit(self.hidden != null, 3);
        if (flags == 0) return error.EmptyTopicEdit;
        return .{
            .flags = flags,
            .peer = self.peer.toTl(),
            .topic_id = self.topic_id,
            .title = self.title,
            .icon_emoji_id = self.icon_emoji_id,
            .closed = self.closed,
            .hidden = self.hidden,
        };
    }
};

pub fn deleteTopicRequest(peer: InputPeer, topic_id: i32) !full.MessagesDeleteTopicHistory {
    try peers.validateTopic(peer, topic_id);
    if (topic_id == 1) return error.InvalidGeneralTopic;
    return .{ .peer = peer.toTl(), .top_msg_id = topic_id };
}

pub const JoinRequests = struct {
    peer: InputPeer,
    query: ?[]const u8 = null,
    link: ?[]const u8 = null,
    offset: ?struct { date: i32, user: InputPeer } = null,
    limit: i32 = 50,

    pub fn request(self: JoinRequests) !full.MessagesGetChatInviteImporters {
        try checkGroup(self.peer);
        try checkLimit(self.limit);
        if (self.query != null and self.link != null) return error.InvalidFilter;
        if (self.query) |q| try checkQuery(q);
        if (self.link) |link| try checkQuery(link);
        if (self.offset) |cursor| {
            if (cursor.date <= 0) return error.InvalidOffset;
        }
        return .{
            .flags = 1 | bit(self.link != null, 1) | bit(self.query != null, 2),
            .requested = true,
            .peer = self.peer.toTl(),
            .link = self.link,
            .q = self.query,
            .offset_date = if (self.offset) |o| o.date else 0,
            .offset_user = if (self.offset) |o| try peers.inputUser(o.user) else .{ .inputUserEmpty = .{} },
            .limit = self.limit,
        };
    }

    pub fn decode(self: JoinRequests, body: []const u8) !full.MessagesChatInviteImporters {
        const page = try full.MessagesChatInviteImporters.decode(body, .{});
        try checkPage(self.limit, page.importers.count, page.count);
        var seen: [page_size]i64 = undefined;
        var it = page.importers.iterator();
        var n: usize = 0;
        while (try it.next()) |item| : (n += 1) {
            if (!item.requested or item.approved_by != null or item.user_id <= 0 or item.date <= 0)
                return error.InvalidJoinRequest;
            if (std.mem.indexOfScalar(i64, seen[0..n], item.user_id) != null)
                return error.DuplicateJoinRequest;
            seen[n] = item.user_id;
        }
        return page;
    }
};

pub const JoinDecision = struct {
    peer: InputPeer,
    user: InputPeer,
    approved: bool,

    pub fn request(self: JoinDecision, own_id: i64) !full.MessagesHideChatJoinRequest {
        try checkGroup(self.peer);
        const user = try peers.inputUser(self.user);
        if (own_id <= 0 or user.inputUser.user_id == own_id) return error.InvalidTarget;
        return .{
            .flags = bit(self.approved, 0),
            .approved = self.approved,
            .peer = self.peer.toTl(),
            .user_id = user,
        };
    }
};

pub const AdminLog = struct {
    channel: InputPeer,
    query: []const u8 = "",
    min_id: i64 = 0,
    max_id: i64 = 0,
    limit: i32 = 50,

    pub fn request(self: AdminLog) !full.ChannelsGetAdminLog {
        try checkLimit(self.limit);
        if (self.query.len > 0) try checkQuery(self.query);
        if (self.min_id < 0 or self.max_id < 0 or
            (self.max_id > 0 and self.max_id <= self.min_id))
            return error.InvalidOffset;
        return .{
            .flags = 0,
            .channel = try peers.inputChannel(self.channel),
            .q = self.query,
            .min_id = self.min_id,
            .max_id = self.max_id,
            .limit = self.limit,
        };
    }

    pub fn decode(self: AdminLog, body: []const u8) !full.ChannelsAdminLogResults {
        const page = try full.ChannelsAdminLogResults.decode(body, zmt.api.messages.response_limits);
        try checkLimit(self.limit);
        if (page.events.count > self.limit) return error.InvalidPagination;
        var previous = self.max_id;
        var it = page.events.iterator();
        while (try it.next()) |event| {
            if (event.id <= self.min_id or (previous != 0 and event.id >= previous))
                return error.InvalidAdminLogOrder;
            previous = event.id;
        }
        return page;
    }
};

/// True prohibits the action for ordinary members. Group defaults cannot
/// deny viewing messages or set a per-member expiration date.
pub const Banned = struct {
    send_messages: bool = false,
    send_media: bool = false,
    send_stickers: bool = false,
    send_gifs: bool = false,
    send_games: bool = false,
    send_inline: bool = false,
    embed_links: bool = false,
    send_polls: bool = false,
    change_info: bool = false,
    invite_users: bool = false,
    pin_messages: bool = false,
    manage_topics: bool = false,
    send_photos: bool = false,
    send_videos: bool = false,
    send_roundvideos: bool = false,
    send_audios: bool = false,
    send_voices: bool = false,
    send_docs: bool = false,
    send_plain: bool = false,
    edit_rank: bool = false,
    send_reactions: bool = false,
    manage_linked_peers: bool = false,

    fn rights(self: Banned) full.ChatBannedRights {
        var result: full.ChatBannedRights = .{ .flags = 0, .until_date = 0 };
        result.flags |= bit(self.send_messages, 1);
        result.flags |= bit(self.send_media, 2);
        result.flags |= bit(self.send_stickers, 3);
        result.flags |= bit(self.send_gifs, 4);
        result.flags |= bit(self.send_games, 5);
        result.flags |= bit(self.send_inline, 6);
        result.flags |= bit(self.embed_links, 7);
        result.flags |= bit(self.send_polls, 8);
        result.flags |= bit(self.change_info, 10);
        result.flags |= bit(self.invite_users, 15);
        result.flags |= bit(self.pin_messages, 17);
        result.flags |= bit(self.manage_topics, 18);
        result.flags |= bit(self.send_photos, 19);
        result.flags |= bit(self.send_videos, 20);
        result.flags |= bit(self.send_roundvideos, 21);
        result.flags |= bit(self.send_audios, 22);
        result.flags |= bit(self.send_voices, 23);
        result.flags |= bit(self.send_docs, 24);
        result.flags |= bit(self.send_plain, 25);
        result.flags |= bit(self.edit_rank, 26);
        result.flags |= bit(self.send_reactions, 27);
        result.flags |= bit(self.manage_linked_peers, 28);
        inline for (@typeInfo(Banned).@"struct".field_names) |name| {
            @field(result, name) = @field(self, name);
        }
        return result;
    }
};

/// Replaces the whole set. An explicitly empty banned set clears restrictions.
pub const DefaultPermissions = struct {
    peer: InputPeer,
    banned: Banned,

    pub fn request(self: DefaultPermissions) !full.MessagesEditChatDefaultBannedRights {
        try checkGroup(self.peer);
        return .{ .peer = self.peer.toTl(), .banned_rights = self.banned.rights() };
    }
};

const testing = std.testing;
const forum: InputPeer = .{ .channel = .{ .id = 201, .access_hash = -82 } };
const person: InputPeer = .{ .user = .{ .id = 302, .access_hash = 90 } };

fn encoded(value: anytype, storage: []u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    return writer.written();
}

test "forum methods validate scopes, titles, icons and explicit partial edits" {
    var create: CreateTopic = .{ .peer = forum, .title = "Topic", .random_id = 0 };
    try testing.expectError(error.InvalidRandomId, create.request());
    create.random_id = -92;
    create.title = &@as([129]u8, @splat(120));
    try testing.expectError(error.InvalidTopicTitle, create.request());
    create.title = "OK";
    create.icon_color = 9;
    try testing.expectError(error.InvalidIconColor, create.request());
    create.icon_color = 0x6fb9f0;
    create.icon_emoji_id = 85;
    var buf: [256]u8 = undefined;
    const sent = try full.MessagesCreateForumTopic.decode(try encoded(try create.request(), &buf), .{});
    try testing.expectEqual(9, sent.flags);
    try testing.expectEqual(-92, sent.random_id);
    var edit: EditTopic = .{ .peer = person, .topic_id = 5 };
    try testing.expectError(error.EmptyTopicEdit, edit.request());
    edit.hidden = false;
    try testing.expectError(error.InvalidGeneralTopic, edit.request());
    edit.topic_id = 1;
    edit.closed = false;
    edit.icon_emoji_id = 0;
    const patch = try full.MessagesEditForumTopic.decode(try encoded(try edit.request(), &buf), .{});
    try testing.expect(patch.closed == false and patch.hidden == false);
    try testing.expect(patch.icon_emoji_id == 0 and patch.title == null);
    try testing.expectError(error.InvalidGeneralTopic, deleteTopicRequest(forum, 1));
    try testing.expectError(error.InvalidPeer, deleteTopicRequest(.{ .chat = 3 }, 7));
    try testing.expectEqual(7, (try deleteTopicRequest(forum, 7)).top_msg_id);
}

test "forum pages enforce limits and topic ownership" {
    var topics: Topics = .{ .peer = forum, .closed = false, .limit = 1 };
    try testing.expectEqual(4, (try topics.request()).flags);
    const one: full.ForumTopic = .{ .forumTopic = .{
        .flags = 0,
        .id = 12,
        .date = 18,
        .peer = .{ .peerChannel = .{ .channel_id = 201 } },
        .title = "News",
        .icon_color = 0x6fb9f0,
        .top_message = 14,
        .read_inbox_max_id = 0,
        .read_outbox_max_id = 0,
        .unread_count = 0,
        .unread_mentions_count = 0,
        .unread_reactions_count = 0,
        .unread_poll_votes_count = 0,
        .from_id = .{ .peerUser = .{ .user_id = 302 } },
        .notify_settings = .{ .flags = 0 },
    } };
    var page: full.MessagesForumTopics = .{
        .flags = 0,
        .count = 2,
        .topics = try full.Vector(full.ForumTopic).fromSlice(&.{one}, .{}),
        .messages = try full.Vector(full.Message).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .pts = 1,
    };
    var buf: [512]u8 = undefined;
    const body = try encoded(page, &buf);
    try testing.expectEqual(1, (try topics.decode(body)).topics.count);
    topics.peer = person;
    try testing.expectError(error.UnexpectedTopicPeer, topics.decode(body));
    topics.peer = forum;
    page.topics = try full.Vector(full.ForumTopic).fromSlice(&.{ one, one }, .{});
    try testing.expectError(error.InvalidPagination, topics.decode(try encoded(page, &buf)));
    topics.limit = 2;
    try testing.expectError(error.InvalidTopicId, topics.decode(try encoded(page, &buf)));
}

test "join lists require pending entries and decisions identify one other user" {
    var get: JoinRequests = .{ .peer = forum, .query = "Test" };
    const request = try get.request();
    try testing.expect(request.requested and request.offset_user == .inputUserEmpty);
    get.link = "https://t.me/+example";
    try testing.expectError(error.InvalidFilter, get.request());
    get.query = null;
    get.offset = .{ .date = 19, .user = person };
    try testing.expectEqual(302, (try get.request()).offset_user.inputUser.user_id);
    const importer: full.ChatInviteImporter = .{ .flags = 0, .user_id = 302, .date = 11 };
    const page: full.MessagesChatInviteImporters = .{
        .count = 1,
        .importers = try full.Vector(full.ChatInviteImporter).fromSlice(&.{importer}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    };
    var buf: [256]u8 = undefined;
    try testing.expectError(error.InvalidJoinRequest, get.decode(try encoded(page, &buf)));
    const act: JoinDecision = .{ .peer = forum, .user = person, .approved = false };
    try testing.expectError(error.InvalidTarget, act.request(302));
    try testing.expectEqual(0, (try act.request(1)).flags);
}

test "forum topics and admin logs carry full-length multibyte messages" {
    const words: [1500][3]u8 = @splat("文".*);
    const text = std.mem.asBytes(&words);
    const message: full.Message = .{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .id = 13,
        .peer_id = .{ .peerChannel = .{ .channel_id = 201 } },
        .date = 17,
        .message = text,
    } };
    const page: full.MessagesForumTopics = .{
        .flags = 0,
        .count = 0,
        .topics = try full.Vector(full.ForumTopic).fromSlice(&.{}, .{}),
        .messages = try full.Vector(full.Message).fromSlice(&.{message}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .pts = 1,
    };
    var buf: [5000]u8 = undefined;
    const topics: Topics = .{ .peer = forum };
    var messages = (try topics.decode(try encoded(page, &buf))).messages.iterator();
    try testing.expectEqualStrings(text, (try messages.next()).?.message.message);

    const event: full.ChannelAdminLogEvent = .{
        .id = 19,
        .date = 17,
        .user_id = 302,
        .action = .{ .channelAdminLogEventActionSendMessage = .{ .message = message } },
    };
    const log: full.ChannelsAdminLogResults = .{
        .events = try full.Vector(full.ChannelAdminLogEvent).fromSlice(&.{event}, .{}),
        .chats = page.chats,
        .users = page.users,
    };
    const query: AdminLog = .{ .channel = forum };
    var events = (try query.decode(try encoded(log, &buf))).events.iterator();
    const sent = (try events.next()).?.action.channelAdminLogEventActionSendMessage;
    try testing.expectEqualStrings(text, sent.message.message.message);
}

test "admin logs validate exclusive bounds and descending IDs" {
    var get: AdminLog = .{ .channel = forum, .min_id = 10, .max_id = 10 };
    try testing.expectError(error.InvalidOffset, get.request());
    get.max_id = 20;
    const event: full.ChannelAdminLogEvent = .{
        .id = 19,
        .date = 17,
        .user_id = 302,
        .action = .{ .channelAdminLogEventActionParticipantJoin = .{} },
    };
    var page: full.ChannelsAdminLogResults = .{
        .events = try full.Vector(full.ChannelAdminLogEvent).fromSlice(&.{event}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    };
    var buf: [256]u8 = undefined;
    try testing.expectEqual(1, (try get.decode(try encoded(page, &buf))).events.count);
    page.events = try full.Vector(full.ChannelAdminLogEvent).fromSlice(&.{ event, event }, .{});
    try testing.expectError(error.InvalidAdminLogOrder, get.decode(try encoded(page, &buf)));
}

test "default restrictions map one bit at a time and cannot ban viewing" {
    var used: u32 = 0;
    inline for (@typeInfo(Banned).@"struct".field_names) |name| {
        var set: DefaultPermissions = .{ .peer = forum, .banned = .{} };
        @field(set.banned, name) = true;
        var buf: [64]u8 = undefined;
        const body = try encoded(try set.request(), &buf);
        const query = try full.MessagesEditChatDefaultBannedRights.decode(body, .{});
        const rights = query.banned_rights;
        try testing.expect(@popCount(rights.flags) == 1 and rights.flags & used == 0);
        try testing.expect(@field(rights, name) and !rights.view_messages and rights.until_date == 0);
        used |= rights.flags;
    }
}
