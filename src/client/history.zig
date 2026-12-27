//! Read-only message queries. Pagination always moves toward older messages
//! and never infers gaps from IDs or advances update state.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const full = api.full;
const peers = @import("peers.zig");
const InputPeer = api.messages.InputPeer;

pub const Options = struct {
    peer: InputPeer,
    limit: i32 = 50,
    /// Exclusive upper bound. Zero starts at the newest available message.
    offset_id: i32 = 0,
    offset_date: i32 = 0,
    min_id: i32 = 0,
    max_id: i32 = 0,

    fn validate(self: Options) !void {
        try peers.validate(self.peer);
        if (self.limit < 1 or self.limit > 100 or self.offset_id < 0 or
            self.offset_date < 0 or self.min_id < 0 or self.max_id < 0 or
            (self.max_id != 0 and self.max_id <= self.min_id) or
            (self.offset_id != 0 and self.offset_id <= self.min_id))
            return error.InvalidHistoryBounds;
    }

    pub fn request(self: Options) !full.MessagesGetHistory {
        try self.validate();
        return .{
            .peer = self.peer.toTl(),
            .offset_id = self.offset_id,
            .offset_date = self.offset_date,
            .add_offset = 0,
            .limit = self.limit,
            .min_id = self.min_id,
            .max_id = self.max_id,
            .hash = 0,
        };
    }

    fn bounds(query: anytype) Options {
        return .{
            .peer = query.peer,
            .limit = query.limit,
            .offset_id = query.offset_id,
            .offset_date = if (@TypeOf(query) == Search) 0 else query.offset_date,
            .min_id = query.min_id,
            .max_id = query.max_id,
        };
    }

    fn matches(self: Options, peer: full.Peer, own_id: i64) bool {
        return switch (self.peer) {
            .self => peer == .peerUser and peer.peerUser.user_id == own_id,
            .user => |user| peer == .peerUser and peer.peerUser.user_id == user.id,
            .chat => |id| peer == .peerChat and peer.peerChat.chat_id == id,
            .channel => |ch| peer == .peerChannel and peer.peerChannel.channel_id == ch.id,
        };
    }
};

pub const Filter = enum {
    all,
    photos,
    videos,
    photos_and_videos,
    documents,
    links,
    gifs,
    voice,
    music,
    chat_photos,
    calls,
    missed_calls,
    voice_and_video_notes,
    video_notes,
    mentions,
    locations,
    contacts,
    pinned,
    polls,

    fn toTl(self: Filter) full.MessagesFilter {
        return switch (self) {
            .all => .{ .inputMessagesFilterEmpty = .{} },
            .photos => .{ .inputMessagesFilterPhotos = .{} },
            .videos => .{ .inputMessagesFilterVideo = .{} },
            .photos_and_videos => .{ .inputMessagesFilterPhotoVideo = .{} },
            .documents => .{ .inputMessagesFilterDocument = .{} },
            .links => .{ .inputMessagesFilterUrl = .{} },
            .gifs => .{ .inputMessagesFilterGif = .{} },
            .voice => .{ .inputMessagesFilterVoice = .{} },
            .music => .{ .inputMessagesFilterMusic = .{} },
            .chat_photos => .{ .inputMessagesFilterChatPhotos = .{} },
            .calls, .missed_calls => .{ .inputMessagesFilterPhoneCalls = .{
                .flags = @intFromBool(self == .missed_calls),
                .missed = self == .missed_calls,
            } },
            .voice_and_video_notes => .{ .inputMessagesFilterRoundVoice = .{} },
            .video_notes => .{ .inputMessagesFilterRoundVideo = .{} },
            .mentions => .{ .inputMessagesFilterMyMentions = .{} },
            .locations => .{ .inputMessagesFilterGeo = .{} },
            .contacts => .{ .inputMessagesFilterContacts = .{} },
            .pinned => .{ .inputMessagesFilterPinned = .{} },
            .polls => .{ .inputMessagesFilterPoll = .{} },
        };
    }
};

/// Search one dialog. The UTF-8 query must outlive every continuation.
/// Date bounds are exclusive Unix seconds, with zero denoting an omitted bound.
pub const Search = struct {
    peer: InputPeer,
    query: []const u8 = "",
    filter: Filter = .all,
    from: ?InputPeer = null,
    top_msg_id: ?i32 = null,
    min_date: i32 = 0,
    max_date: i32 = 0,
    limit: i32 = 50,
    offset_id: i32 = 0,
    min_id: i32 = 0,
    max_id: i32 = 0,

    fn validate(self: Search) !void {
        try Options.bounds(self).validate();
        if (self.query.len != 0) try peers.validateText(self.query);
        if (self.from) |sender| try peers.validate(sender);
        if (self.top_msg_id) |id| if (id <= 0) return error.InvalidMessageId;
        if (self.min_date < 0 or self.max_date < 0 or
            (self.max_date != 0 and self.max_date <= self.min_date))
            return error.InvalidHistoryBounds;
    }

    pub fn request(self: Search) !full.MessagesSearch {
        try self.validate();
        var flags: u32 = 0;
        if (self.from != null) flags |= 1;
        if (self.top_msg_id != null) flags |= 2;
        return .{
            .flags = flags,
            .peer = self.peer.toTl(),
            .q = self.query,
            .from_id = if (self.from) |sender| sender.toTl() else null,
            .top_msg_id = self.top_msg_id,
            .filter = self.filter.toTl(),
            .min_date = self.min_date,
            .max_date = self.max_date,
            .offset_id = self.offset_id,
            .add_offset = 0,
            .limit = self.limit,
            .max_id = self.max_id,
            .min_id = self.min_id,
            .hash = 0,
        };
    }
};

pub const Replies = struct {
    peer: InputPeer,
    /// Thread root in this dialog, or the original broadcast post for comments.
    message_id: i32,
    /// For comments on a broadcast post, supply the linked discussion group ID.
    /// The request still targets the original post on every page.
    discussion_id: ?i64 = null,
    limit: i32 = 50,
    offset_id: i32 = 0,
    offset_date: i32 = 0,
    min_id: i32 = 0,
    max_id: i32 = 0,

    fn validate(self: Replies) !void {
        try Options.bounds(self).validate();
        if (self.message_id <= 0) return error.InvalidMessageId;
        if (self.discussion_id) |id| {
            if (self.peer != .channel or id <= 0) return error.InvalidChannel;
        }
    }

    pub fn request(self: Replies) !full.MessagesGetReplies {
        try self.validate();
        return .{
            .peer = self.peer.toTl(),
            .msg_id = self.message_id,
            .offset_id = self.offset_id,
            .offset_date = self.offset_date,
            .add_offset = 0,
            .limit = self.limit,
            .max_id = self.max_id,
            .min_id = self.min_id,
            .hash = 0,
        };
    }
};

fn checkThread(root: i32, header: ?full.MessageReplyHeader) !void {
    // General (topic 1) can contain ordinary replies without a topic marker.
    const reply = header orelse return;
    if (reply != .messageReplyHeader) return;
    const info = reply.messageReplyHeader;
    if (info.reply_to_top_id) |top| {
        if (top != root) return error.UnexpectedHistoryThread;
    } else if (info.reply_to_msg_id) |parent| {
        if (root == 1 and !info.forum_topic) return;
        if (parent != root) return error.UnexpectedHistoryThread;
    }
}

fn checkMetadata(query: anytype, message: *const full.Message) !void {
    const Query = @TypeOf(query);
    if (Query == Options) return;
    switch (message.*) {
        .messageEmpty => return,
        inline .message, .messageService => |*item| {
            if (Query == Search) {
                if ((query.min_date != 0 and item.date <= query.min_date) or
                    (query.max_date != 0 and item.date >= query.max_date))
                    return error.UnexpectedHistoryDate;
                if (query.top_msg_id) |root| {
                    if (item.id != root) try checkThread(root, item.reply_to);
                }
            } else if (query.discussion_id == null and item.id != query.message_id) {
                // The linked group's local thread ID differs from the broadcast post ID.
                try checkThread(query.message_id, item.reply_to);
            }
        },
    }
}

/// Shared response envelope. All vectors borrow the caller's output.
pub const Result = struct {
    messages: full.Vector(full.Message),
    topics: full.Vector(full.ForumTopic),
    chats: full.Vector(full.Chat),
    users: full.Vector(full.User),
    total: ?i32 = null,
    inexact: bool = false,
    channel_pts: ?i32 = null,

    pub fn decode(body: []const u8, limit: i32, channel: bool) !Result {
        if (limit < 1 or limit > 100) return error.InvalidHistoryBounds;
        const result = try full.MessagesMessages.decode(body, .{ .max_string_bytes = 16384 });
        const page: Result = switch (result) {
            .messagesNotModified => return error.IncompleteHistoryPage,
            inline .messages, .messagesSlice, .channelMessages => |value, tag| .{
                .messages = value.messages,
                .topics = value.topics,
                .chats = value.chats,
                .users = value.users,
                .total = if (tag == .messages) null else value.count,
                .inexact = if (tag == .messages) false else value.inexact,
                .channel_pts = if (tag == .channelMessages) value.pts else null,
            },
        };
        if (page.messages.count > limit) return error.HistoryPageTooLarge;
        if (page.total) |total| {
            if (total < 0 or (!page.inexact and total < page.messages.count))
                return error.InvalidHistoryCount;
        }
        if (page.channel_pts) |pts| {
            if (!channel) return error.UnexpectedHistoryPeer;
            if (pts < 0) return error.InvalidHistoryChannelPts;
        }

        return page;
    }

    // Empty placeholders still carry an ID and can anchor the next request.
    fn nextOffset(page: Result, options: anytype, own_id: i64) !?i32 {
        const discussion = if (@TypeOf(options) == Replies) options.discussion_id else null;
        const bounds = Options.bounds(options);
        var previous = options.offset_id;
        var it = page.messages.iterator();
        while (try it.next()) |item| {
            const id = switch (item) {
                inline else => |message| message.id,
            };
            const peer: ?full.Peer = switch (item) {
                inline else => |message| message.peer_id,
            };
            if (peer) |p| {
                if (discussion) |expected| {
                    if (p != .peerChannel or p.peerChannel.channel_id != expected)
                        return error.UnexpectedHistoryPeer;
                } else if (!bounds.matches(p, own_id)) return error.UnexpectedHistoryPeer;
            }
            if (id <= options.min_id or (options.max_id != 0 and id >= options.max_id) or
                (previous != 0 and id >= previous)) return error.UnexpectedHistoryMessage;
            try checkMetadata(options, &item);
            previous = id;
        }
        // A short slice need not be the last one. Only a complete response, an
        // empty page or an exhausted exclusive lower bound proves completion.
        if (page.total == null or page.messages.count == 0 or previous - 1 <= options.min_id)
            return null;
        return previous;
    }
};

/// The scheduled queue may contain out-of-order IDs and has no history cursor.
pub fn scheduled(body: []const u8, peer: InputPeer, own_id: i64) !Result {
    const page = try Result.decode(body, 100, peer == .channel);
    const options: Options = .{ .peer = peer };
    var ids: [100]i32 = undefined;
    var it = page.messages.iterator();
    var count: usize = 0;
    while (try it.next()) |message| {
        const id, const target = switch (message) {
            inline else => |v| .{ v.id, @as(?full.Peer, v.peer_id) },
        };
        if (target) |p| {
            if (!options.matches(p, own_id)) return error.UnexpectedHistoryPeer;
        }
        if (id <= 0 or std.mem.indexOfScalar(i32, ids[0..count], id) != null)
            return error.UnexpectedHistoryMessage;
        ids[count] = id;
        count += 1;
    }
    return page;
}

pub const Page = PageFor(Options);
pub const SearchPage = PageFor(Search);
pub const RepliesPage = PageFor(Replies);

fn PageFor(comptime Query: type) type {
    return struct {
        messages: full.Vector(full.Message),
        topics: full.Vector(full.ForumTopic),
        chats: full.Vector(full.Chat),
        users: full.Vector(full.User),
        total: ?i32 = null,
        inexact: bool = false,
        channel_pts: ?i32 = null,
        next: ?Query = null,

        /// Page vectors borrow body. Search continuations also borrow the original query.
        pub fn decode(body: []const u8, options: Query, own_id: i64) !@This() {
            try options.validate();
            const result = try Result.decode(body, options.limit, options.peer == .channel);
            const offset = try result.nextOffset(options, own_id);
            var page: @This() = .{
                .messages = result.messages,
                .topics = result.topics,
                .chats = result.chats,
                .users = result.users,
                .total = result.total,
                .inexact = result.inexact,
                .channel_pts = result.channel_pts,
            };
            if (offset) |id| {
                var next = options;
                next.offset_id = id;
                if (Query != Search) next.offset_date = 0;
                page.next = next;
            }
            return page;
        }
    };
}

fn sample(
    storage: []u8,
    tag: u32,
    ids: []const i32,
    peer: full.Peer,
) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try writer.writeInt(u32, tag);
    if (tag != 0x1d73e7ea) {
        try writer.writeInt(u32, 2); // inexact
        if (tag == 0xc776ba4e) try writer.writeInt(i32, 17);
        try writer.writeInt(i32, 40);
    }
    try writer.writeVectorHeader(@intCast(ids.len));
    for (ids) |id| {
        try writer.writeInt(u32, api.constructor_ids.messageEmpty);
        try writer.writeInt(u32, 1);
        try writer.writeInt(i32, id);
        try peer.encode(&writer);
    }
    for (0..3) |_| try writer.writeVectorHeader(0);
    return writer.written();
}

test "scheduled queue accepts nonmonotonic IDs but rejects duplicates and other peers" {
    var storage: [256]u8 = undefined;
    const peer: full.Peer = .{ .peerUser = .{ .user_id = 9 } };
    const tag = api.constructor_ids.@"messages.messages";
    const valid = try sample(&storage, tag, &.{ 3, 7, 1 }, peer);
    try std.testing.expectEqual(3, (try scheduled(valid, .self, 9)).messages.count);
    try std.testing.expectError(error.UnexpectedHistoryPeer, scheduled(valid, .self, 10));
    const duplicate = try sample(&storage, tag, &.{ 3, 7, 3 }, peer);
    try std.testing.expectError(error.UnexpectedHistoryMessage, scheduled(duplicate, .self, 9));
}

test "history enforces request bounds and validates response size and exact totals" {
    for ([_]Options{
        .{ .peer = .self, .limit = 0 },
        .{ .peer = .self, .limit = 101 },
        .{ .peer = .self, .min_id = 4, .offset_id = 4 },
        .{ .peer = .self, .min_id = 8, .max_id = 4 },
        .{ .peer = .self, .offset_date = -1 },
    }) |invalid| {
        try std.testing.expectError(error.InvalidHistoryBounds, invalid.request());
    }
    var storage: [256]u8 = undefined;
    const peer: full.Peer = .{ .peerUser = .{ .user_id = 9 } };
    const page = try sample(&storage, 0x5f206716, &.{ 7, 3 }, peer);
    try std.testing.expectError(
        error.HistoryPageTooLarge,
        Page.decode(page, .{ .peer = .self, .limit = 1 }, 9),
    );
    std.mem.writeInt(i32, storage[8..12], 1, .little);
    try std.testing.expect((try Page.decode(page, .{ .peer = .self }, 9)).inexact);
    std.mem.writeInt(u32, storage[4..8], 0, .little);
    try std.testing.expectError(
        error.InvalidHistoryCount,
        Page.decode(page, .{ .peer = .self }, 9),
    );
}

test "history uses an exclusive decreasing cursor, retaining the scope and bounds" {
    var storage: [256]u8 = undefined;
    const peer: full.Peer = .{ .peerChannel = .{ .channel_id = 8 } };
    const options: Options = .{
        .peer = .{ .channel = .{ .id = 8, .access_hash = -90 } },
        .limit = 3,
        .min_id = 5,
        .max_id = 50,
        .offset_date = 1000,
    };
    const first = try sample(&storage, 0xc776ba4e, &.{ 48, 41 }, peer);
    const page = try Page.decode(first, options, 9);
    try std.testing.expect(page.inexact and page.total == 40 and page.channel_pts == 17);
    const next = page.next.?;
    const query = try next.request();
    try std.testing.expectEqual(@as(i64, -90), query.peer.inputPeerChannel.access_hash);
    try std.testing.expect(query.offset_id == 41 and query.offset_date == 0);
    try std.testing.expect(query.min_id == 5 and query.max_id == 50 and query.limit == 3);
    try std.testing.expectError(error.UnexpectedHistoryMessage, Page.decode(first, next, 9));
    const last = try sample(&storage, 0xc776ba4e, &.{6}, peer);
    try std.testing.expect((try Page.decode(last, next, 9)).next == null);
}

test "history rejects mismatched peers, unordered IDs and unexpected cached results" {
    var storage: [256]u8 = undefined;
    const peer: full.Peer = .{ .peerUser = .{ .user_id = 9 } };
    const options: Options = .{ .peer = .self, .limit = 2 };
    const complete = try sample(&storage, 0x1d73e7ea, &.{ 7, 3 }, peer);
    try std.testing.expect((try Page.decode(complete, options, 9)).next == null);
    try std.testing.expectError(error.UnexpectedHistoryPeer, Page.decode(complete, options, 8));
    const bad = try sample(&storage, 0x5f206716, &.{ 3, 3 }, peer);
    try std.testing.expectError(error.UnexpectedHistoryMessage, Page.decode(bad, options, 9));
    const empty = try sample(&storage, 0x5f206716, &.{}, peer);
    try std.testing.expect((try Page.decode(empty, options, 9)).next == null);
    const cached = [_]u8{ 0x21, 0x5f, 0x53, 0x74, 0, 0, 0, 0 };
    try std.testing.expectError(error.IncompleteHistoryPage, Page.decode(&cached, options, 9));
}

test "search continuation preserves sender, thread, filters and date bounds" {
    const options: Search = .{
        .peer = .{ .channel = .{ .id = 8, .access_hash = -90 } },
        .query = "release",
        .from = .self,
        .top_msg_id = 7,
        .filter = .documents,
        .min_date = 100,
        .max_date = 900,
        .min_id = 10,
        .max_id = 81,
    };
    var storage: [256]u8 = undefined;
    const peer: full.Peer = .{ .peerChannel = .{ .channel_id = 8 } };
    const body = try sample(&storage, 0xc776ba4e, &.{ 80, 42 }, peer);
    const page = try SearchPage.decode(body, options, 9);
    var expected = options;
    expected.offset_id = 42;
    try std.testing.expectEqualDeep(expected, page.next.?);
    try std.testing.expectError(
        error.UnexpectedHistoryMessage,
        SearchPage.decode(body, page.next.?, 9),
    );

    var writer: zmt.tl.Writer = .{ .output = &storage };
    try (try page.next.?.request()).encode(&writer);
    const query = try full.MessagesSearch.decode(try writer.written(), .{});
    try std.testing.expect(query.flags == 3 and query.top_msg_id == 7);
    try std.testing.expect(query.from_id.? == .inputPeerSelf);
    try std.testing.expect(query.filter == .inputMessagesFilterDocument);
    try std.testing.expectEqualStrings("release", query.q);
    try std.testing.expect(query.offset_id == 42 and query.min_id == 10 and query.max_id == 81);
    try std.testing.expect(query.min_date == 100 and query.max_date == 900);
}

test "filter-only search supports missed calls and rejects invalid bounds and input" {
    var search: Search = .{ .peer = .self, .filter = .missed_calls };
    const calls = (try search.request()).filter.inputMessagesFilterPhoneCalls;
    try std.testing.expect(calls.missed and calls.flags == 1);
    search.filter = .calls;
    try std.testing.expect(!(try search.request()).filter.inputMessagesFilterPhoneCalls.missed);
    search.query = &.{0xff};
    try std.testing.expectError(error.InvalidUtf8, search.request());
    search.query = "";
    search.from = .{ .chat = -1 };
    try std.testing.expectError(error.InvalidPeer, search.request());
    search.from = null;
    search.top_msg_id = 0;
    try std.testing.expectError(error.InvalidMessageId, search.request());
    search.top_msg_id = null;
    search.min_date = 123;
    search.max_date = 123;
    try std.testing.expectError(error.InvalidHistoryBounds, search.request());
    search.min_date = -1;
    try std.testing.expectError(error.InvalidHistoryBounds, search.request());
}

test "broadcast replies validate the linked group while paginating the original post" {
    var options: Replies = .{
        .peer = .{ .channel = .{ .id = 8, .access_hash = -90 } },
        .message_id = 100,
        .offset_date = 400,
    };
    var storage: [256]u8 = undefined;
    const group: full.Peer = .{ .peerChannel = .{ .channel_id = 17 } };
    const body = try sample(&storage, 0xc776ba4e, &.{ 26, 22 }, group);
    try std.testing.expectError(error.UnexpectedHistoryPeer, RepliesPage.decode(body, options, 9));
    options.discussion_id = 17;
    const next = (try RepliesPage.decode(body, options, 9)).next.?;
    try std.testing.expectEqual(17, next.discussion_id.?);
    const query = try next.request();
    try std.testing.expect(query.peer.inputPeerChannel.channel_id == 8 and query.msg_id == 100);
    try std.testing.expect(query.offset_id == 22 and query.offset_date == 0);
    const other: full.Peer = .{ .peerChannel = .{ .channel_id = 18 } };
    const swapped = try sample(&storage, 0xc776ba4e, &.{16}, other);
    try std.testing.expectError(error.UnexpectedHistoryPeer, RepliesPage.decode(swapped, next, 9));
    options.peer = .self;
    try std.testing.expectError(error.InvalidChannel, options.request());
}

test "message pages reject out-of-range dates and conflicting reply roots before paging" {
    const peer: InputPeer = .{ .channel = .{ .id = 8, .access_hash = -90 } };
    const reply: full.Message = .{ .message = .{
        .flags = 1 << 3,
        .flags2 = 0,
        .id = 35,
        .peer_id = .{ .peerChannel = .{ .channel_id = 8 } },
        .reply_to = .{ .messageReplyHeader = .{
            .flags = (1 << 4) | (1 << 1),
            .reply_to_msg_id = 32,
            .reply_to_top_id = 19,
        } },
        .date = 1000,
        .message = "nested",
    } };
    var storage: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try writer.writeInt(u32, api.constructor_ids.@"messages.messagesSlice");
    try writer.writeInt(u32, 0);
    try writer.writeInt(i32, 2);
    try writer.writeVectorHeader(1);
    try reply.encode(&writer);
    for (0..3) |_| try writer.writeVectorHeader(0);
    const body = try writer.written();

    var search: Search = .{ .peer = peer, .min_date = 999, .max_date = 1001, .top_msg_id = 19 };
    try std.testing.expectEqual(35, (try SearchPage.decode(body, search, 9)).next.?.offset_id);
    search.min_date = 1000;
    try std.testing.expectError(error.UnexpectedHistoryDate, SearchPage.decode(body, search, 9));
    search.min_date = 0;
    search.max_date = 1000;
    try std.testing.expectError(error.UnexpectedHistoryDate, SearchPage.decode(body, search, 9));
    search.max_date = 0;
    search.top_msg_id = 32;
    try std.testing.expectError(error.UnexpectedHistoryThread, SearchPage.decode(body, search, 9));

    var replies: Replies = .{ .peer = peer, .message_id = 19 };
    try std.testing.expectEqual(35, (try RepliesPage.decode(body, replies, 9)).next.?.offset_id);
    replies.message_id = 18;
    try std.testing.expectError(
        error.UnexpectedHistoryThread,
        RepliesPage.decode(body, replies, 9),
    );
    replies.peer.channel.id = 77;
    replies.discussion_id = 8;
    try std.testing.expectEqual(35, (try RepliesPage.decode(body, replies, 9)).next.?.offset_id);
}

test "direct reply IDs distinguish ordinary threads from the General forum topic" {
    const header: full.MessageReplyHeader = .{ .messageReplyHeader = .{
        .flags = 1 << 4,
        .reply_to_msg_id = 18,
    } };
    try checkThread(18, header);
    try checkThread(1, header);
    try std.testing.expectError(error.UnexpectedHistoryThread, checkThread(19, header));
}
