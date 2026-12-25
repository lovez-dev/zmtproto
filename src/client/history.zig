//! Backward, single-dialog history reads for user accounts. Unlike the recovery
//! scanner, this API never infers gaps from message IDs or advances update state.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const full = api.full;
const peers = @import("peers.zig");

pub const Options = struct {
    peer: api.messages.InputPeer,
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

    fn matches(self: Options, peer: full.Peer, own_id: i64) bool {
        return switch (self.peer) {
            .self => peer == .peerUser and peer.peerUser.user_id == own_id,
            .user => |user| peer == .peerUser and peer.peerUser.user_id == user.id,
            .chat => |id| peer == .peerChat and peer.peerChat.chat_id == id,
            .channel => |ch| peer == .peerChannel and peer.peerChannel.channel_id == ch.id,
        };
    }
};

/// Vectors borrow the caller's output. The continuation owns its peer and bounds.
pub const Page = struct {
    messages: full.Vector(full.Message),
    topics: full.Vector(full.ForumTopic),
    chats: full.Vector(full.Chat),
    users: full.Vector(full.User),
    total: ?i32 = null,
    inexact: bool = false,
    channel_pts: ?i32 = null,
    next: ?Options = null,

    pub fn decode(body: []const u8, options: Options, own_id: i64) !Page {
        try options.validate();
        const result = try full.MessagesMessages.decode(body, .{ .max_string_bytes = 16384 });
        var page: Page = switch (result) {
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
        if (page.messages.count > options.limit) return error.HistoryPageTooLarge;
        if (page.total) |total| {
            if (total < 0 or (!page.inexact and total < page.messages.count))
                return error.InvalidHistoryCount;
        }
        if (page.channel_pts) |pts| {
            if (options.peer != .channel) return error.UnexpectedHistoryPeer;
            if (pts < 0) return error.InvalidHistoryChannelPts;
        }

        // Empty placeholders still carry an ID and can anchor the next request.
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
                if (!options.matches(p, own_id)) return error.UnexpectedHistoryPeer;
            }
            if (id <= options.min_id or (options.max_id != 0 and id >= options.max_id) or
                (previous != 0 and id >= previous)) return error.UnexpectedHistoryMessage;
            previous = id;
        }
        // A short slice need not be the last one. Only a complete response, an
        // empty page or an exhausted exclusive lower bound proves completion.
        if (page.total != null and page.messages.count != 0 and previous - 1 > options.min_id) {
            var next = options;
            next.offset_id = previous;
            next.offset_date = 0;
            page.next = next;
        }
        return page;
    }
};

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
