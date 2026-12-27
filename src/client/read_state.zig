//! Read markers for ordinary user accounts. Results never advance update cursors.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");
const receipts = @import("receipts.zig");

pub const HistoryResult = union(enum) {
    account: full.MessagesAffectedMessages,
    channel: bool,
};

pub const History = struct {
    peer: InputPeer,
    /// Inclusive upper bound. Require an explicit positive ID to avoid reading all history.
    max_id: i32,

    pub fn encode(self: History, writer: *zmt.tl.Writer) !void {
        if (self.max_id <= 0) return error.InvalidMessageId;
        if (self.peer == .channel) {
            return (full.ChannelsReadHistory{
                .channel = try peers.inputChannel(self.peer),
                .max_id = self.max_id,
            }).encode(writer);
        }

        try peers.validate(self.peer);
        try (full.MessagesReadHistory{
            .peer = self.peer.toTl(),
            .max_id = self.max_id,
        }).encode(writer);
    }

    pub fn decode(self: History, body: []const u8) !HistoryResult {
        return switch (self.peer) {
            .channel => .{ .channel = try receipts.boolean(body) },
            else => .{ .account = try receipts.affectedMessages(body) },
        };
    }
};

/// Both IDs are local to the discussion peer. A missing root must never turn
/// this operation into a dialog-wide read.
pub fn discussionRequest(
    peer: InputPeer,
    root_id: i32,
    max_id: i32,
) !full.MessagesReadDiscussion {
    try peers.validateTopic(peer, root_id);
    if (max_id <= 0) return error.InvalidMessageId;
    return .{ .peer = peer.toTl(), .msg_id = root_id, .read_max_id = max_id };
}

/// Set or clear the manual unread mark independently of the history read position.
pub fn unreadRequest(peer: InputPeer, unread: bool) !full.MessagesMarkDialogUnread {
    try peers.validate(peer);
    return .{
        .flags = @intFromBool(unread),
        .unread = unread,
        .peer = .{ .inputDialogPeer = .{ .peer = peer.toTl() } },
    };
}

pub const Scope = struct {
    peer: InputPeer,
    /// Omit for dialog-wide read markers or pass a positive thread root ID.
    top_msg_id: ?i32 = null,

    pub fn mentions(self: Scope) !full.MessagesReadMentions {
        return self.request(full.MessagesReadMentions);
    }

    pub fn reactions(self: Scope) !full.MessagesReadReactions {
        return self.request(full.MessagesReadReactions);
    }

    fn request(self: Scope, comptime T: type) !T {
        try peers.validate(self.peer);
        if (self.top_msg_id) |id| try peers.validateTopic(self.peer, id);
        return .{
            .flags = @intFromBool(self.top_msg_id != null),
            .peer = self.peer.toTl(),
            .top_msg_id = self.top_msg_id,
        };
    }
};

/// A positive offset indicates more history remains for a subsequent request.
pub const decodeAffected = receipts.affectedHistory;

const testing = std.testing;
const user: InputPeer = .{ .user = .{ .id = 42, .access_hash = -77 } };
const channel: InputPeer = .{ .channel = .{ .id = 21, .access_hash = -45 } };

fn encodeTest(value: anytype, storage: []u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    return writer.written();
}

test "history uses the matching peer namespace and explicit inclusive bound" {
    var storage: [64]u8 = undefined;
    for ([_]InputPeer{ .self, user, .{ .chat = 17 } }) |peer| {
        const history: History = .{ .peer = peer, .max_id = 72 };
        const body = try encodeTest(history, &storage);
        const account = try full.MessagesReadHistory.decode(body, .{});
        try testing.expectEqualDeep(peer.toTl(), account.peer);
        try testing.expectEqual(72, account.max_id);
    }

    const history: History = .{ .peer = channel, .max_id = 1 };
    const body = try encodeTest(history, &storage);
    const request = try full.ChannelsReadHistory.decode(body, .{});
    try testing.expectEqual(21, request.channel.inputChannel.channel_id);
    try testing.expectEqual(-45, request.channel.inputChannel.access_hash);
    try testing.expectEqual(1, request.max_id);
}

test "history rejects invalid bounds and missing channel hashes without writing" {
    var storage: [12]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage, .position = 4 };
    for ([_]InputPeer{ user, channel }) |peer| {
        for ([_]i32{ 0, -1 }) |id| {
            const history: History = .{ .peer = peer, .max_id = id };
            try testing.expectError(error.InvalidMessageId, history.encode(&writer));
        }
        const valid: History = .{ .peer = peer, .max_id = 1 };
        try testing.expectError(error.NoSpace, valid.encode(&writer));
        try testing.expectEqual(4, writer.position);
    }

    const invalid: History = .{
        .peer = .{ .channel = .{ .id = 21, .access_hash = 0 } },
        .max_id = 1,
    };
    try testing.expectError(error.InvalidChannel, invalid.encode(&writer));
    try testing.expectEqual(4, writer.position);
}

test "history preserves channel false and rejects responses from the wrong namespace" {
    const account: History = .{ .peer = user, .max_id = 8 };
    const group: History = .{ .peer = channel, .max_id = 8 };
    const affected: full.MessagesAffectedMessages = .{ .pts = 8, .pts_count = 3 };
    var storage: [12]u8 = undefined;
    const body = try encodeTest(affected, &storage);
    try testing.expectEqual(affected, (try account.decode(body)).account);
    try testing.expectError(error.UnexpectedConstructor, group.decode(body));

    const no = "\x37\x97\x79\xbc";
    try testing.expect(!(try group.decode(no)).channel);
    try testing.expect((try group.decode("\xb5\x75\x72\x99")).channel);
    try testing.expectError(error.TrailingData, group.decode(no ++ "\x00"));
    try testing.expectError(error.UnexpectedConstructor, account.decode(no));
}

test "discussion reads keep both IDs in the selected forum" {
    var storage: [64]u8 = undefined;
    for ([_]InputPeer{ user, channel }) |peer| {
        const body = try encodeTest(try discussionRequest(peer, 1, 9), &storage);
        const query = try full.MessagesReadDiscussion.decode(body, .{});
        try testing.expectEqualDeep(peer.toTl(), query.peer);
        try testing.expectEqual(1, query.msg_id);
        try testing.expectEqual(9, query.read_max_id);
        try testing.expectError(error.InvalidMessageId, discussionRequest(peer, 0, 9));
        try testing.expectError(error.InvalidMessageId, discussionRequest(peer, 1, -1));
    }
    for ([_]InputPeer{ .self, .{ .chat = 17 } }) |peer| {
        const scope: Scope = .{ .peer = peer, .top_msg_id = 1 };
        try testing.expectError(error.InvalidPeer, discussionRequest(peer, 1, 9));
        try testing.expectError(error.InvalidPeer, scope.mentions());
        try testing.expectError(error.InvalidPeer, scope.reactions());
    }
}

test "manual unread marks round trip both states without selecting a parent dialog" {
    var storage: [64]u8 = undefined;
    for ([_]bool{ false, true }) |unread| {
        const body = try encodeTest(try unreadRequest(user, unread), &storage);
        const result = try full.MessagesMarkDialogUnread.decode(body, .{});
        try testing.expectEqual(@as(u32, @intFromBool(unread)), result.flags);
        try testing.expectEqual(unread, result.unread);
        try testing.expect(result.parent_peer == null);
        try testing.expectEqualDeep(user.toTl(), result.peer.inputDialogPeer.peer);
    }
}

test "mention and reaction markers preserve whole dialog and thread scopes" {
    var storage: [64]u8 = undefined;
    for ([_]?i32{ null, 11 }) |id| {
        const scope: Scope = .{ .peer = channel, .top_msg_id = id };
        const flags: u32 = @intFromBool(id != null);
        const mentions_body = try encodeTest(try scope.mentions(), &storage);
        const mentions = try full.MessagesReadMentions.decode(mentions_body, .{});
        try testing.expectEqual(flags, mentions.flags);
        try testing.expectEqual(id, mentions.top_msg_id);
        try testing.expectEqualDeep(channel.toTl(), mentions.peer);

        const reactions_body = try encodeTest(try scope.reactions(), &storage);
        const reactions = try full.MessagesReadReactions.decode(reactions_body, .{});
        try testing.expectEqual(flags, reactions.flags);
        try testing.expectEqual(id, reactions.top_msg_id);
        try testing.expectEqualDeep(channel.toTl(), reactions.peer);
        try testing.expect(reactions.saved_peer_id == null);
    }
}

test "read markers reject invalid peers and nonpositive thread roots" {
    const invalid: InputPeer = .{ .chat = 0 };
    const scope: Scope = .{ .peer = invalid };
    const history: History = .{ .peer = invalid, .max_id = 1 };
    var storage: [64]u8 = undefined;
    try testing.expectError(error.InvalidPeer, encodeTest(history, &storage));
    try testing.expectError(error.InvalidPeer, unreadRequest(invalid, false));
    try testing.expectError(error.InvalidPeer, scope.mentions());
    try testing.expectError(error.InvalidPeer, scope.reactions());

    for ([_]i32{ 0, -1 }) |id| {
        const thread: Scope = .{ .peer = channel, .top_msg_id = id };
        try testing.expectError(error.InvalidMessageId, thread.mentions());
        try testing.expectError(error.InvalidMessageId, thread.reactions());
    }
}

test "affected history retains continuation offsets and validates metadata and framing" {
    var storage: [17]u8 = @splat(0);
    for ([_]full.MessagesAffectedHistory{
        .{ .pts = 0, .pts_count = 0, .offset = 0 },
        .{ .pts = 9, .pts_count = 2, .offset = 18 },
    }) |result| {
        const body = try encodeTest(result, &storage);
        try testing.expectEqual(result, try decodeAffected(body));
    }
    try testing.expectError(error.EndOfInput, decodeAffected(storage[0..15]));
    try testing.expectError(error.TrailingData, decodeAffected(&storage));
    try testing.expectError(error.UnexpectedConstructor, decodeAffected("\x37\x97\x79\xbc"));

    for ([_]full.MessagesAffectedHistory{
        .{ .pts = -1, .pts_count = 0, .offset = 0 },
        .{ .pts = 1, .pts_count = -1, .offset = 0 },
        .{ .pts = 1, .pts_count = 2, .offset = 0 },
    }) |result| {
        const body = try encodeTest(result, &storage);
        try testing.expectError(error.InvalidAffectedPts, decodeAffected(body));
    }
    const invalid: full.MessagesAffectedHistory = .{ .pts = 0, .pts_count = 0, .offset = -1 };
    try testing.expectError(error.InvalidOffset, decodeAffected(try encodeTest(invalid, &storage)));
}
