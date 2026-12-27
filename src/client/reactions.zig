//! Ordinary message reaction selection and paged lists of visible senders.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const peers = @import("peers.zig");
const InputPeer = zmt.api.messages.InputPeer;

const max_reactions = 11;
pub const max_offset_bytes = 1024;

/// Emoji text borrows up to 64 UTF-8 bytes. Telegram determines which emoji
/// the account can use in this chat. Paid reactions require a separate RPC.
pub const Reaction = union(enum) {
    emoji: []const u8,
    custom: i64,

    fn toTl(self: Reaction) !full.Reaction {
        switch (self) {
            .emoji => |value| {
                if (!validEmoji(value)) return error.InvalidReaction;
                return .{ .reactionEmoji = .{ .emoticon = value } };
            },
            .custom => |id| {
                if (id <= 0) return error.InvalidReaction;
                return .{ .reactionCustomEmoji = .{ .document_id = id } };
            },
        }
    }

    fn validEmoji(value: []const u8) bool {
        if (value.len == 0 or value.len > 64 or !std.unicode.utf8ValidateSlice(value))
            return false;
        for (value) |byte| {
            if (byte <= ' ' or byte == 0x7f) return false;
        }
        return true;
    }

    fn matches(self: Reaction, value: full.Reaction) bool {
        return switch (self) {
            .emoji => |text| value == .reactionEmoji and
                std.mem.eql(u8, text, value.reactionEmoji.emoticon),
            .custom => |id| value == .reactionCustomEmoji and
                value.reactionCustomEmoji.document_id == id,
        };
    }
};

/// Replace the entire selection in oldest-to-newest order. The SDK accepts
/// up to 11 entries. Account and chat limits can be lower. Pass &.{} to clear.
pub const Send = struct {
    peer: InputPeer,
    message_id: i32,
    reactions: []const Reaction,
    big: bool = false,
    add_to_recent: bool = false,

    pub fn encode(self: Send, writer: *zmt.tl.Writer) !void {
        try peers.validate(self.peer);
        if (self.message_id <= 0) return error.InvalidMessageId;
        if (self.reactions.len > max_reactions) return error.InvalidReactionCount;
        if (self.reactions.len == 0 and (self.big or self.add_to_recent))
            return error.InvalidReaction;

        var values: [max_reactions]full.Reaction = undefined;
        for (self.reactions, 0..) |item, i| {
            values[i] = try item.toTl();
            for (values[0..i]) |previous| {
                if (item.matches(previous)) return error.DuplicateReaction;
            }
        }

        if (self.reactions.len == 0) {
            // Clear the selection by omitting the optional reaction field.
            return (full.MessagesSendReaction{
                .flags = 0,
                .peer = self.peer.toTl(),
                .msg_id = self.message_id,
            }).encode(writer);
        }
        try (zmt.interactions.SetReactions{
            .peer = self.peer,
            .message_id = self.message_id,
            .reactions = values[0..self.reactions.len],
            .big = self.big,
            .add_to_recent = self.add_to_recent,
        }).encode(writer);
    }
};

/// Request snapshots for 1..100 distinct messages in the same dialog.
pub fn refreshRequest(peer: InputPeer, ids: []const i32) !full.MessagesGetMessagesReactions {
    try peers.validate(peer);
    try (@import("lookup.zig").Request{ .ids = ids }).validate();
    return .{
        .peer = peer.toTl(),
        .id = try full.Vector(i32).fromSlice(ids, .{}),
    };
}

fn validateOffset(offset: []const u8) !void {
    if (offset.len > max_offset_bytes or !std.unicode.utf8ValidateSlice(offset) or
        std.mem.indexOfScalar(u8, offset, 0) != null)
        return error.InvalidReactionOffset;
}

/// Only user accounts can list visible reactions. Keep a filter's emoji
/// storage alive across all pages. Request 1..100 results per page.
/// The empty offset requests the first page.
pub const List = struct {
    peer: InputPeer,
    message_id: i32,
    filter: ?Reaction = null,
    offset: []const u8 = "",
    limit: i32 = 50,

    pub fn request(self: List) !full.MessagesGetMessageReactionsList {
        try peers.validate(self.peer);
        if (self.message_id <= 0) return error.InvalidMessageId;
        if (self.limit < 1 or self.limit > 100) return error.InvalidReactionLimit;
        try validateOffset(self.offset);

        var flags: u32 = 0;
        if (self.filter != null) flags |= 1;
        if (self.offset.len != 0) flags |= 2;
        return .{
            .flags = flags,
            .peer = self.peer.toTl(),
            .id = self.message_id,
            .reaction = if (self.filter) |filter| try filter.toTl() else null,
            .offset = if (self.offset.len != 0) self.offset else null,
            .limit = self.limit,
        };
    }
};

/// All vectors and the continuation's offset borrow the response body.
pub const Page = struct {
    reactions: full.Vector(full.MessagePeerReaction),
    chats: full.Vector(full.Chat),
    users: full.Vector(full.User),
    count: i32,
    next: ?List,

    /// The original offset must remain readable until the progress check.
    pub fn decode(body: []const u8, options: List) !Page {
        _ = try options.request();
        const result = try full.MessagesMessageReactionsList.decode(body, .{});
        if (result.count < result.reactions.count or result.reactions.count > options.limit)
            return error.InvalidReactionPage;

        var entries = result.reactions.iterator();
        while (try entries.next()) |entry| {
            const sender = switch (entry.peer_id) {
                .peerUser => |p| p.user_id,
                .peerChat => |p| p.chat_id,
                .peerChannel => |p| p.channel_id,
            };
            if (sender <= 0) return error.InvalidReactionPage;
            switch (entry.reaction) {
                .reactionEmpty => return error.InvalidReactionPage,
                .reactionEmoji => |e| {
                    if (!Reaction.validEmoji(e.emoticon)) return error.InvalidReactionPage;
                },
                .reactionCustomEmoji => |e| {
                    if (e.document_id <= 0) return error.InvalidReactionPage;
                },
                .reactionPaid => {},
            }
            if (options.filter) |filter| {
                if (!filter.matches(entry.reaction)) return error.InvalidReactionPage;
            }
        }

        var next: ?List = null;
        const offset = result.next_offset orelse "";
        if (offset.len != 0) {
            try validateOffset(offset);
            if (result.reactions.count == 0 or std.mem.eql(u8, options.offset, offset))
                return error.InvalidReactionOffset;
            next = options;
            next.?.offset = offset;
        }
        return .{
            .reactions = result.reactions,
            .chats = result.chats,
            .users = result.users,
            .count = result.count,
            .next = next,
        };
    }
};

const test_emoji = "\u{1f44d}";

test "send preserves reaction order and switches, clear omits the selection" {
    var buffer: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &buffer };
    var request: Send = .{
        .peer = .{ .chat = 9 },
        .message_id = 21,
        .reactions = &.{ .{ .emoji = test_emoji }, .{ .custom = 12345678901 } },
        .big = true,
        .add_to_recent = true,
    };
    try request.encode(&writer);
    const sent = try full.MessagesSendReaction.decode(try writer.written(), .{});
    try std.testing.expect(sent.flags == 7 and sent.big and sent.add_to_recent);
    try std.testing.expectEqual(9, sent.peer.inputPeerChat.chat_id);
    try std.testing.expectEqual(21, sent.msg_id);
    var entries = sent.reaction.?.iterator();
    try std.testing.expectEqualStrings(test_emoji, (try entries.next()).?.reactionEmoji.emoticon);
    const custom = (try entries.next()).?.reactionCustomEmoji;
    try std.testing.expectEqual(12345678901, custom.document_id);
    try std.testing.expect(try entries.next() == null);

    writer = .{ .output = &buffer };
    request.reactions = &.{};
    try std.testing.expectError(error.InvalidReaction, request.encode(&writer));
    request.big = false;
    request.add_to_recent = false;
    try request.encode(&writer);
    const cleared = try full.MessagesSendReaction.decode(try writer.written(), .{});
    try std.testing.expect(cleared.flags == 0 and cleared.reaction == null);
}

test "invalid targets, duplicate selections and malformed reactions never reach the wire" {
    var buffer: [512]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &buffer };
    var request: Send = .{ .peer = .{ .chat = 0 }, .message_id = 0, .reactions = &.{} };
    try std.testing.expectError(error.InvalidPeer, request.encode(&writer));
    request.peer = .self;
    try std.testing.expectError(error.InvalidMessageId, request.encode(&writer));
    request.message_id = 1;

    for ([_]Reaction{ .{ .emoji = test_emoji }, .{ .custom = 9 } }) |same| {
        request.reactions = &.{ same, .{ .custom = 8 }, same };
        try std.testing.expectError(error.DuplicateReaction, request.encode(&writer));
    }
    const invalid = [_]Reaction{
        .{ .emoji = "" },
        .{ .emoji = "\xff" },
        .{ .emoji = " " },
        .{ .emoji = &@as([65]u8, @splat('x')) },
        .{ .custom = 0 },
        .{ .custom = -1 },
    };
    for (invalid) |item| {
        request.reactions = &.{item};
        try std.testing.expectError(error.InvalidReaction, request.encode(&writer));
        const list: List = .{ .peer = .self, .message_id = 1, .filter = item };
        try std.testing.expectError(error.InvalidReaction, list.request());
    }

    var items: [12]Reaction = undefined;
    for (&items, 1..) |*item, id| item.* = .{ .custom = @intCast(id) };
    request.reactions = &items;
    try std.testing.expectError(error.InvalidReactionCount, request.encode(&writer));
    try std.testing.expectEqual(0, (try writer.written()).len);
    request.reactions = items[0..11];
    try request.encode(&writer);
    const sent = try full.MessagesSendReaction.decode(try writer.written(), .{});
    try std.testing.expect(sent.flags == 1 and sent.reaction.?.count == 11);
}

test "list validates peer, message, page bounds and opaque offsets" {
    var options: List = .{ .peer = .{ .chat = -1 }, .message_id = 0 };
    try std.testing.expectError(error.InvalidPeer, options.request());
    options.peer = .self;
    try std.testing.expectError(error.InvalidMessageId, options.request());
    options.message_id = 5;
    const first = try options.request();
    try std.testing.expect(first.flags == 0 and first.offset == null and first.reaction == null);

    for ([_]i32{ 0, 101 }) |limit| {
        options.limit = limit;
        try std.testing.expectError(error.InvalidReactionLimit, options.request());
    }
    options.limit = 100;
    for ([_][]const u8{ &@as([1025]u8, @splat('x')), "\xff", "a\x00b" }) |offset| {
        options.offset = offset;
        try std.testing.expectError(error.InvalidReactionOffset, options.request());
    }
    options.offset = &@as([1024]u8, @splat('x'));
    try std.testing.expectEqual(2, (try options.request()).flags);
}

const test_entry: full.MessagePeerReaction = .{
    .flags = 0,
    .peer_id = .{ .peerUser = .{ .user_id = 8 } },
    .date = 1000,
    .reaction = .{ .reactionEmoji = .{ .emoticon = test_emoji } },
};

fn testPage(
    buffer: []u8,
    items: []const full.MessagePeerReaction,
    count: i32,
    offset: ?[]const u8,
) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = buffer };
    const chats = [_]full.Chat{.{ .chatEmpty = .{ .id = 9 } }};
    const users = [_]full.User{.{ .userEmpty = .{ .id = 8 } }};
    try (full.MessagesMessageReactionsList{
        .flags = @intFromBool(offset != null),
        .count = count,
        .reactions = try full.Vector(full.MessagePeerReaction).fromSlice(items, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&chats, .{}),
        .users = try full.Vector(full.User).fromSlice(&users, .{}),
        .next_offset = offset,
    }).encode(&writer);
    return writer.written();
}

test "next reaction request retains the filter and target while advancing the cursor" {
    var buffer: [256]u8 = undefined;
    const options: List = .{
        .peer = .{ .chat = 9 },
        .message_id = 21,
        .filter = .{ .emoji = test_emoji },
        .limit = 1,
    };
    try std.testing.expectEqual(1, (try options.request()).flags);
    const body = try testPage(&buffer, &.{test_entry}, 2, "next");
    const page = try Page.decode(body, options);
    try std.testing.expect(page.count == 2 and page.reactions.count == 1);
    try std.testing.expect(page.chats.count == 1 and page.users.count == 1);
    var it = page.reactions.iterator();
    try std.testing.expectEqual(8, (try it.next()).?.peer_id.peerUser.user_id);

    var query_buffer: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &query_buffer };
    try (try page.next.?.request()).encode(&writer);
    const req = try full.MessagesGetMessageReactionsList.decode(try writer.written(), .{});
    try std.testing.expect(req.flags == 3 and req.limit == 1 and req.id == 21);
    try std.testing.expectEqual(9, req.peer.inputPeerChat.chat_id);
    try std.testing.expectEqualStrings("next", req.offset.?);
    try std.testing.expectEqualStrings(test_emoji, req.reaction.?.reactionEmoji.emoticon);

    var continuation = page.next.?;
    continuation.offset = req.offset.?;
    try std.testing.expectError(error.InvalidReactionOffset, Page.decode(body, continuation));
    for ([_]?[]const u8{ "", null }) |end| {
        const last = try testPage(&buffer, &.{test_entry}, 2, end);
        try std.testing.expect((try Page.decode(last, continuation)).next == null);
    }
}

test "reaction pages reject inconsistent counts, senders, filters and invalid continuations" {
    var buffer: [2048]u8 = undefined;
    var options: List = .{ .peer = .self, .message_id = 5, .limit = 1 };
    var body = try testPage(&buffer, &.{}, -1, null);
    try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));
    body = try testPage(&buffer, &.{test_entry}, 0, null);
    try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));
    body = try testPage(&buffer, &.{ test_entry, test_entry }, 2, null);
    try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));
    var bad = test_entry;
    bad.peer_id = .{ .peerChannel = .{ .channel_id = 0 } };
    body = try testPage(&buffer, &.{bad}, 1, null);
    try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));

    bad = test_entry;
    for ([_]full.Reaction{
        .{ .reactionEmpty = .{} },
        .{ .reactionEmoji = .{ .emoticon = "" } },
        .{ .reactionCustomEmoji = .{ .document_id = 0 } },
    }) |reaction| {
        bad.reaction = reaction;
        body = try testPage(&buffer, &.{bad}, 1, null);
        try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));
    }

    body = try testPage(&buffer, &.{}, 1, "more");
    try std.testing.expectError(error.InvalidReactionOffset, Page.decode(body, options));
    for ([_][]const u8{ "\xff", &@as([1025]u8, @splat('x')) }) |offset| {
        body = try testPage(&buffer, &.{test_entry}, 2, offset);
        try std.testing.expectError(error.InvalidReactionOffset, Page.decode(body, options));
    }
    options.filter = .{ .custom = 7 };
    body = try testPage(&buffer, &.{test_entry}, 1, null);
    try std.testing.expectError(error.InvalidReactionPage, Page.decode(body, options));
}
