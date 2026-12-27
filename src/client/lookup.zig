//! Read selected message IDs in the account or a single channel without changing update state.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;

pub const Result = @import("history.zig").Result;

const max_ids = 100;

pub const Request = struct {
    scope: zmt.history.Scope = .account,
    /// Keep 1..100 distinct positive IDs unchanged through response decoding.
    ids: []const i32,

    pub fn validate(self: Request) !void {
        var storage: [max_ids]i32 = undefined;
        _ = try self.sortedIds(&storage);
    }

    // Index a copy so validation and response matching preserve the caller's wire order.
    fn sortedIds(self: Request, storage: *[max_ids]i32) ![]const i32 {
        if (self.scope == .channel) {
            const channel = self.scope.channel;
            if (channel.id <= 0 or channel.access_hash == 0) return error.InvalidChannel;
        }
        if (self.ids.len == 0 or self.ids.len > max_ids) return error.InvalidMessageCount;

        const ids = storage[0..self.ids.len];
        @memcpy(ids, self.ids);
        std.mem.sortUnstable(i32, ids, {}, std.sort.asc(i32));
        if (ids[0] <= 0) return error.InvalidMessageId;
        for (ids[1..], 0..) |id, index| {
            if (id == ids[index]) return error.DuplicateMessageId;
        }
        return ids;
    }

    pub fn encode(self: Request, writer: *zmt.tl.Writer) !void {
        try self.validate();
        var inputs: [max_ids]full.InputMessage = undefined;
        for (self.ids, 0..) |id, index| {
            inputs[index] = .{ .inputMessageID = .{ .id = id } };
        }
        const ids = try full.Vector(full.InputMessage).fromSlice(inputs[0..self.ids.len], .{});
        switch (self.scope) {
            .account => try (full.MessagesGetMessages{ .id = ids }).encode(writer),
            .channel => |channel| try (full.ChannelsGetMessages{
                .channel = .{ .inputChannel = .{
                    .channel_id = channel.id,
                    .access_hash = channel.access_hash,
                } },
                .id = ids,
            }).encode(writer),
        }
    }
};

fn compareId(target: i32, id: i32) std.math.Order {
    return std.math.order(target, id);
}

/// Results borrow body and retain server order. Missing IDs do not imply deletion.
pub fn decode(body: []const u8, request: Request) !Result {
    var storage: [max_ids]i32 = undefined;
    const ids = try request.sortedIds(&storage);
    const result = try Result.decode(body, @intCast(ids.len), request.scope == .channel);

    var seen: [max_ids]bool = @splat(false);
    var messages = result.messages.iterator();
    while (try messages.next()) |item| {
        const id = switch (item) {
            inline else => |message| message.id,
        };
        const index = std.sort.binarySearch(i32, ids, id, compareId) orelse
            return error.UnexpectedHistoryMessage;
        if (seen[index]) return error.DuplicateHistoryMessage;
        seen[index] = true;

        // Only messageEmpty can omit its peer.
        const peer: ?full.Peer = switch (item) {
            inline else => |message| message.peer_id,
        };
        if (peer) |p| switch (request.scope) {
            .account => if (p == .peerChannel) return error.UnexpectedHistoryPeer,
            .channel => |channel| {
                if (p != .peerChannel or p.peerChannel.channel_id != channel.id)
                    return error.UnexpectedHistoryPeer;
            },
        };
    }
    return result;
}

const testing = std.testing;

test "lookup selects the scoped RPC and encodes each ID in request order" {
    const ids = [_]i32{ 91, 4, std.math.maxInt(i32) };
    var request: Request = .{ .ids = &ids };
    var storage: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const account = try full.MessagesGetMessages.decode(try writer.written(), .{});
    var inputs = account.id.iterator();
    for (ids) |id| try testing.expectEqual(id, (try inputs.next()).?.inputMessageID.id);
    try testing.expect(try inputs.next() == null);

    request.scope = .{ .channel = .{ .id = 5_000_000_000, .access_hash = -17 } };
    writer.position = 0;
    try request.encode(&writer);
    const channel = try full.ChannelsGetMessages.decode(try writer.written(), .{});
    try testing.expectEqual(5_000_000_000, channel.channel.inputChannel.channel_id);
    try testing.expectEqual(-17, channel.channel.inputChannel.access_hash);
    inputs = channel.id.iterator();
    for (ids) |id| try testing.expectEqual(id, (try inputs.next()).?.inputMessageID.id);
    try testing.expect(try inputs.next() == null);
}

test "lookup validates batch bounds and preserves the writer position on failure" {
    var ids: [101]i32 = undefined;
    for (&ids, 1..) |*id, i| id.* = @intCast(i);
    var request: Request = .{ .ids = ids[0..100] };
    var storage: [1024]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const batch = try full.MessagesGetMessages.decode(try writer.written(), .{});
    try testing.expectEqual(100, batch.id.count);

    request.ids = &ids;
    try testing.expectError(error.InvalidMessageCount, request.validate());
    request.ids = &.{};
    try testing.expectError(error.InvalidMessageCount, request.validate());
    request.ids = &.{ 7, 0 };
    try testing.expectError(error.InvalidMessageId, request.validate());
    request.ids = &.{ -1, 3 };
    try testing.expectError(error.InvalidMessageId, request.validate());
    request.ids = &.{ 91, 4, 91 };
    try testing.expectError(error.DuplicateMessageId, request.validate());

    writer = .{ .output = storage[0..32], .position = 4 };
    request.ids = ids[0..100];
    request.scope = .{ .channel = .{ .id = 5, .access_hash = 0 } };
    try testing.expectError(error.InvalidChannel, request.encode(&writer));
    request.scope = .{ .channel = .{ .id = 0, .access_hash = 7 } };
    try testing.expectError(error.InvalidChannel, request.encode(&writer));
    request.scope = .{ .channel = .{ .id = 5, .access_hash = 7 } };
    try testing.expectError(error.NoSpace, request.encode(&writer));
    try testing.expectEqual(4, writer.position);
}

fn sample(output: []u8, messages: []const full.Message) ![]const u8 {
    const result: full.MessagesMessages = .{ .messages = .{
        .messages = try full.Vector(full.Message).fromSlice(messages, .{}),
        .topics = try full.Vector(full.ForumTopic).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    } };
    var writer: zmt.tl.Writer = .{ .output = output };
    try result.encode(&writer);
    return writer.written();
}

test "lookup accepts partial unordered results and empty placeholders without a peer" {
    const request: Request = .{ .ids = &.{ 91, 4, 75, 8 } };
    var storage: [256]u8 = undefined;
    const body = try sample(&storage, &.{
        .{ .messageEmpty = .{ .flags = 0, .id = 8 } },
        .{ .message = .{
            .flags = 0,
            .flags2 = 0,
            .id = 91,
            .peer_id = .{ .peerUser = .{ .user_id = 7 } },
            .date = 123,
            .message = "sample",
        } },
        .{ .messageService = .{
            .flags = 0,
            .id = 4,
            .peer_id = .{ .peerChat = .{ .chat_id = 8 } },
            .date = 124,
            .action = .{ .messageActionEmpty = .{} },
        } },
    });
    const result = try decode(body, request);
    var messages = result.messages.iterator();
    try testing.expectEqual(8, (try messages.next()).?.messageEmpty.id);
    try testing.expectEqualStrings("sample", (try messages.next()).?.message.message);
    try testing.expectEqual(4, (try messages.next()).?.messageService.id);
    try testing.expect(try messages.next() == null);

    const empty = try decode(try sample(&storage, &.{}), request);
    try testing.expectEqual(0, empty.messages.count);
}

test "lookup rejects duplicate, unrequested and cross-scope messages" {
    const account: Request = .{ .ids = &.{ 7, 5 } };
    var storage: [128]u8 = undefined;
    const empty: full.Message = .{ .messageEmpty = .{ .flags = 0, .id = 7 } };
    const duplicate = try sample(&storage, &.{ empty, empty });
    try testing.expectError(error.DuplicateHistoryMessage, decode(duplicate, account));
    const unknown = try sample(&storage, &.{
        .{ .messageEmpty = .{ .flags = 0, .id = 6 } },
    });
    try testing.expectError(error.UnexpectedHistoryMessage, decode(unknown, account));

    var channel: Request = .{
        .scope = .{ .channel = .{ .id = 8, .access_hash = -9 } },
        .ids = account.ids,
    };
    var scoped: full.Message = .{ .messageEmpty = .{
        .flags = 1,
        .id = 5,
        .peer_id = .{ .peerChannel = .{ .channel_id = 8 } },
    } };
    const body = try sample(&storage, &.{ scoped, empty });
    try testing.expectEqual(2, (try decode(body, channel)).messages.count);
    try testing.expectError(error.UnexpectedHistoryPeer, decode(body, account));
    channel.scope.channel.id = 9;
    try testing.expectError(error.UnexpectedHistoryPeer, decode(body, channel));

    scoped.messageEmpty.peer_id = .{ .peerUser = .{ .user_id = 9 } };
    const private = try sample(&storage, &.{scoped});
    try testing.expectError(error.UnexpectedHistoryPeer, decode(private, channel));
}

test "lookup checks channel metadata even when a placeholder omits its peer" {
    const items = [_]full.Message{.{ .messageEmpty = .{ .flags = 0, .id = 7 } }};
    const result: full.MessagesMessages = .{ .channelMessages = .{
        .flags = 0,
        .pts = 16,
        .count = 1,
        .messages = try full.Vector(full.Message).fromSlice(&items, .{}),
        .topics = try full.Vector(full.ForumTopic).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    } };
    var storage: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try result.encode(&writer);
    const body = try writer.written();

    var request: Request = .{ .ids = &.{7} };
    try testing.expectError(error.UnexpectedHistoryPeer, decode(body, request));
    request.scope = .{ .channel = .{ .id = 9, .access_hash = -12 } };
    const page = try decode(body, request);
    try testing.expectEqual(16, page.channel_pts.?);
    try testing.expectEqual(1, page.total.?);
}
