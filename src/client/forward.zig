//! Batch forwarding and correlated send receipts for one destination.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const peers = @import("peers.zig");
const Update = api.updates.Update;
const Updates = api.updates.Updates;
const max_messages = 100;

fn validateRandomIds(random_ids: []const i64) !void {
    if (random_ids.len == 0 or random_ids.len > max_messages) return error.InvalidForwardCount;
    for (random_ids, 0..) |id, i| {
        if (id == 0) return error.InvalidRandomId;
        if (std.mem.indexOfScalar(i64, random_ids[0..i], id) != null)
            return error.DuplicateRandomId;
    }
}

pub const Request = struct {
    from_peer: api.messages.InputPeer,
    to_peer: api.messages.InputPeer,
    ids: []const i32,
    random_ids: []const i64,
    silent: bool = false,
    drop_author: bool = false,

    /// Supply one distinct random ID per source message (1..100). Both vectors
    /// borrow the original slices; keep them unchanged until the call completes.
    pub fn query(self: Request) !api.full.MessagesForwardMessages {
        try peers.validate(self.from_peer);
        try peers.validate(self.to_peer);
        if (self.ids.len != self.random_ids.len) return error.InvalidForwardCount;
        try validateRandomIds(self.random_ids);
        for (self.ids, 0..) |id, i| {
            if (id <= 0) return error.InvalidMessageId;
            if (std.mem.indexOfScalar(i32, self.ids[0..i], id) != null)
                return error.DuplicateMessageId;
        }

        var flags: u32 = 0;
        if (self.silent) flags |= 1 << 5;
        if (self.drop_author) flags |= 1 << 11;
        return .{
            .flags = flags,
            .silent = self.silent,
            .drop_author = self.drop_author,
            .from_peer = self.from_peer.toTl(),
            .to_peer = self.to_peer.toTl(),
            .id = try api.full.Vector(i32).fromSlice(self.ids, .{}),
            .random_id = try api.full.Vector(i64).fromSlice(self.random_ids, .{}),
        };
    }
};

/// Owns the destination message IDs in request order, independent of the RPC buffer.
pub const Receipt = struct {
    message_ids: [max_messages]i32 = @splat(0),
    count: usize,

    pub fn ids(self: *const Receipt) []const i32 {
        return self.message_ids[0..self.count];
    }

    fn record(self: *Receipt, item: *const Update, random_ids: []const i64) !void {
        if (item.* != .message_id) return;
        const mapping = item.message_id;
        const index = std.mem.indexOfScalar(i64, random_ids, mapping.random_id) orelse return;
        if (mapping.id <= 0) return error.SendOutcomeUnknown;

        // Identical repeats are harmless, but two forwards to the same dialog
        // cannot share a destination ID or have two IDs for one random ID.
        const previous = self.message_ids[index];
        if (previous == mapping.id) return;
        if (previous != 0 or std.mem.indexOfScalar(i32, self.ids(), mapping.id) != null)
            return error.ConflictingSendResult;
        self.message_ids[index] = mapping.id;
    }
};

/// For single text sends, replies and batches, use only the correlated RPC result.
/// Missing mappings do not prove failure. Reconcile before considering any retry.
pub fn confirm(value: Updates, random_ids: []const i64) !Receipt {
    try validateRandomIds(random_ids);
    var receipt: Receipt = .{ .count = random_ids.len };
    switch (value) {
        .short_sent_message => |sent| {
            // This reply has no random ID, so only a singleton is unambiguous.
            if (random_ids.len != 1 or !sent.out or sent.id <= 0) return error.SendOutcomeUnknown;
            receipt.message_ids[0] = sent.id;
        },
        .short => |*short| try receipt.record(&short.update, random_ids),
        .updates, .combined => |batch| {
            var it = batch.updates.iterator();
            while (try it.next()) |*item| try receipt.record(item, random_ids);
        },
        else => return error.SendOutcomeUnknown,
    }
    if (std.mem.indexOfScalar(i32, receipt.ids(), 0) != null) return error.SendOutcomeUnknown;
    return receipt;
}

test "forward requests preserve both vectors, peers and only the requested flags on the wire" {
    var request: Request = .{
        .from_peer = .{ .channel = .{ .id = 17, .access_hash = -88 } },
        .to_peer = .{ .chat = 29 },
        .ids = &.{ 21, 14 },
        .random_ids = &.{ -1, 0x100000002 },
    };
    try std.testing.expectEqual(0, (try request.query()).flags);
    request.silent = true;
    request.drop_author = true;
    const query = try request.query();
    var buffer: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &buffer };
    try query.encode(&writer);
    const decoded = try api.full.MessagesForwardMessages.decode(try writer.written(), .{});

    try std.testing.expect(decoded.flags == 0x820 and decoded.silent and decoded.drop_author);
    try std.testing.expect(!decoded.background and !decoded.allow_paid_floodskip);
    try std.testing.expect(decoded.allow_paid_stars == null);
    try std.testing.expectEqual(17, decoded.from_peer.inputPeerChannel.channel_id);
    try std.testing.expectEqual(-88, decoded.from_peer.inputPeerChannel.access_hash);
    try std.testing.expectEqual(29, decoded.to_peer.inputPeerChat.chat_id);
    var ids = decoded.id.iterator();
    var random_ids = decoded.random_id.iterator();
    for (request.ids, request.random_ids) |id, random_id| {
        try std.testing.expectEqual(id, (try ids.next()).?);
        try std.testing.expectEqual(random_id, (try random_ids.next()).?);
    }
    try std.testing.expect(try ids.next() == null);
    try std.testing.expect(try random_ids.next() == null);
}

test "forwarding validates peers, batch bounds and distinct paired IDs before encoding" {
    var ids: [101]i32 = undefined;
    var random_ids: [101]i64 = undefined;
    for (&ids, &random_ids, 1..) |*id, *random_id, i| {
        id.* = @intCast(i);
        random_id.* = @intCast(i);
    }
    var request: Request = .{
        .from_peer = .self,
        .to_peer = .self,
        .ids = &ids,
        .random_ids = &random_ids,
    };
    try std.testing.expectError(error.InvalidForwardCount, request.query());
    request.ids = ids[0..100];
    try std.testing.expectError(error.InvalidForwardCount, request.query());
    request.random_ids = random_ids[0..100];
    try std.testing.expectEqual(100, (try request.query()).id.count);

    ids[99] = 1;
    try std.testing.expectError(error.DuplicateMessageId, request.query());
    ids[99] = -1;
    try std.testing.expectError(error.InvalidMessageId, request.query());
    ids[99] = 100;
    random_ids[99] = 1;
    try std.testing.expectError(error.DuplicateRandomId, request.query());
    random_ids[99] = 0;
    try std.testing.expectError(error.InvalidRandomId, request.query());

    request.ids = &.{};
    request.random_ids = &.{};
    try std.testing.expectError(error.InvalidForwardCount, request.query());
    request.ids = &.{1};
    request.random_ids = &.{2};
    request.from_peer = .{ .chat = 0 };
    try std.testing.expectError(error.InvalidPeer, request.query());
    request.from_peer = .self;
    request.to_peer = .{ .user = .{ .id = -1, .access_hash = 0 } };
    try std.testing.expectError(error.InvalidPeer, request.query());
}

fn testMapping(random_id: i64, id: i32) Update {
    return .{ .message_id = .{ .id = id, .random_id = random_id } };
}

fn container(items: []const Update) !Updates.Container {
    return .{
        .updates = try api.full.Vector(Update).fromSlice(items, .{}),
        .users = .{ .count = 0, .limits = .{} },
        .chats = .{ .count = 0, .limits = .{} },
        .date = 1,
        .seq_start = null,
        .seq = 1,
    };
}

test "forward receipts own ordered IDs and ignore unrelated updates and identical repeats" {
    var items = [_]Update{
        testMapping(-11, 33),
        testMapping(999, 0),
        .{ .channel_too_long = .{ .channel_id = 1, .pts = null } },
        testMapping(22, 44),
        testMapping(-11, 33),
    };
    var batch = try container(&items);
    const receipt = try confirm(.{ .updates = batch }, &.{ 22, -11 });
    batch.seq_start = 1;
    const combined = try confirm(.{ .combined = batch }, &.{ 22, -11 });
    items[0] = testMapping(-11, 99);
    try std.testing.expectEqualSlices(i32, &.{ 44, 33 }, receipt.ids());
    try std.testing.expectEqualSlices(i32, &.{ 44, 33 }, combined.ids());
}

test "forward receipts never return partial, nonpositive or conflicting mappings" {
    const random_ids = &[_]i64{ 7, 8 };
    var items = [_]Update{ testMapping(7, 41), testMapping(8, 42), testMapping(7, 43) };
    const value: Updates = .{ .updates = try container(&items) };
    try std.testing.expectError(error.ConflictingSendResult, confirm(value, random_ids));
    items[2] = testMapping(99, 43);
    items[1] = testMapping(8, 41);
    try std.testing.expectError(error.ConflictingSendResult, confirm(value, random_ids));
    items[1] = testMapping(8, 0);
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(value, random_ids));
    items[1] = testMapping(9, 42);
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(value, random_ids));
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(.too_long, random_ids));
    try std.testing.expectError(error.DuplicateRandomId, confirm(value, &.{ 7, 7 }));
    try std.testing.expectError(error.InvalidForwardCount, confirm(value, &.{}));
}

test "short confirmations require a matching mapping or a single outgoing sent result" {
    const short: Updates = .{ .short = .{ .update = testMapping(17, 42), .date = 1 } };
    const receipt = try confirm(short, &.{17});
    try std.testing.expectEqualSlices(i32, &.{42}, receipt.ids());
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(short, &.{18}));
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(short, &.{ 17, 18 }));

    var sent: Updates = .{ .short_sent_message = .{
        .out = true,
        .id = 45,
        .pts = 2,
        .pts_count = 1,
        .date = 1,
        .entities = null,
        .ttl_period = null,
    } };
    const single = try confirm(sent, &.{17});
    try std.testing.expectEqualSlices(i32, &.{45}, single.ids());
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(sent, &.{ 17, 18 }));
    sent.short_sent_message.out = false;
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(sent, &.{17}));
    sent.short_sent_message.out = true;
    sent.short_sent_message.id = -1;
    try std.testing.expectError(error.SendOutcomeUnknown, confirm(sent, &.{17}));
}
