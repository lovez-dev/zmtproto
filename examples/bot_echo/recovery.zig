//! Atomic application checkpoint: update cursor and copied reply effects move
//! together. Network ACKs never imply that an update cursor has been committed.

const std = @import("std");
const zmt = @import("zmtproto");
const Flow = @import("flow.zig").Flow;
const sync = zmt.api.update_sync;

pub const Snapshot = struct {
    authorization: ?zmt.auth.saved.Authorization = null,
    updates: ?sync.State = null,
    flow: Flow,

    pub fn clear(self: *Snapshot) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Apply to a candidate snapshot. A gap or callback failure must discard it.
    pub fn ingest(self: *Snapshot, value: zmt.api.updates.Updates) !bool {
        const state = if (self.updates) |*s| s else return false;
        switch (try sync.beginEnvelope(state.*, value)) {
            .gap => return false,
            .duplicate => return true,
            .apply => {},
        }
        switch (value) {
            .too_long => return false,
            .short_message, .short_chat_message => |short| {
                switch (try sync.advancePts(state, short.pts, short.pts_count)) {
                    .gap => return false,
                    .duplicate => return true,
                    .apply => {},
                }
                try self.flow.ingest(value);
            },
            .short_sent_message => |short| {
                if (try sync.advancePts(state, short.pts, short.pts_count) == .gap) return false;
            },
            .short => |short| {
                switch (try sync.advanceUpdate(state, short.update)) {
                    .gap => return false,
                    .duplicate => {},
                    .apply => try self.flow.update(short.update),
                }
            },
            .updates, .combined => |container| {
                var users = container.users.iterator();
                while (try users.next()) |user| self.flow.learn(user);
                var it = container.updates.iterator();
                while (try it.next()) |update| switch (try sync.advanceUpdate(state, update)) {
                    .gap => return false,
                    .duplicate => {},
                    .apply => try self.flow.update(update),
                };
            },
        }
        sync.finishEnvelope(state, value);
        return true;
    }

    /// Difference pages carry an authoritative intermediate/final state; message
    /// IDs retained in the same checkpoint prevent duplicate application effects.
    pub fn difference(self: *Snapshot, value: sync.Difference) !bool {
        const old = self.updates orelse return error.MissingUpdateState;
        switch (value) {
            .too_long => return error.DifferenceTooLong,
            .empty => |empty| {
                if (empty.seq < old.seq or empty.date < old.date) return error.RegressingUpdateState;
                self.updates.?.seq = empty.seq;
                self.updates.?.date = empty.date;
                return true;
            },
            .complete, .slice => |page| {
                if (page.state.pts < old.pts or page.state.qts < old.qts or page.state.date < old.date or (value == .complete and page.state.seq < old.seq)) return error.RegressingUpdateState;
                var users = page.users.iterator();
                while (try users.next()) |user| self.flow.learn(user);
                var messages = page.new_messages.iterator();
                while (try messages.next()) |message| try self.flow.message(message);
                var others = page.other_updates.iterator();
                while (try others.next()) |update| try self.flow.update(update);
                var next = page.state;
                // differenceSlice's seq is not yet the final sequence boundary.
                if (value == .slice) next.seq = old.seq;
                if (value == .slice and std.meta.eql(next, old)) return error.StalledDifference;
                self.updates = next;
                return value == .complete;
            },
        }
    }
};

pub const Backoff = struct {
    failures: u8 = 0,
    pub fn next(self: *Backoff, jitter: u16) u64 {
        const shift: u6 = @intCast(@min(self.failures, 5));
        const seconds: u64 = @min(@as(u64, 1) << shift, 30);
        self.failures +|= 1;
        return seconds * std.time.ns_per_s + @as(u64, jitter % 250) * std.time.ns_per_ms;
    }
    pub fn reset(self: *Backoff) void {
        self.failures = 0;
    }
};

pub fn retryable(err: anyerror) bool {
    return switch (err) {
        error.OperationTimeout, error.OperationFailed, error.ConnectionClosed, error.ReceiveFailed, error.PingTimeout, error.RpcTimeout, error.HandshakeTimeout, error.ServerRejectedRequest, error.ConnectionResetByPeer, error.ConnectionRefused, error.NetworkUnreachable, error.RemoteTransportError, error.ConnectionNotReady, error.ForcedReconnect => true,
        else => false,
    };
}

test "backoff is bounded and resets only after a stable connection" {
    var backoff: Backoff = .{};
    try std.testing.expectEqual(std.time.ns_per_s, backoff.next(0));
    try std.testing.expectEqual(2 * std.time.ns_per_s, backoff.next(0));
    for (0..100) |_| try std.testing.expect(backoff.next(249) <= 30 * std.time.ns_per_s + 249 * std.time.ns_per_ms);
    backoff.reset();
    try std.testing.expectEqual(std.time.ns_per_s, backoff.next(0));
    try std.testing.expect(!retryable(error.UnknownFlags));
    try std.testing.expect(!retryable(error.SendRejected));
    try std.testing.expect(retryable(error.PingTimeout));
}

fn shortFixture(id: i32, pts: i32) zmt.api.updates.Updates {
    return .{ .short_message = .{ .out = false, .mentioned = false, .media_unread = false, .silent = false, .id = id, .user_id = 100, .message = "hello", .pts = pts, .pts_count = 1, .date = 1001, .fwd_from = null, .via_bot_id = null, .reply_to = null, .entities = null, .ttl_period = null } };
}

test "cursor and reply queue apply together; duplicates never produce another random ID" {
    var current: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    try std.testing.expect(!try candidate.ingest(shortFixture(42, 12)));
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    candidate = current;
    try std.testing.expect(try candidate.ingest(shortFixture(42, 11)));
    try std.testing.expectEqual(@as(i32, 11), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    const random_id = candidate.flow.queue[0].random_id;
    current = candidate; // Simulated successful checkpoint publication.
    candidate = current;
    try std.testing.expect(try candidate.ingest(shortFixture(42, 11)));
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    var unsupported_text = shortFixture(43, 12);
    unsupported_text.short_message.message = &.{0xff};
    try std.testing.expectError(error.InvalidText, candidate.ingest(unsupported_text));
    try std.testing.expectEqual(@as(i32, 11), current.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
}

fn mixedServiceBytes(output: []u8, service_pts: i32) ![]const u8 {
    var w: zmt.tl.Writer = .{ .output = output };
    // Independent pinned layer-232 words: text followed by a TTL service update.
    for ([_]u32{ zmt.api.constructor_ids.updates, 0x1cb5c415, 2, zmt.api.constructor_ids.updateNewMessage, zmt.api.constructor_ids.message, 0, 0, 42, zmt.api.constructor_ids.peerUser, 100, 0, 1001 }) |word| try w.writeInt(u32, word);
    try w.writeString("hello");
    for ([_]u32{ 11, 1, zmt.api.constructor_ids.updateNewMessage, zmt.api.constructor_ids.messageService, 0, 43, zmt.api.constructor_ids.peerUser, 100, 0, 1001, zmt.api.constructor_ids.messageActionSetMessagesTTL, 0, 86400 }) |word| try w.writeInt(u32, word);
    try w.writeInt(i32, service_pts);
    for ([_]u32{ 1, 0x1cb5c415, 0, 0x1cb5c415, 0, 1001, 3 }) |word| try w.writeInt(u32, word);
    return w.written();
}

test "TTL service advances pts without replies and mixed envelopes publish only complete candidates" {
    var current: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    var storage: [256]u8 = undefined;
    const gap = try zmt.api.updates.Updates.decode(try mixedServiceBytes(&storage, 13), .{});
    try std.testing.expect(!try candidate.ingest(gap));
    // The first update mutated the candidate; a later gap must discard that copy.
    try std.testing.expectEqual(@as(i32, 11), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), current.updates.?.seq);
    try std.testing.expectEqual(@as(i32, 1000), current.updates.?.date);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    try std.testing.expectEqual(@as(usize, 0), current.flow.received);
    candidate = current;
    const body = try mixedServiceBytes(&storage, 12);
    const mixed = try zmt.api.updates.Updates.decode(body, .{});
    try std.testing.expect(try candidate.ingest(mixed));
    try std.testing.expectEqual(@as(i32, 12), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), candidate.updates.?.seq);
    try std.testing.expectEqual(@as(i32, 1001), candidate.updates.?.date);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.received);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    try std.testing.expectEqualStrings("hello", candidate.flow.queue[0].text[0..candidate.flow.queue[0].len]);
    current = candidate; // Only this complete candidate is eligible for publication.
    const random_id = current.flow.queue[0].random_id;
    candidate = current;
    try std.testing.expect(try candidate.ingest(mixed));
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.received);
    // A service-only short envelope exercises pts duplicate/gap rules independently of seq.
    var items = mixed.updates.updates.iterator();
    _ = try items.next();
    const service = (try items.next()).?;
    try std.testing.expect(try candidate.ingest(.{ .short = .{ .update = service, .date = 1002 } }));
    var next = service;
    next.new_message.pts = 14;
    try std.testing.expect(!try candidate.ingest(.{ .short = .{ .update = next, .date = 1003 } }));
    next.new_message.pts = 13;
    try std.testing.expect(try candidate.ingest(.{ .short = .{ .update = next, .date = 1003 } }));
    try std.testing.expectEqual(@as(i32, 13), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.received);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    // A malformed later object fails decoding before any candidate can be applied.
    for (0..body.len) |end| try std.testing.expectError(error.EndOfInput, zmt.api.updates.Updates.decode(body[0..end], .{}));
    try std.testing.expectError(error.LengthLimit, zmt.api.updates.Updates.decode(body, .{ .max_vector_items = 1 }));
    storage[96] ^= 1; // TTL action constructor, after the valid text update.
    try std.testing.expectError(error.UnexpectedConstructor, zmt.api.updates.Updates.decode(body, .{}));
    try std.testing.expectEqual(@as(i32, 12), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
}

test "difference TTL service page advances state without echo effects" {
    var current: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    var storage: [128]u8 = undefined;
    var w: zmt.tl.Writer = .{ .output = &storage };
    for ([_]u32{ zmt.api.constructor_ids.@"updates.difference", 0x1cb5c415, 1, zmt.api.constructor_ids.messageService, 0, 42, zmt.api.constructor_ids.peerUser, 100, 0, 1001, zmt.api.constructor_ids.messageActionSetMessagesTTL, 0, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, zmt.api.constructor_ids.@"updates.state", 11, 0, 1001, 3, 0 }) |word| try w.writeInt(u32, word);
    const page = try sync.Difference.decode(try w.written(), .{});
    try std.testing.expect(try current.difference(page));
    try std.testing.expectEqual(@as(i32, 11), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    try std.testing.expectEqual(@as(usize, 0), current.flow.received);
    try std.testing.expectEqual(@as(usize, 0), current.flow.seen_len);
}

fn pageBytes(output: []u8, tag: u32, pts: i32, seq: i32, mapping: ?i64) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, tag);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(if (mapping != null) 1 else 0);
    if (mapping) |random_id| {
        try writer.writeInt(u32, zmt.api.constructor_ids.updateMessageID);
        try writer.writeInt(i32, 99);
        try writer.writeInt(i64, random_id);
    }
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(u32, zmt.api.constructor_ids.@"updates.state");
    for ([_]i32{ pts, 0, 1001, seq, 0 }) |value| try writer.writeInt(i32, value);
    return writer.written();
}

test "difference pages advance intermediate pts and retain seq until the final page" {
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    var bytes: [256]u8 = undefined;
    const slice = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.differenceSlice", 11, 0, null), .{});
    try std.testing.expect(!try value.difference(slice));
    try std.testing.expectEqual(@as(i32, 11), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), value.updates.?.seq);
    try std.testing.expectError(error.StalledDifference, value.difference(slice));
    const complete = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.difference", 12, 4, null), .{});
    try std.testing.expect(try value.difference(complete));
    try std.testing.expectEqual(@as(i32, 4), value.updates.?.seq);
    try std.testing.expectError(error.DifferenceTooLong, value.difference(.{ .too_long = 100 }));
    try std.testing.expectEqualDeep(sync.State{ .pts = 12, .qts = 0, .date = 1001, .seq = 4, .unread_count = 0 }, value.updates.?);
    try std.testing.expectEqual(@as(i32, 4), value.updates.?.seq);
    try std.testing.expectError(error.RegressingUpdateState, value.difference(.{ .empty = .{ .date = 900, .seq = 1 } }));
}

test "differenceTooLong leaves the saved cursor and unknown reply paused for operator recovery" {
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    value.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(value.flow.queue[0].text[0..5], "hello");
    value.flow.len = 1;
    try value.flow.prepare();
    value.flow.disconnected();
    const saved_cursor = value.updates.?;

    try std.testing.expectError(error.DifferenceTooLong, value.difference(.{ .too_long = 10 }));
    try std.testing.expectEqualDeep(saved_cursor, value.updates.?);
    try std.testing.expect(value.flow.uncertain);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(@as(i64, 77), value.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 0), value.flow.confirmed);
    try std.testing.expectError(error.SendOutcomeUnknown, value.flow.next());
}

test "matching difference mappings resolve a restored unknown send without retrying" {
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    value.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(value.flow.queue[0].text[0..5], "hello");
    value.flow.len = 1;
    try value.flow.prepare();
    value.flow.disconnected();
    var bytes: [256]u8 = undefined;
    const unmatched = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.difference", 11, 3, 78), .{});
    try std.testing.expect(try value.difference(unmatched));
    try std.testing.expect(value.flow.uncertain);
    try std.testing.expectError(error.SendOutcomeUnknown, value.flow.next());
    const matched = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.difference", 12, 4, 77), .{});
    try std.testing.expect(try value.difference(matched));
    try std.testing.expect(!value.flow.uncertain);
    try std.testing.expectEqual(@as(usize, 1), value.flow.confirmed);
    try std.testing.expectEqual(@as(usize, 0), value.flow.len);
    try std.testing.expect(try value.difference(matched));
    try std.testing.expectEqual(@as(usize, 1), value.flow.confirmed);
}
