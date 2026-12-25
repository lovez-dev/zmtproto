//! Atomic application checkpoint: update cursor and copied reply effects move
//! together. Network ACKs never imply that an update cursor has been committed.

const std = @import("std");
const zmt = @import("zmtproto");
const Flow = @import("flow.zig").Flow;
const sync = zmt.api.update_sync;
const channels = @import("channels.zig");
const flow_module = @import("flow.zig");

pub const Snapshot = struct {
    authorization: ?zmt.auth.saved.Authorization = null,
    updates: ?sync.State = null,
    flow: Flow,
    channels: channels.State = .{},
    actions: @import("actions.zig").State = .{},
    history: @import("history.zig").State = .{},
    /// Explicit runtime opt-in; never restored from a checkpoint.
    actions_enabled: bool = false,

    pub fn clear(self: *Snapshot) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Apply to a candidate snapshot. A gap or callback failure must discard it.
    pub fn ingest(self: *Snapshot, io: std.Io, value: zmt.api.updates.Updates) !bool {
        const state = if (self.updates) |*s| s else return false;
        const envelope = try sync.beginEnvelope(state.*, value);
        if (envelope == .gap) return false;
        switch (value) {
            .too_long => return false,
            .short_message, .short_chat_message => |short| {
                switch (try sync.advancePts(state, short.pts, short.pts_count)) {
                    .gap => return false,
                    .duplicate => return true,
                    .apply => {},
                }
                try self.flow.ingest(io, value);
            },
            .short_sent_message => |short| {
                if (try sync.advancePts(state, short.pts, short.pts_count) == .gap) return false;
            },
            .short => |short| {
                if (!try self.liveUpdate(io, short.update, envelope != .duplicate)) return false;
            },
            .updates, .combined => |container| {
                var chats = container.chats.iterator();
                while (try chats.next()) |chat| self.learnChat(chat);
                var it = container.updates.iterator();
                while (try it.next()) |update| {
                    if (!try self.liveUpdate(io, update, envelope != .duplicate)) return false;
                }
                // A one-shot echo only knows the sender after applying the update.
                var users = container.users.iterator();
                while (try users.next()) |user| self.flow.learn(user);
            },
        }
        sync.finishEnvelope(state, value);
        return true;
    }

    /// Callback and inline queries cannot be reconstructed from a difference.
    /// Stage their copied answers even when the envelope cursor must await sync.
    /// The caller must checkpoint this candidate before acknowledging the packet.
    pub fn collectTransient(self: *Snapshot, value: zmt.api.updates.Updates) !bool {
        if (!self.actions_enabled) return false;
        const allowed = self.flow.allowed_user_id orelse return false;
        const previous = self.actions.len;
        switch (value) {
            .short => |short| try self.actions.collect(short.update, allowed),
            .updates, .combined => |container| {
                var iterator = container.updates.iterator();
                while (try iterator.next()) |update| try self.actions.collect(update, allowed);
            },
            else => {},
        }
        return self.actions.len != previous;
    }
    /// Whitelists are copied, and configured channels get independent cursors.
    /// On restart call this before consuming updates; unchanged IDs retain pts.
    pub fn configurePeers(self: *Snapshot, config: flow_module.Config) !void {
        var next = self.channels;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&next));
        // Drop only explicitly removed subscriptions; pending sends are checked
        // by Flow.configure before this candidate is installed.
        next.len = 0;
        for (config.channels) |channel| {
            try next.watch(channel.id, channel.access_hash);
            if (self.channels.get(channel.id)) |old| {
                const hash = if (channel.access_hash != 0) channel.access_hash else old.access_hash;
                next.get(channel.id).?.* = old.*;
                next.get(channel.id).?.access_hash = hash;
            }
        }
        try self.flow.configure(config);
        self.channels = next;
        self.channels.subscribe();
    }

    fn learnChat(self: *Snapshot, chat: zmt.api.updates.Chat) void {
        self.channels.learn(chat);
        self.flow.learnChat(chat);
    }

    fn appliedUpdate(self: *Snapshot, io: std.Io, update: zmt.api.updates.Update) !void {
        if (self.actions_enabled) {
            const allowed = self.flow.allowed_user_id orelse return error.InvalidInteractiveConfig;
            try self.actions.collect(update, allowed);
        }
        try self.flow.update(io, update);
    }

    fn liveUpdate(
        self: *Snapshot,
        io: std.Io,
        update: zmt.api.updates.Update,
        sequence_new: bool,
    ) !bool {
        if (update == .other and (try update.other.value()) == .updatePtsChanged)
            return false;
        const cursor = try update.cursor();
        if (cursor == .channel or update == .channel_too_long or update == .channel) {
            switch (try self.channels.observe(update)) {
                .apply => try self.appliedUpdate(io, update),
                .duplicate, .gap, .ignored => {},
            }
            return true;
        }
        if (cursor == .none and !sequence_new) return true;
        switch (try sync.advanceUpdate(&self.updates.?, update)) {
            .gap => return false,
            .duplicate => {},
            .apply => try self.appliedUpdate(io, update),
        }
        return true;
    }

    /// The caller saves this whole candidate only after all copied effects and
    /// the authoritative per-channel cursor have passed validation.
    pub fn channelDifference(
        self: *Snapshot,
        io: std.Io,
        id: i64,
        value: zmt.api.channel_sync.Difference,
    ) !bool {
        const final = try self.channels.applyDifference(id, value);
        switch (value) {
            .complete, .slice => |page| {
                var chats = page.chats.iterator();
                while (try chats.next()) |chat| self.learnChat(chat);
                var users = page.users.iterator();
                while (try users.next()) |user| self.flow.learn(user);
                var messages = page.new_messages.iterator();
                while (try messages.next()) |message| {
                    try checkChannelMessage(id, message);
                    try self.flow.message(io, message);
                    const entry = self.channels.get(id).?;
                    entry.last_message_id = @max(
                        entry.last_message_id,
                        channels.messageId(message),
                    );
                }
                var others = page.other_updates.iterator();
                while (try others.next()) |update| {
                    const cursor = try update.cursor();
                    if (cursor == .channel and cursor.channel.id != id) return error.WrongChannel;
                    try self.appliedUpdate(io, update);
                }
            },
            .empty, .too_long => {},
        }
        return final;
    }

    fn checkChannelMessage(id: i64, message: zmt.api.updates.Message) !void {
        const peer = switch (message) {
            .text, .media => |item| item.peer_id,
            .service => |item| item.peer_id,
            .empty => |item| item.peer orelse return,
        };
        if (peer != .channel or peer.channel != id) return error.WrongChannel;
    }

    /// Apply a bot-permitted channels.getMessages range. Every requested ID is
    /// validated by the shared history module before any application effects.
    pub fn channelHistory(self: *Snapshot, io: std.Io, id: i64, page: zmt.history.Page) !bool {
        try io.checkCancel();
        const done = try self.channels.applyHistory(id, page);
        var users = page.users.iterator();
        while (try users.next()) |user| self.flow.learn(user);
        var scratch: [64 * 1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        var messages = page.messages.iterator();
        while (try messages.next()) |message| {
            try io.checkCancel();
            if (message != .message) continue;
            const converted = try zmt.history.updateMessage(message, &scratch);
            try self.flow.message(io, converted);
        }
        try io.checkCancel();
        return done;
    }

    /// Difference pages carry an authoritative intermediate/final state; message
    /// IDs retained in the same checkpoint prevent duplicate application effects.
    pub fn difference(self: *Snapshot, io: std.Io, value: sync.Difference) !bool {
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
                var chats = page.chats.iterator();
                while (try chats.next()) |chat| self.learnChat(chat);
                var messages = page.new_messages.iterator();
                while (try messages.next()) |message| try self.flow.message(io, message);
                var others = page.other_updates.iterator();
                // Page state is authoritative: other_updates need no individual pts/qts checks.
                while (try others.next()) |update| {
                    const cursor = try update.cursor();
                    if (cursor == .channel or update == .channel_too_long or update == .channel) {
                        _ = try self.liveUpdate(io, update, true);
                    } else {
                        try self.appliedUpdate(io, update);
                    }
                }
                var users = page.users.iterator();
                while (try users.next()) |user| self.flow.learn(user);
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
        error.OperationTimeout, error.OperationFailed, error.ConnectionClosed, error.ReceiveFailed, error.PingTimeout, error.RpcTimeout, error.HandshakeTimeout, error.ServerRejectedRequest, error.ConnectionResetByPeer, error.ConnectionRefused, error.NetworkUnreachable, error.RemoteTransportError, error.ConnectionNotReady, error.ForcedReconnect, error.TemporaryKeyExpired => true,
        else => false,
    };
}

test "pts-changed recovery signals never commit an apparently contiguous envelope" {
    var published: Snapshot = .{
        .flow = try @import("flow.zig").Flow.init(false, 100, 200),
        .updates = .{ .pts = 10, .qts = 2, .date = 20, .seq = 3, .unread_count = 0 },
    };
    defer published.clear();
    var candidate = published;
    defer candidate.clear();
    var bytes: [12]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0x78d4dec1);
    try writer.writeInt(u32, 0x3354678f);
    try writer.writeInt(i32, 30);
    const value = try zmt.api.updates.Updates.decode(&bytes, .{});
    try std.testing.expect(!try candidate.ingest(std.testing.io, value));
    try std.testing.expectEqual(@as(i32, 10), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 20), candidate.updates.?.date);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.len);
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
    try std.testing.expect(retryable(error.TemporaryKeyExpired));
}

fn shortFixture(id: i32, pts: i32) zmt.api.updates.Updates {
    return .{ .short_message = .{ .out = false, .mentioned = false, .media_unread = false, .silent = false, .id = id, .user_id = 100, .message = "hello", .pts = pts, .pts_count = 1, .date = 1001, .fwd_from = null, .via_bot_id = null, .reply_to = null, .entities = null, .ttl_period = null } };
}

test "cursor and reply queue apply together; duplicates never produce another random ID" {
    var current: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    try std.testing.expect(!try candidate.ingest(std.testing.io, shortFixture(42, 12)));
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    candidate = current;
    try std.testing.expect(try candidate.ingest(std.testing.io, shortFixture(42, 11)));
    try std.testing.expectEqual(@as(i32, 11), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    const random_id = candidate.flow.queue[0].random_id;
    current = candidate; // Simulated successful checkpoint publication.
    candidate = current;
    try std.testing.expect(try candidate.ingest(std.testing.io, shortFixture(42, 11)));
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    var unsupported_text = shortFixture(43, 12);
    unsupported_text.short_message.message = &.{0xff};
    try std.testing.expectError(error.InvalidText, candidate.ingest(std.testing.io, unsupported_text));
    try std.testing.expectEqual(@as(i32, 11), current.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
}

fn mixedServiceBytes(output: []u8, service_pts: i32) ![]const u8 {
    var w: zmt.tl.Writer = .{ .output = output };
    // Independent pinned layer-238 words: text followed by a TTL service update.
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
    try std.testing.expect(!try candidate.ingest(std.testing.io, gap));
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
    try std.testing.expect(try candidate.ingest(std.testing.io, mixed));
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
    try std.testing.expect(try candidate.ingest(std.testing.io, mixed));
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.received);
    // A service-only short envelope exercises pts duplicate/gap rules independently of seq.
    var items = mixed.updates.updates.iterator();
    _ = try items.next();
    const service = (try items.next()).?;
    try std.testing.expect(try candidate.ingest(std.testing.io, .{ .short = .{ .update = service, .date = 1002 } }));
    var next = service;
    next.new_message.pts = 14;
    try std.testing.expect(!try candidate.ingest(std.testing.io, .{ .short = .{ .update = next, .date = 1003 } }));
    next.new_message.pts = 13;
    try std.testing.expect(try candidate.ingest(std.testing.io, .{ .short = .{ .update = next, .date = 1003 } }));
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
    for ([_]u32{ zmt.api.constructor_ids.@"updates.difference", 0, 0x1cb5c415, 1, zmt.api.constructor_ids.messageService, 0, 42, zmt.api.constructor_ids.peerUser, 100, 0, 1001, zmt.api.constructor_ids.messageActionSetMessagesTTL, 0, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, 0x1cb5c415, 0, zmt.api.constructor_ids.@"updates.state", 11, 0, 1001, 3, 0 }) |word| try w.writeInt(u32, word);
    const page = try sync.Difference.decode(try w.written(), .{});
    try std.testing.expect(try current.difference(std.testing.io, page));
    try std.testing.expectEqual(@as(i32, 11), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    try std.testing.expectEqual(@as(usize, 0), current.flow.received);
    try std.testing.expectEqual(@as(usize, 0), current.flow.seen_len);
}

fn pageBytes(output: []u8, tag: u32, pts: i32, seq: i32, mapping: ?i64) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, tag);
    try writer.writeInt(u32, 0); // flags: no topics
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
    try std.testing.expect(!try value.difference(std.testing.io, slice));
    try std.testing.expectEqual(@as(i32, 11), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), value.updates.?.seq);
    try std.testing.expectError(error.StalledDifference, value.difference(std.testing.io, slice));
    const complete = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.difference", 12, 4, null), .{});
    try std.testing.expect(try value.difference(std.testing.io, complete));
    try std.testing.expectEqual(@as(i32, 4), value.updates.?.seq);
    try std.testing.expectError(error.DifferenceTooLong, value.difference(std.testing.io, .{ .too_long = 100 }));
    try std.testing.expectEqualDeep(sync.State{ .pts = 12, .qts = 0, .date = 1001, .seq = 4, .unread_count = 0 }, value.updates.?);
    try std.testing.expectEqual(@as(i32, 4), value.updates.?.seq);
    try std.testing.expectError(error.RegressingUpdateState, value.difference(std.testing.io, .{ .empty = .{ .date = 900, .seq = 1 } }));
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

    try std.testing.expectError(error.DifferenceTooLong, value.difference(std.testing.io, .{ .too_long = 10 }));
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
    try std.testing.expect(try value.difference(std.testing.io, unmatched));
    try std.testing.expect(value.flow.uncertain);
    try std.testing.expectError(error.SendOutcomeUnknown, value.flow.next());
    const matched = try sync.Difference.decode(try pageBytes(&bytes, zmt.api.constructor_ids.@"updates.difference", 12, 4, 77), .{});
    try std.testing.expect(try value.difference(std.testing.io, matched));
    try std.testing.expect(!value.flow.uncertain);
    try std.testing.expectEqual(@as(usize, 1), value.flow.confirmed);
    try std.testing.expectEqual(@as(usize, 0), value.flow.len);
    try std.testing.expect(try value.difference(std.testing.io, matched));
    try std.testing.expectEqual(@as(usize, 1), value.flow.confirmed);
}

// Kept within the Bot package so store tests can reuse real layer-238 wire pages.
pub const MediaFixture = struct {
    pub const Kind = enum {
        text,
        empty,
        photo,
        document,
        webpage,
        geo,
        contact,
        venue,
        geo_live,
        poll,
        dice,
        unsupported,
        poll_update,
        reactions_update,
        vote,
        reaction,
        reactions,
        unknown,
        malformed,
    };
    pub const Item = struct {
        id: i32,
        kind: Kind,
        text: []const u8 = "caption must not be echoed",
        pts: ?i32 = null,
        qts: i32 = 1,
    };

    fn message(w: *zmt.tl.Writer, item: Item) !void {
        try w.writeInt(u32, zmt.api.constructor_ids.message);
        try w.writeInt(u32, if (item.kind == .text) 0 else 1 << 9);
        try w.writeInt(u32, 0);
        try w.writeInt(i32, item.id);
        try w.writeInt(u32, zmt.api.constructor_ids.peerUser);
        try w.writeInt(i64, 100);
        try w.writeInt(i32, 1001);
        try w.writeString(item.text);
        switch (item.kind) {
            .text => {},
            .empty => try w.writeInt(u32, zmt.api.constructor_ids.messageMediaEmpty),
            .photo, .document => {
                const photo = item.kind == .photo;
                try w.writeInt(u32, if (photo) 0xe216eb63 else 0x52d8ccd9);
                try w.writeInt(u32, 1);
                try w.writeInt(u32, if (photo) 0xfb197a65 else 0x8fd4c4d8);
                try w.writeInt(u32, 0);
                try w.writeInt(i64, 501);
                try w.writeInt(i64, 502);
                try w.writeBytes("borrowed file reference");
                try w.writeInt(i32, 1001);
                if (photo) {
                    try w.writeVectorHeader(0);
                    try w.writeInt(i32, 2);
                } else {
                    try w.writeString("application/pdf");
                    try w.writeInt(i64, 123);
                    try w.writeInt(i32, 2);
                    try w.writeVectorHeader(0);
                }
            },
            .webpage => {
                try w.writeInt(u32, 0xddf10c3b);
                try w.writeInt(u32, 0);
                try w.writeInt(u32, 0xe89c45b2);
                try w.writeInt(u32, 0);
                try w.writeInt(i64, 503);
                try w.writeString("https://example.invalid/media");
                try w.writeString("example.invalid/media");
                try w.writeInt(i32, 504);
            },
            .geo, .venue, .geo_live => {
                try w.writeInt(u32, switch (item.kind) {
                    .geo => zmt.api.constructor_ids.messageMediaGeo,
                    .venue => zmt.api.constructor_ids.messageMediaVenue,
                    else => zmt.api.constructor_ids.messageMediaGeoLive,
                });
                if (item.kind == .geo_live) {
                    try w.writeInt(u32, 0);
                }
                try w.writeInt(u32, zmt.api.constructor_ids.geoPointEmpty);
                if (item.kind == .venue) {
                    for ([_][]const u8{ "title", "address", "provider", "id", "type" }) |text| {
                        try w.writeString(text);
                    }
                }
                if (item.kind == .geo_live) {
                    try w.writeInt(i32, 60);
                }
            },
            .contact => {
                try w.writeInt(u32, zmt.api.constructor_ids.messageMediaContact);
                for ([_][]const u8{ "+10000000000", "first", "last", "vcard" }) |text| {
                    try w.writeString(text);
                }
                try w.writeInt(i64, 100);
            },
            .poll => {
                try w.writeInt(u32, zmt.api.constructor_ids.messageMediaPoll);
                try w.writeInt(u32, 0);
                try w.writeInt(u32, zmt.api.constructor_ids.poll);
                try w.writeInt(i64, 501);
                try w.writeInt(u32, 0);
                try w.writeInt(u32, zmt.api.constructor_ids.textWithEntities);
                try w.writeString("question");
                try w.writeVectorHeader(0);
                try w.writeVectorHeader(0);
                try w.writeInt(i64, 502);
                try w.writeInt(u32, zmt.api.constructor_ids.pollResults);
                try w.writeInt(u32, 0);
            },
            .dice => {
                try w.writeInt(u32, zmt.api.constructor_ids.messageMediaDice);
                try w.writeInt(u32, 0);
                try w.writeInt(i32, 6);
                try w.writeString("\u{1f3b2}");
            },
            .unsupported => try w.writeInt(u32, zmt.api.constructor_ids.messageMediaUnsupported),
            .poll_update, .reactions_update, .vote, .reaction, .reactions => unreachable,
            .unknown => try w.writeInt(u32, 0xdeadbeef),
            .malformed => {
                try w.writeInt(u32, 0xe216eb63);
                try w.writeInt(u32, 1);
                // Photo is required by flags.0; a Document constructor is invalid here.
                try w.writeInt(u32, 0x8fd4c4d8);
            },
        }
    }

    fn isUpdate(item: Item) bool {
        return switch (item.kind) {
            .poll_update, .reactions_update, .vote, .reaction, .reactions => true,
            else => false,
        };
    }

    fn peer(w: *zmt.tl.Writer) !void {
        try w.writeInt(u32, zmt.api.constructor_ids.peerUser);
        try w.writeInt(i64, 100);
    }

    fn update(w: *zmt.tl.Writer, item: Item) !void {
        switch (item.kind) {
            .poll_update => {
                try w.writeInt(u32, zmt.api.constructor_ids.updateMessagePoll);
                try w.writeInt(u32, 0);
                try w.writeInt(i64, 501);
                try w.writeInt(u32, zmt.api.constructor_ids.pollResults);
                try w.writeInt(u32, 0);
            },
            .reactions_update => {
                try w.writeInt(u32, zmt.api.constructor_ids.updateMessageReactions);
                try w.writeInt(u32, 0);
                try peer(w);
                try w.writeInt(i32, item.id);
                try w.writeInt(u32, zmt.api.constructor_ids.messageReactions);
                try w.writeInt(u32, 0);
                try w.writeVectorHeader(0);
            },
            .vote => {
                try w.writeInt(u32, zmt.api.constructor_ids.updateMessagePollVote);
                try w.writeInt(i64, 501);
                try peer(w);
                try w.writeVectorHeader(1);
                try w.writeBytes("yes");
                try w.writeVectorHeader(1);
                try w.writeInt(i32, 0);
                try w.writeInt(i32, item.qts);
            },
            .reaction, .reactions => {
                try w.writeInt(u32, if (item.kind == .reaction)
                    zmt.api.constructor_ids.updateBotMessageReaction
                else
                    zmt.api.constructor_ids.updateBotMessageReactions);
                try peer(w);
                try w.writeInt(i32, item.id);
                try w.writeInt(i32, 1001);
                if (item.kind == .reaction) {
                    try peer(w);
                    try w.writeVectorHeader(0);
                }
                try w.writeVectorHeader(1);
                if (item.kind == .reactions) {
                    try w.writeInt(u32, zmt.api.constructor_ids.reactionCount);
                    try w.writeInt(u32, 0);
                }
                try w.writeInt(u32, zmt.api.constructor_ids.reactionEmoji);
                try w.writeString("\u{1f44d}");
                if (item.kind == .reactions) {
                    try w.writeInt(i32, 1);
                }
                try w.writeInt(i32, item.qts);
            },
            else => unreachable,
        }
    }

    fn users(w: *zmt.tl.Writer) !void {
        try w.writeVectorHeader(1);
        try w.writeInt(u32, zmt.api.constructor_ids.user);
        try w.writeInt(u32, 1);
        try w.writeInt(u32, 0);
        try w.writeInt(i64, 100);
        try w.writeInt(i64, 7);
    }

    pub fn envelope(output: []u8, items: []const Item, first_pts: i32, seq: i32) ![]const u8 {
        var w: zmt.tl.Writer = .{ .output = output };
        try w.writeInt(u32, zmt.api.constructor_ids.updates);
        try w.writeVectorHeader(@intCast(items.len));
        var pts = first_pts;
        for (items) |item| {
            if (isUpdate(item)) {
                try update(&w, item);
            } else {
                try w.writeInt(u32, zmt.api.constructor_ids.updateNewMessage);
                try message(&w, item);
                try w.writeInt(i32, item.pts orelse pts);
                try w.writeInt(i32, 1);
                pts += 1;
            }
        }
        try users(&w);
        try w.writeVectorHeader(0);
        try w.writeInt(i32, 1001);
        try w.writeInt(i32, seq);
        return w.written();
    }

    pub fn difference(
        output: []u8,
        items: []const Item,
        slice: bool,
        pts: i32,
        seq: i32,
    ) ![]const u8 {
        return differenceQts(output, items, slice, pts, 0, seq);
    }

    pub fn differenceQts(
        output: []u8,
        items: []const Item,
        slice: bool,
        pts: i32,
        qts: i32,
        seq: i32,
    ) ![]const u8 {
        var w: zmt.tl.Writer = .{ .output = output };
        try w.writeInt(u32, if (slice)
            zmt.api.constructor_ids.@"updates.differenceSlice"
        else
            zmt.api.constructor_ids.@"updates.difference");
        try w.writeInt(u32, 0); // flags: no topics
        var update_count: u32 = 0;
        for (items) |item| {
            update_count += @intFromBool(isUpdate(item));
        }
        try w.writeVectorHeader(@as(u32, @intCast(items.len)) - update_count);
        for (items) |item| {
            if (!isUpdate(item)) {
                try message(&w, item);
            }
        }
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(update_count);
        for (items) |item| {
            if (isUpdate(item)) {
                try update(&w, item);
            }
        }
        try w.writeVectorHeader(0);
        try users(&w);
        try w.writeInt(u32, zmt.api.constructor_ids.@"updates.state");
        for ([_]i32{ pts, qts, 1001, seq, 0 }) |word| {
            try w.writeInt(i32, word);
        }
        return w.written();
    }
};

test "captioned media advances cursors without entropy or consuming the text dedup window" {
    var value: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer value.clear();
    var storage: [1024]u8 = undefined;
    const media_items = [_]MediaFixture.Item{
        .{ .id = 42, .kind = .photo },
        .{ .id = 43, .kind = .document },
        .{ .id = 44, .kind = .webpage },
    };
    const media = try zmt.api.updates.Updates.decode(
        try MediaFixture.envelope(&storage, &media_items, 11, 3),
        .{},
    );
    try std.testing.expect(try value.ingest(std.Io.failing, media));
    try std.testing.expectEqual(@as(i32, 13), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), value.flow.received);
    try std.testing.expectEqual(@as(usize, 0), value.flow.len);
    try std.testing.expectEqual(@as(usize, 0), value.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 0), value.flow.seen_next);

    // More media than the dedup capacity must not evict a previously seen text ID.
    const text = try zmt.api.updates.Updates.decode(
        try MediaFixture.envelope(&storage, &.{.{
            .id = 42,
            .kind = .text,
            .text = "hello",
        }}, 14, 4),
        .{},
    );
    try std.testing.expect(try value.ingest(std.testing.io, text));
    const random_id = value.flow.queue[0].random_id;
    for (0..130) |index| {
        const next_pts = 15 + @as(i32, @intCast(index));
        const next_seq = 5 + @as(i32, @intCast(index));
        const next = try zmt.api.updates.Updates.decode(
            try MediaFixture.envelope(&storage, &.{.{
                .id = 1000 + @as(i32, @intCast(index)),
                .kind = .photo,
            }}, next_pts, next_seq),
            .{},
        );
        try std.testing.expect(try value.ingest(std.Io.failing, next));
    }
    const replay = try zmt.api.updates.Updates.decode(
        try MediaFixture.envelope(&storage, &.{.{
            .id = 42,
            .kind = .text,
            .text = "hello",
        }}, 145, 135),
        .{},
    );
    try std.testing.expect(try value.ingest(std.Io.failing, replay));
    try std.testing.expectEqual(@as(usize, 1), value.flow.received);
    try std.testing.expectEqual(@as(usize, 1), value.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(random_id, value.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("hello", (try value.flow.next()).?.message);
}

test "mixed text and media envelopes publish only complete candidates and ignore duplicate replay" {
    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    var storage: [1024]u8 = undefined;
    const gap = try zmt.api.updates.Updates.decode(try MediaFixture.envelope(&storage, &.{
        .{ .id = 42, .kind = .text, .text = "hello" },
        .{ .id = 43, .kind = .photo, .pts = 13 },
    }, 11, 3), .{});
    try std.testing.expect(!try candidate.ingest(std.testing.io, gap));
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), current.flow.received);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);

    candidate = current;
    const mixed = try zmt.api.updates.Updates.decode(try MediaFixture.envelope(&storage, &.{
        .{ .id = 42, .kind = .text, .text = "hello" },
        .{ .id = 43, .kind = .photo },
        .{ .id = 44, .kind = .document },
        .{ .id = 45, .kind = .webpage },
        .{ .id = 46, .kind = .empty, .text = "empty media remains text" },
    }, 11, 3), .{});
    try std.testing.expect(try candidate.ingest(std.testing.io, mixed));
    current = candidate;
    try std.testing.expectEqual(@as(i32, 15), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.seq);
    try std.testing.expectEqual(@as(i32, 1001), current.updates.?.date);
    try std.testing.expectEqual(@as(usize, 2), current.flow.received);
    try std.testing.expectEqual(@as(usize, 2), current.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 2), current.flow.len);
    try std.testing.expectEqualStrings("hello", current.flow.queue[0].text[0..5]);
    try std.testing.expectEqualStrings(
        "empty media remains text",
        current.flow.queue[1].text[0..current.flow.queue[1].len],
    );
    const random_id = current.flow.queue[0].random_id;
    candidate = current;
    try std.testing.expect(try candidate.ingest(std.Io.failing, mixed));
    try std.testing.expectEqual(@as(usize, 2), candidate.flow.received);
    try std.testing.expectEqual(@as(usize, 2), candidate.flow.len);
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
}

test "difference slice and final media pages preserve text dedup and authoritative state" {
    var value: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer value.clear();
    var storage: [1024]u8 = undefined;
    const media = try sync.Difference.decode(try MediaFixture.difference(&storage, &.{
        .{ .id = 42, .kind = .photo },
        .{ .id = 43, .kind = .document },
    }, true, 12, 0), .{});
    try std.testing.expect(!try value.difference(std.Io.failing, media));
    try std.testing.expectEqual(@as(i32, 12), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), value.flow.received);
    try std.testing.expectEqual(@as(usize, 0), value.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 0), value.flow.len);

    const slice = try sync.Difference.decode(try MediaFixture.difference(&storage, &.{
        .{ .id = 42, .kind = .text, .text = "recovered text" },
        .{ .id = 44, .kind = .webpage },
    }, true, 14, 0), .{});
    try std.testing.expect(!try value.difference(std.testing.io, slice));
    const random_id = value.flow.queue[0].random_id;
    const final = try sync.Difference.decode(try MediaFixture.difference(&storage, &.{
        .{ .id = 42, .kind = .text, .text = "recovered text" },
        .{ .id = 43, .kind = .document },
        .{ .id = 44, .kind = .webpage },
    }, false, 16, 5), .{});
    try std.testing.expect(try value.difference(std.Io.failing, final));
    try std.testing.expect(try value.difference(std.Io.failing, final));
    try std.testing.expectEqual(@as(i32, 16), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 5), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), value.flow.received);
    try std.testing.expectEqual(@as(usize, 1), value.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(random_id, value.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("recovered text", (try value.flow.next()).?.message);
}

test "media and qts wire updates preserve text effects and discard candidates on later gaps" {
    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    var storage: [2048]u8 = undefined;
    const gap = try zmt.api.updates.Updates.decode(try MediaFixture.envelope(&storage, &.{
        .{ .id = 42, .kind = .text, .text = "hello" },
        .{ .id = 42, .kind = .vote, .qts = 1 },
        .{ .id = 42, .kind = .reaction, .qts = 3 },
    }, 11, 3), .{});
    try std.testing.expect(!try candidate.ingest(std.testing.io, gap));
    try std.testing.expectEqual(@as(i32, 11), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 1), candidate.updates.?.qts);
    try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 0), current.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 2), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);

    candidate = current;
    const mixed = try zmt.api.updates.Updates.decode(try MediaFixture.envelope(&storage, &.{
        .{ .id = 43, .kind = .geo },
        .{ .id = 42, .kind = .vote, .qts = 1 },
        .{ .id = 44, .kind = .contact },
        .{ .id = 42, .kind = .text, .text = "hello" },
        .{ .id = 42, .kind = .reaction, .qts = 2 },
        .{ .id = 45, .kind = .venue },
        .{ .id = 42, .kind = .poll_update },
        .{ .id = 46, .kind = .geo_live },
        .{ .id = 42, .kind = .reactions_update },
        .{ .id = 47, .kind = .poll },
        .{ .id = 42, .kind = .reactions, .qts = 3 },
        .{ .id = 48, .kind = .dice },
        .{ .id = 49, .kind = .unsupported },
    }, 11, 3), .{});
    try std.testing.expect(try candidate.ingest(std.testing.io, mixed));
    current = candidate;
    try std.testing.expectEqual(@as(i32, 18), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), current.flow.received);
    try std.testing.expectEqual(@as(usize, 1), current.flow.seen_len);
    try std.testing.expectEqual(@as(i32, 42), current.flow.seen[0]);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
    const random_id = current.flow.queue[0].random_id;
    try std.testing.expect(try current.ingest(std.Io.failing, mixed));

    const duplicates = try zmt.api.updates.Updates.decode(
        try MediaFixture.envelope(&storage, &.{
            .{ .id = 42, .kind = .vote, .qts = 1 },
            .{ .id = 42, .kind = .reaction, .qts = 2 },
            .{ .id = 42, .kind = .reactions, .qts = 3 },
            .{ .id = 42, .kind = .poll_update },
            .{ .id = 42, .kind = .reactions_update },
        }, 19, 4),
        .{},
    );
    try std.testing.expect(try current.ingest(std.Io.failing, duplicates));
    try std.testing.expectEqual(@as(i32, 18), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), current.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 4), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), current.flow.received);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
    try std.testing.expectEqual(random_id, current.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("hello", (try current.flow.next()).?.message);
}

test "difference qts snapshots override individual vote and reaction cursors across slice and final" {
    var value: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 1, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer value.clear();
    var storage: [2048]u8 = undefined;
    const items = [_]MediaFixture.Item{
        .{ .id = 42, .kind = .text, .text = "recovered text" },
        .{ .id = 43, .kind = .geo },
        .{ .id = 44, .kind = .contact },
        .{ .id = 45, .kind = .venue },
        .{ .id = 46, .kind = .geo_live },
        .{ .id = 47, .kind = .poll },
        .{ .id = 48, .kind = .dice },
        .{ .id = 49, .kind = .unsupported },
        .{ .id = 42, .kind = .vote, .qts = 90 },
        .{ .id = 42, .kind = .reaction, .qts = 100 },
        .{ .id = 42, .kind = .reactions, .qts = 110 },
        .{ .id = 42, .kind = .poll_update },
        .{ .id = 42, .kind = .reactions_update },
    };
    const slice = try sync.Difference.decode(
        try MediaFixture.differenceQts(&storage, &items, true, 18, 4, 0),
        .{},
    );
    try std.testing.expect(!try value.difference(std.testing.io, slice));
    try std.testing.expectEqual(@as(i32, 18), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 4), value.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 2), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    const random_id = value.flow.queue[0].random_id;

    const final = try sync.Difference.decode(
        try MediaFixture.differenceQts(&storage, &items, false, 20, 8, 5),
        .{},
    );
    try std.testing.expect(try value.difference(std.Io.failing, final));
    try std.testing.expect(try value.difference(std.Io.failing, final));
    try std.testing.expectEqual(@as(i32, 20), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 8), value.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 5), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), value.flow.received);
    try std.testing.expectEqual(@as(usize, 1), value.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(random_id, value.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("recovered text", (try value.flow.next()).?.message);

    const regressing = try sync.Difference.decode(
        try MediaFixture.differenceQts(&storage, &.{}, false, 20, 7, 5),
        .{},
    );
    try std.testing.expectError(
        error.RegressingUpdateState,
        value.difference(std.Io.failing, regressing),
    );
    try std.testing.expectEqual(@as(i32, 8), value.updates.?.qts);
}

test "unknown or malformed later media rejects the whole decoded update or difference" {
    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    var storage: [1024]u8 = undefined;
    for ([_]MediaFixture.Kind{ .unknown, .malformed }) |kind| {
        const items = [_]MediaFixture.Item{
            .{ .id = 42, .kind = .text, .text = "never publish" },
            .{ .id = 43, .kind = kind },
        };
        var candidate = current;
        defer candidate.clear();
        const body = try MediaFixture.envelope(&storage, &items, 11, 3);
        if (zmt.api.updates.Updates.decode(body, .{})) |decoded| {
            _ = try candidate.ingest(std.testing.io, decoded);
            return error.AcceptedInvalidMedia;
        } else |err| {
            try std.testing.expectEqual(error.UnexpectedConstructor, err);
        }
        const page = try MediaFixture.difference(&storage, &items, false, 12, 3);
        if (sync.Difference.decode(page, .{})) |decoded| {
            _ = try candidate.difference(std.testing.io, decoded);
            return error.AcceptedInvalidMedia;
        } else |err| {
            try std.testing.expectEqual(error.UnexpectedConstructor, err);
        }
        try std.testing.expectEqualDeep(current.updates, candidate.updates);
        try std.testing.expectEqual(@as(usize, 0), candidate.flow.len);
        try std.testing.expectEqual(@as(usize, 0), candidate.flow.received);
        try std.testing.expectEqual(@as(usize, 0), current.flow.len);
        try std.testing.expectEqual(@as(usize, 0), current.flow.seen_len);
    }
}
