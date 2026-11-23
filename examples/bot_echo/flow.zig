//! Socket-free private text echo queue. A reply is attempted once; unknown
//! outcomes stop processing. No access hash from a min User is retained.

const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const updates = api.updates;
const max_text_bytes = 4096;
const queue_capacity = 8;
const seen_capacity = 128;

pub const Reply = struct {
    message_id: i32,
    user_id: i64,
    random_id: i64,
    text: [max_text_bytes]u8 = undefined,
    len: usize,
};

pub const Flow = struct {
    allowed_user_id: ?i64,
    bot_id: i64,
    echo: bool,
    peer: ?struct { id: i64, access_hash: i64 } = null,
    queue: [queue_capacity]Reply = undefined,
    len: usize = 0,
    pending: ?u64 = null,
    /// Once true, no request can be started again with this flow.
    uncertain: bool = false,
    intent: bool = false,
    rejected: ?i32 = null,
    seen: [seen_capacity]i32 = undefined,
    seen_len: usize = 0,
    seen_next: usize = 0,
    received: usize = 0,
    ignored: usize = 0,
    confirmed: usize = 0,

    pub fn init(echo: bool, allowed: ?i64, bot_id: i64) !Flow {
        if (bot_id <= 0 or (echo and allowed == null)) return error.InvalidEchoConfig;
        if (allowed) |id| if (id <= 0 or id == bot_id) return error.InvalidEchoConfig;
        return .{ .echo = echo, .allowed_user_id = allowed, .bot_id = bot_id };
    }

    pub fn clear(self: *Flow) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    pub fn learn(self: *Flow, user: api.full.User) void {
        if (user != .user) return;
        const value = user.user;
        if (value.deleted or value.bot or value.min or self.allowed_user_id == null or value.id != self.allowed_user_id.?) return;
        const hash = value.access_hash orelse return;
        self.peer = .{ .id = value.id, .access_hash = hash };
    }

    fn enqueue(self: *Flow, id: i32, user_id: i64, text: []const u8) !void {
        if (id <= 0 or user_id <= 0 or user_id == self.bot_id) return;
        if (self.allowed_user_id) |allowed| if (user_id != allowed) {
            self.ignored += 1;
            return;
        };
        for (self.seen[0..self.seen_len]) |previous| if (previous == id) return;
        self.received += 1;
        self.seen[self.seen_next] = id;
        self.seen_next = (self.seen_next + 1) % seen_capacity;
        self.seen_len = @min(self.seen_len + 1, seen_capacity);
        if (!self.echo or text.len == 0) return;
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
        if (text.len > max_text_bytes) return error.TextTooLong;
        if (self.len == queue_capacity) return error.ReplyQueueFull;
        var random_id = std.crypto.random.int(i64);
        while (random_id == 0) random_id = std.crypto.random.int(i64);
        self.queue[self.len] = .{ .message_id = id, .user_id = user_id, .random_id = random_id, .len = text.len };
        @memcpy(self.queue[self.len].text[0..text.len], text);
        self.len += 1;
    }

    pub fn message(self: *Flow, value: updates.Message) !void {
        if (value != .text) return;
        const text = value.text;
        // Only incoming private messages. Outgoing, scheduled and saved-chat
        // notifications cannot create echo loops or trigger sends to a group.
        if (text.flags & ((1 << 1) | (1 << 14) | (1 << 18)) != 0 or text.peer_id != .user) return;
        // peer_id identifies the dialog, so an incoming private message may
        // name its sender there and omit from_id. Older destination-style
        // envelopes naming this bot are accepted only with an explicit sender.
        const from_id: i64 = if (text.from_id) |from| blk: {
            if (from != .user) return;
            if (text.peer_id.user != self.bot_id and text.peer_id.user != from.user) return;
            break :blk from.user;
        } else if (text.peer_id.user != self.bot_id) text.peer_id.user else return;
        try self.enqueue(text.id, from_id, text.message);
    }

    pub fn update(self: *Flow, value: updates.Update) !void {
        if (value == .new_message) try self.message(value.new_message.message);
        if (value == .message_id and self.uncertain and self.len != 0 and value.message_id.random_id == self.queue[0].random_id and value.message_id.id > 0) {
            self.removeConfirmed();
        }
    }

    /// All text is copied before receive buffers are reused. Only new messages
    /// are echoed: edits, outgoing mappings and group short messages are ignored.
    pub fn ingest(self: *Flow, value: updates.Updates) !void {
        if (self.rejected != null) return error.SendRejected;
        switch (value) {
            .too_long => return error.UpdateGap,
            .short_message => |short| if (!short.out) {
                try self.enqueue(short.id, short.user_id, short.message);
            },
            .short => |short| try self.update(short.update),
            .updates, .combined => |container| {
                var users = container.users.iterator();
                while (try users.next()) |user| self.learn(user);
                var items = container.updates.iterator();
                while (try items.next()) |item| try self.update(item);
            },
            else => {},
        }
    }

    pub fn next(self: *const Flow) !?api.messages.SendMessage {
        if (self.uncertain) return error.SendOutcomeUnknown;
        if (self.rejected != null) return error.SendRejected;
        if (self.pending != null or self.len == 0) return null;
        const peer = self.peer orelse return error.MissingPeer;
        const reply = &self.queue[0];
        if (peer.id != reply.user_id) return error.MissingPeer;
        return .{ .peer = .{ .user = .{ .id = peer.id, .access_hash = peer.access_hash } }, .message = reply.text[0..reply.len], .random_id = reply.random_id, .no_webpage = true };
    }

    pub fn sent(self: *Flow, request_id: u64) !void {
        if (self.uncertain or self.rejected != null or self.pending != null or self.len == 0 or request_id == 0) return error.InvalidSendState;
        self.pending = request_id;
        self.intent = false;
    }

    /// Persist this intent before submitting a send. A crash at any later point
    /// restores an unknown outcome, even if no bytes actually reached Telegram.
    pub fn prepare(self: *Flow) !void {
        if (self.uncertain or self.rejected != null or self.pending != null or self.len == 0 or self.intent) return error.InvalidSendState;
        self.intent = true;
    }

    pub fn disconnected(self: *Flow) void {
        if (self.pending != null or self.intent) self.uncertain = true;
        self.pending = null;
        self.intent = false;
    }

    fn removeReply(self: *Flow) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.queue[0]));
        std.mem.copyForwards(Reply, self.queue[0 .. self.len - 1], self.queue[1..self.len]);
        self.len -= 1;
        std.crypto.secureZero(u8, std.mem.asBytes(&self.queue[self.len]));
        self.pending = null;
        self.intent = false;
        self.uncertain = false;
    }

    fn removeConfirmed(self: *Flow) void {
        self.removeReply();
        self.confirmed += 1;
    }

    /// Explicit operator decision after inspecting an unknown delivery. This
    /// drops the pending reply without claiming that Telegram confirmed it.
    pub fn discardUnknown(self: *Flow) !void {
        if (!self.uncertain or self.len == 0 or self.pending != null) return error.NoUnknownReply;
        self.removeReply();
    }

    /// Confirms only a correlated RPC with a positive sent ID or matching random
    /// ID mapping. Other success envelopes leave delivery unknown; never resend.
    pub fn complete(self: *Flow, request_id: u64, outcome: zmt.mtproto.rpc.Outcome) !i32 {
        if (self.pending == null or self.pending.? != request_id or self.len == 0 or self.uncertain) return error.UnexpectedReply;
        errdefer if (self.rejected == null) {
            self.uncertain = true;
        };
        const body = switch (outcome) {
            .success => |bytes| bytes,
            .rpc_error => |failure| {
                self.rejected = failure.code;
                self.pending = null;
                self.intent = false;
                return error.SendRejected;
            },
        };
        const value = try updates.Updates.decode(body, .{});
        var message_id: ?i32 = null;
        switch (value) {
            .short_sent_message => |sent_message| if (sent_message.out and sent_message.id > 0) {
                message_id = sent_message.id;
            },
            .updates, .combined => |container| {
                var it = container.updates.iterator();
                while (try it.next()) |item| {
                    if (item == .message_id and item.message_id.random_id == self.queue[0].random_id and item.message_id.id > 0) {
                        if (message_id != null and message_id.? != item.message_id.id) return error.ConflictingSendResult;
                        message_id = item.message_id.id;
                    }
                }
            },
            else => {},
        }
        const confirmed_id = message_id orelse return error.SendOutcomeUnknown;
        self.removeConfirmed();
        return confirmed_id;
    }

    pub fn timeout(self: *Flow) void {
        if (self.pending != null) self.uncertain = true;
    }
};

fn shortMessage(id: i32, user_id: i64, text: []const u8) updates.Updates {
    return .{ .short_message = .{ .out = false, .mentioned = false, .media_unread = false, .silent = false, .id = id, .user_id = user_id, .message = text, .pts = id, .pts_count = 1, .date = 1000, .fwd_from = null, .via_bot_id = null, .reply_to = null, .entities = null, .ttl_period = null } };
}

test "echo limits replies to the allowed private user and copies text before reusing input" {
    var flow = try Flow.init(true, 100, 200);
    defer flow.clear();
    flow.peer = .{ .id = 100, .access_hash = 7 };
    var text = [_]u8{ 'h', 'i' };
    try flow.ingest(shortMessage(42, 101, &text));
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try flow.ingest(shortMessage(42, 100, &text));
    const random_id = flow.queue[0].random_id;
    @memset(&text, 0);
    const query = (try flow.next()).?;
    try std.testing.expectEqualStrings("hi", query.message);
    try std.testing.expectEqual(@as(i64, 100), query.peer.user.id);
    try std.testing.expect(query.random_id != 0);
    try flow.ingest(shortMessage(42, 100, "duplicate"));
    try std.testing.expectEqual(@as(usize, 1), flow.len);
    try std.testing.expectEqual(random_id, (try flow.next()).?.random_id);
    try flow.sent(4);
    try std.testing.expect((try flow.next()) == null);
    var bytes: [32]u8 = undefined;
    var w: zmt.tl.Writer = .{ .output = &bytes };
    try w.writeInt(u32, zmt.api.constructor_ids.updateShortSentMessage);
    try w.writeInt(u32, 2);
    for ([_]i32{ 99, 10, 1, 1000 }) |value| try w.writeInt(i32, value);
    try std.testing.expectEqual(@as(i32, 99), try flow.complete(4, .{ .success = try w.written() }));
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try std.testing.expectEqual(@as(usize, 1), flow.confirmed);
    try flow.ingest(shortMessage(42, 100, "duplicate"));
    try std.testing.expectEqual(@as(usize, 0), flow.len);
}

test "listen mode sends nothing and unknown send outcomes never become automatic retries" {
    try std.testing.expectError(error.InvalidEchoConfig, Flow.init(true, null, 200));
    try std.testing.expectError(error.InvalidEchoConfig, Flow.init(true, 200, 200));
    var observer = try Flow.init(false, null, 200);
    try observer.ingest(shortMessage(1, 100, "hello"));
    try std.testing.expectEqual(@as(usize, 1), observer.received);
    try std.testing.expect((try observer.next()) == null);
    var flow = try Flow.init(true, 100, 200);
    try flow.ingest(shortMessage(1, 100, "hello"));
    try std.testing.expectError(error.MissingPeer, flow.next());
    try flow.sent(4);
    try std.testing.expectError(error.UnexpectedReply, flow.complete(8, .{ .success = &.{} }));
    flow.timeout();
    try std.testing.expectError(error.SendOutcomeUnknown, flow.next());
    try std.testing.expectError(error.InvalidSendState, flow.sent(8));
    try std.testing.expectError(error.UpdateGap, observer.ingest(.too_long));
}

test "echo queue is bounded and negative RPC results stop the flow" {
    var flow = try Flow.init(true, 100, 200);
    defer flow.clear();
    for (1..queue_capacity + 1) |id| try flow.ingest(shortMessage(@intCast(id), 100, "hello"));
    try std.testing.expectError(error.ReplyQueueFull, flow.ingest(shortMessage(99, 100, "overflow")));
    try flow.sent(4);
    try std.testing.expectError(error.SendRejected, flow.complete(4, .{ .rpc_error = .{ .code = 403, .message = "FORBIDDEN" } }));
    try std.testing.expectError(error.SendRejected, flow.next());
    try std.testing.expectEqual(@as(?i32, 403), flow.rejected);
    try std.testing.expect(!flow.uncertain);
    try std.testing.expect(flow.pending == null and !flow.intent);
}

test "min peer hashes cannot replace full user information" {
    var flow = try Flow.init(true, 100, 200);
    defer flow.clear();
    // Decode a minimal valid User from independent TL words.
    const bytes = [_]u8{ 0x83, 0xcc, 0xb8, 0xb1, 1, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0 };
    var user = try api.full.User.decode(&bytes, .{});
    flow.learn(user);
    try std.testing.expectEqual(@as(i64, 7), flow.peer.?.access_hash);
    user.user.min = true;
    user.user.access_hash = 9;
    flow.learn(user);
    try std.testing.expectEqual(@as(i64, 7), flow.peer.?.access_hash);
    user.user.min = false;
    user.user.bot = true;
    flow.learn(user);
    try std.testing.expectEqual(@as(i64, 7), flow.peer.?.access_hash);
}

test "private message dialog peers work with omitted and explicit sender fields" {
    for ([_]bool{ false, true }) |with_from| {
        var flow = try Flow.init(true, 100, 200);
        defer flow.clear();
        var storage: [128]u8 = undefined;
        var w: zmt.tl.Writer = .{ .output = &storage };
        try w.writeInt(u32, zmt.api.constructor_ids.message);
        try w.writeInt(u32, if (with_from) 256 else 0);
        try w.writeInt(u32, 0);
        try w.writeInt(i32, 42);
        if (with_from) {
            try w.writeInt(u32, zmt.api.constructor_ids.peerUser);
            try w.writeInt(i64, 100);
        }
        try w.writeInt(u32, zmt.api.constructor_ids.peerUser);
        try w.writeInt(i64, 100);
        try w.writeInt(i32, 1000);
        try w.writeString("hello");
        var reader: zmt.tl.Reader = .{ .input = try w.written() };
        var message = try updates.Message.decodePrefix(&reader, .{});
        const envelope: updates.Updates = .{ .short = .{ .update = .{ .new_message = .{ .message = message, .pts = 1, .pts_count = 1 } }, .date = 1000 } };
        try flow.ingest(envelope);
        try std.testing.expectEqual(@as(usize, 1), flow.len);
        try std.testing.expectEqual(@as(i64, 100), flow.queue[0].user_id);
        message.text.flags |= 2;
        message.text.id = 43;
        try flow.message(message);
        try std.testing.expectEqual(@as(usize, 1), flow.len);
        message.text.flags &= ~@as(u32, 2);
        message.text.peer_id = .{ .chat = 100 };
        try flow.message(message);
        try std.testing.expectEqual(@as(usize, 1), flow.len);
    }
}

fn mappingResult(random_id: i64, second_id: ?i32, output: []u8) ![]const u8 {
    var w: zmt.tl.Writer = .{ .output = output };
    try w.writeInt(u32, zmt.api.constructor_ids.updates);
    try w.writeVectorHeader(if (second_id != null) 2 else 1);
    try w.writeInt(u32, zmt.api.constructor_ids.updateMessageID);
    try w.writeInt(i32, 99);
    try w.writeInt(i64, random_id);
    if (second_id) |id| {
        try w.writeInt(u32, zmt.api.constructor_ids.updateMessageID);
        try w.writeInt(i32, id);
        try w.writeInt(i64, random_id);
    }
    try w.writeVectorHeader(0);
    try w.writeVectorHeader(0);
    try w.writeInt(i32, 1000);
    try w.writeInt(i32, 7);
    return w.written();
}

test "full send responses require the same logical random ID and reject conflicting mappings" {
    var bytes: [128]u8 = undefined;
    var flow = try Flow.init(true, 100, 200);
    try flow.ingest(shortMessage(42, 100, "hello"));
    const id = flow.queue[0].random_id;
    try flow.sent(4);
    try std.testing.expectError(error.SendOutcomeUnknown, flow.complete(4, .{ .success = try mappingResult(id ^ 1, null, &bytes) }));
    try std.testing.expect(flow.uncertain);
    flow.clear();
    flow = try Flow.init(true, 100, 200);
    try flow.ingest(shortMessage(42, 100, "hello"));
    try flow.sent(4);
    try std.testing.expectError(error.ConflictingSendResult, flow.complete(4, .{ .success = try mappingResult(flow.queue[0].random_id, 100, &bytes) }));
    flow.clear();
    flow = try Flow.init(true, 100, 200);
    try flow.ingest(shortMessage(42, 100, "hello"));
    try flow.ingest(shortMessage(43, 100, "next"));
    const next_random_id = flow.queue[1].random_id;
    try flow.sent(4);
    try std.testing.expectEqual(@as(i32, 99), try flow.complete(4, .{ .success = try mappingResult(flow.queue[0].random_id, null, &bytes) }));
    try std.testing.expectEqual(@as(usize, 1), flow.len);
    try std.testing.expectEqual(next_random_id, flow.queue[0].random_id);
    try std.testing.expectEqualStrings("next", flow.queue[0].text[0..flow.queue[0].len]);
    for (std.mem.asBytes(&flow.queue[1])) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    flow.clear();
}

test "echo refuses invalid or oversized text and never echoes edits or outgoing short messages" {
    var flow = try Flow.init(true, 100, 200);
    defer flow.clear();
    var outgoing = shortMessage(1, 100, "hello");
    outgoing.short_message.out = true;
    try flow.ingest(outgoing);
    var group: updates.Updates = .{ .short_chat_message = shortMessage(2, 100, "group").short_message };
    group.short_chat_message.chat_id = 300;
    try flow.ingest(group);
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try std.testing.expectError(error.InvalidText, flow.ingest(shortMessage(3, 100, &.{ 0xc0, 0x80 })));
    var large: [4097]u8 = @splat('a');
    try std.testing.expectError(error.TextTooLong, flow.ingest(shortMessage(4, 100, &large)));
    try std.testing.expectEqual(@as(usize, 0), flow.len);
}

test "explicit unknown discard does not claim delivery or forget received-message deduplication" {
    var flow = try Flow.init(true, 100, 200);
    defer flow.clear();
    try flow.ingest(shortMessage(42, 100, "hello"));
    try flow.prepare();
    flow.disconnected();
    try std.testing.expect(flow.uncertain);
    try flow.discardUnknown();
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try std.testing.expectEqual(@as(usize, 0), flow.confirmed);
    try flow.ingest(shortMessage(42, 100, "duplicate"));
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try std.testing.expectError(error.NoUnknownReply, flow.discardUnknown());
}
