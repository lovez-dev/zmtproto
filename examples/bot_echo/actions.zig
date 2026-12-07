//! Durable, bounded Bot query answers. Collect only applied updates, checkpoint
//! before submitting pending(), then call sent() with the actual RPC message ID.
//! Only callback acknowledgements and private inline results are automatic.
const std = @import("std");
const zmt = @import("zmtproto");
const tl = zmt.tl;
const full = zmt.api.full;

pub const capacity = 8;
pub const max_query_bytes = 512;
pub const max_attempts = 3;
const seen_capacity = 64;
const checkpoint_tag: u32 = 0x31414342;

const Kind = enum(u32) { callback = 1, inline_query = 2 };
const Key = struct { kind: Kind, query_id: i64 };

/// Owns its text, so it survives receive-buffer reuse and State moves.
pub const Request = struct {
    kind: Kind,
    query_id: i64,
    text: [max_query_bytes]u8 = @splat(0),
    len: usize = 0,

    pub fn encode(self: Request, writer: *tl.Writer) !void {
        if (self.query_id == 0 or self.len > max_query_bytes) return error.InvalidAction;
        if (self.kind == .callback) {
            try (full.MessagesSetBotCallbackAnswer{
                .flags = 0,
                .query_id = self.query_id,
                .cache_time = 0,
            }).encode(writer);
            return;
        }
        const message = if (self.len == 0) "Echo" else self.text[0..self.len];
        if (!std.unicode.utf8ValidateSlice(message)) return error.InvalidText;
        // IDs are stable for repeated answers to the same query, independent of
        // receive-buffer addresses, process randomness and checkpoint restoration.
        var id_buffer: [32]u8 = undefined;
        const result_id = try std.fmt.bufPrint(&id_buffer, "echo-{x}", .{
            @as(u64, @bitCast(self.query_id)),
        });
        const results = [_]full.InputBotInlineResult{.{ .inputBotInlineResult = .{
            .flags = 2,
            .id = result_id,
            .type = "article",
            .title = "Echo",
            .send_message = .{ .inputBotInlineMessageText = .{
                .flags = 1,
                .no_webpage = true,
                .message = message,
            } },
        } }};
        try (full.MessagesSetInlineBotResults{
            .flags = 2,
            .private = true,
            .query_id = self.query_id,
            .results = .{ .count = 1, .limits = .{}, .values = &results },
            .cache_time = 0,
        }).encode(writer);
    }
};

const Entry = struct { request: Request, attempts: u32 = 0 };

/// Serialize access. No borrowed fields are retained. A terminal RPC error or
/// exhausted retry budget blocks the queue until the operator clears it.
/// There are at most three submissions, including conservative crash reservations.
/// No arbitrary message, vote, reaction or callback payload is executed.
pub const State = struct {
    queue: [capacity]Entry = undefined,
    len: usize = 0,
    pending_id: ?u64 = null,
    last_id: u64 = 0,
    blocked: bool = false,
    rejected: ?i32 = null,
    error_message: [256]u8 = @splat(0),
    error_message_len: usize = 0,
    seen: [seen_capacity]Key = undefined,
    seen_len: usize = 0,
    seen_next: usize = 0,

    pub const decodePrefix = decodeState;
    pub fn collect(self: *State, update: zmt.api.updates.Update, allowed_user: i64) !void {
        if (allowed_user <= 0) return error.InvalidActor;
        if (update != .other) return;
        const value = try update.other.value();
        switch (value) {
            .updateBotCallbackQuery => |query| {
                if (query.user_id != allowed_user) return;
                try self.enqueue(.callback, query.query_id, "");
            },
            .updateInlineBotCallbackQuery => |query| {
                if (query.user_id != allowed_user) return;
                try self.enqueue(.callback, query.query_id, "");
            },
            .updateBotInlineQuery => |query| {
                if (query.user_id != allowed_user) return;
                try self.enqueue(.inline_query, query.query_id, query.query);
            },
            else => {},
        }
    }

    fn contains(self: *const State, key: Key) bool {
        for (self.seen[0..self.seen_len]) |previous| {
            if (previous.kind == key.kind and previous.query_id == key.query_id) return true;
        }
        for (self.queue[0..self.len]) |entry| {
            if (entry.request.kind == key.kind and entry.request.query_id == key.query_id) {
                return true;
            }
        }
        return false;
    }

    fn enqueue(self: *State, kind: Kind, query_id: i64, text: []const u8) !void {
        if (query_id == 0) return error.InvalidAction;
        const key: Key = .{ .kind = kind, .query_id = query_id };
        if (self.contains(key)) return;
        if (text.len > max_query_bytes) return error.QueryTooLong;
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidText;
        if (self.len == capacity) return error.ActionQueueFull;

        var request: Request = .{ .kind = kind, .query_id = query_id, .len = text.len };
        @memcpy(request.text[0..text.len], text);
        self.queue[self.len] = .{ .request = request };
        self.len += 1;
    }

    pub fn pending(self: *const State) ?Request {
        if (self.pending_id != null or self.blocked or self.len == 0) return null;
        if (self.queue[0].attempts >= max_attempts) return null;
        return self.queue[0].request;
    }

    pub fn sent(self: *State, id: u64) !void {
        if (self.pending() == null or id == 0 or id & 3 != 0 or id <= self.last_id) {
            return error.InvalidSendState;
        }
        self.queue[0].attempts += 1;
        self.pending_id = id;
        self.last_id = id;
    }

    /// The write-ahead checkpoint reserved this attempt even if transport failed
    /// before returning an RPC ID. Consume it in memory before reconnecting too.
    pub fn submissionFailed(self: *State) !void {
        if (self.pending() == null) return error.InvalidSendState;
        self.queue[0].attempts += 1;
        if (self.queue[0].attempts >= max_attempts) self.blocked = true;
    }
    /// Unmatched results do nothing. Only a matching BoolTrue removes a request.
    /// RPC failures retain the action and its copied diagnostic, block further
    /// submissions, and return ActionRejected; the caller must surface the error.
    pub fn complete(self: *State, id: u64, outcome: zmt.mtproto.rpc.Outcome) !bool {
        if (self.pending_id == null or self.pending_id.? != id) return false;
        switch (outcome) {
            .rpc_error => |failure| {
                self.rejected = failure.code;
                self.error_message_len = @min(failure.message.len, self.error_message.len);
                @memcpy(
                    self.error_message[0..self.error_message_len],
                    failure.message[0..self.error_message_len],
                );
                self.blocked = true;
                self.pending_id = null;
                return error.ActionRejected;
            },
            .success => |bytes| {
                var reader: tl.Reader = .{ .input = bytes };
                const tag = try reader.readInt(u32);
                if (tag != 0x997275b5 and tag != 0xbc799737) {
                    return error.UnexpectedConstructor;
                }
                try reader.finish();
                if (tag == 0xbc799737) {
                    self.blocked = true;
                    self.rejected = 0;
                    self.pending_id = null;
                    return error.ActionRejected;
                }
            },
        }
        const request = self.queue[0].request;
        self.seen[self.seen_next] = .{ .kind = request.kind, .query_id = request.query_id };
        self.seen_len = @min(self.seen_len + 1, seen_capacity);
        self.seen_next = (self.seen_next + 1) % seen_capacity;
        std.crypto.secureZero(u8, std.mem.asBytes(&self.queue[0]));
        std.mem.copyForwards(Entry, self.queue[0 .. self.len - 1], self.queue[1..self.len]);
        self.len -= 1;
        std.crypto.secureZero(u8, std.mem.asBytes(&self.queue[self.len]));
        self.pending_id = null;
        return true;
    }

    /// Safe only because queued operations replace answers to an existing query.
    /// No retry is made for RPC rejection; an unknown transport outcome consumes
    /// one of the three submission attempts and clears only the transient ID.
    pub fn disconnected(self: *State) void {
        self.pending_id = null;
        if (self.len != 0 and self.queue[0].attempts >= max_attempts) self.blocked = true;
    }

    pub fn clear(self: *State) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Transactional writer position. The ready head reserves an attempt in the
    /// checkpoint *before* sending; restoring after a crash spends that attempt
    /// even if the request never reached the network. pending_id is never saved.
    pub fn encode(self: *const State, writer: *tl.Writer) !void {
        var next = writer.*;
        try next.writeInt(u32, checkpoint_tag);
        try next.writeInt(u32, if (self.blocked) 1 else 0);
        try next.writeInt(u32, if (self.rejected != null) 1 else 0);
        try next.writeInt(i32, self.rejected orelse 0);
        try next.writeBytes(self.error_message[0..self.error_message_len]);
        try next.writeVectorHeader(self.len);
        for (self.queue[0..self.len], 0..) |entry, index| {
            try next.writeInt(u32, @backingInt(entry.request.kind));
            try next.writeInt(i64, entry.request.query_id);
            const reserved: u32 = if (index == 0 and self.pending() != null) 1 else 0;
            try next.writeInt(u32, entry.attempts + reserved);
            try next.writeBytes(entry.request.text[0..entry.request.len]);
        }
        try next.writeVectorHeader(self.seen_len);
        // Persist chronological order so restoring a full ring evicts its oldest key.
        for (0..self.seen_len) |index| {
            const offset = if (self.seen_len == seen_capacity) self.seen_next else 0;
            const key = self.seen[(offset + index) % seen_capacity];
            try next.writeInt(u32, @backingInt(key.kind));
            try next.writeInt(i64, key.query_id);
        }
        writer.* = next;
    }
};

/// Copies the checkpoint; failed decoding leaves the reader position unchanged.
/// No transport message ID survives restore. Rejections and retry budgets do.
pub const decodePrefix = decodeState;

fn decodeState(reader: *tl.Reader) !State {
    var next = reader.*;
    var state: State = .{};
    errdefer state.clear();
    if (try next.readInt(u32) != checkpoint_tag) return error.InvalidActionCheckpoint;
    state.blocked = try readBoolean(&next);
    const rejected = try readBoolean(&next);
    const code = try next.readInt(i32);
    state.rejected = if (rejected) code else null;
    if ((rejected and !state.blocked) or (!rejected and code != 0)) {
        return error.InvalidActionCheckpoint;
    }
    const message = try next.readBytes(state.error_message.len);
    if (!rejected and message.len != 0) return error.InvalidActionCheckpoint;
    @memcpy(state.error_message[0..message.len], message);
    state.error_message_len = message.len;

    const count = try next.readVectorHeader(capacity);
    for (0..count) |index| {
        const kind = try readKind(&next);
        const id = try next.readInt(i64);
        const attempts = try next.readInt(u32);
        const text = try next.readBytes(max_query_bytes);
        if (attempts > max_attempts or (index != 0 and attempts != 0) or
            (kind == .callback and text.len != 0) or id == 0 or
            state.contains(.{ .kind = kind, .query_id = id }))
        {
            return error.InvalidActionCheckpoint;
        }
        try state.enqueue(kind, id, text);
        state.queue[index].attempts = attempts;
    }
    const seen_count = try next.readVectorHeader(seen_capacity);
    for (0..seen_count) |index| {
        const key: Key = .{ .kind = try readKind(&next), .query_id = try next.readInt(i64) };
        if (key.query_id == 0 or state.contains(key)) return error.InvalidActionCheckpoint;
        state.seen[index] = key;
        state.seen_len += 1;
    }
    state.seen_next = state.seen_len % seen_capacity;
    state.disconnected();
    reader.* = next;
    return state;
}

fn readBoolean(reader: *tl.Reader) !bool {
    return switch (try reader.readInt(u32)) {
        0 => false,
        1 => true,
        else => error.InvalidActionCheckpoint,
    };
}

fn readKind(reader: *tl.Reader) !Kind {
    return switch (try reader.readInt(u32)) {
        1 => .callback,
        2 => .inline_query,
        else => error.InvalidActionCheckpoint,
    };
}

test {
    _ = @import("actions_test.zig");
}
