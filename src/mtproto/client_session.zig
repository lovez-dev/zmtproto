//! Allocation-free session bookkeeping. Encryption, entropy and I/O belong to the caller.

const std = @import("std");
const ids = @import("message_id.zig");
const session = @import("session.zig");
const encrypted = @import("encrypted.zig");
pub const service = @import("service.zig");
pub const incoming = @import("incoming.zig");
pub const Time = ids.Time;
pub const Error = incoming.Error || ids.Error || error{
    InvalidSession,
    InvalidSalt,
    InvalidSequence,
    InvalidMessageId,
    Replay,
    TooOld,
    AckCapacity,
    EventCapacity,
    InvalidAckCount,
    UncorrelatedRepair,
    InvalidRepair,
    SaltRequestPending,
    SaltScheduleExpired,
    ClockResetRequired,
};
pub const Sent = struct {
    message_id: u64,
    sequence_no: i32,
};

pub const salt_request_count = 3;
const max_frame_age_seconds = 300;

// Keep only the windows requested on this session. No borrowed wire bytes
// survive the receive call, including when an RPC shares the same container.
const Schedule = struct {
    entries: [salt_request_count]service.FutureSalt = @splat(.{
        .valid_since = 0,
        .valid_until = 0,
        .salt = 0,
    }),
    len: usize = 0,
    // Only receive may use this expired window. It is never selected for a send.
    previous: ?service.FutureSalt = null,

    fn parse(reply: service.FutureSalts, seconds: u32) Error!Schedule {
        if (reply.count() > salt_request_count) return error.InvalidRepair;
        if (reply.now > seconds +| 30 or reply.now +| max_frame_age_seconds < seconds)
            return error.InvalidRepair;
        var result: Schedule = .{};
        for (0..reply.count()) |i| {
            const item = reply.at(i);
            if (item.valid_since >= item.valid_until) return error.InvalidRepair;
            if (i > 0) {
                const prev = result.entries[i - 1];
                if (item.valid_since <= prev.valid_since or item.valid_since > prev.valid_until or
                    item.valid_until <= prev.valid_until) return error.InvalidRepair;
            }
            result.entries[i] = item;
            result.len += 1;
        }
        if (result.select(reply.now, null) == null) return error.InvalidRepair;
        if (result.select(seconds, null) == null) return error.SaltScheduleExpired;
        return result;
    }

    fn retainPrevious(self: *Schedule, old: *const Schedule, now: u32) void {
        const first = self.entries[0];
        var candidate = old.previous;
        // A refresh can omit an expired prefix. Keep only its last window,
        // and only if the retained portion of the schedule still agrees.
        var shared: usize = 0;
        for (old.entries[0..old.len]) |entry| {
            if (entry.valid_since < first.valid_since) {
                candidate = entry;
                continue;
            }
            if (shared >= self.len or !std.meta.eql(entry, self.entries[shared])) return;
            shared += 1;
        }
        const previous = candidate orelse return;
        if (previous.valid_until > now or previous.valid_until <= now -| max_frame_age_seconds)
            return;
        if (shared == 0 and previous.valid_until != first.valid_since) return;
        self.previous = previous;
    }

    fn acceptsDelayed(self: *const Schedule, seconds: u32, salt: u64, now: u32) bool {
        const previous = self.previous orelse return false;
        return now >= previous.valid_until and seconds >= now -| max_frame_age_seconds and
            previous.salt == salt and
            previous.valid_since <= seconds and seconds < previous.valid_until;
    }

    // During overlap accept either advertised salt and send with the newest.
    fn select(self: *const Schedule, seconds: u32, match: ?u64) ?service.FutureSalt {
        var i = self.len;
        while (i > 0) {
            i -= 1;
            const entry = self.entries[i];
            if (entry.valid_since <= seconds and seconds < entry.valid_until and
                (match == null or match.? == entry.salt)) return entry;
        }
        return null;
    }
};
pub const Repair = union(enum) {
    salt: struct { sent: Sent, server_salt: u64 },
    time: struct { sent: Sent, offset_ns: i64 },
    new_session: struct { first_msg_id: u64, server_salt: u64 },
};
pub const Event = struct {
    message_id: u64,
    sequence_no: i32,
    message: incoming.Message,
    action: ?Repair = null,
};

/// Retains the largest N authenticated IDs, accepting unseen IDs within that window.
/// Capacities are compile-time bounds; transactional receive uses one stack copy of State.
pub fn State(comptime replay_capacity: usize, comptime sent_capacity: usize, comptime ack_capacity: usize) type {
    if (replay_capacity == 0 or sent_capacity == 0 or ack_capacity == 0) @compileError("session capacities must be nonzero");
    return struct {
        const Self = @This();
        session_id: u64,
        salt: u64,
        schedule: Schedule = .{},
        /// Changes to later advertised windows. Initial schedules and server
        /// corrections establish a baseline without counting as rotations.
        salt_rotations: u32 = 0,
        latest_window_start: ?u32 = null,
        salt_request: ?Sent = null,
        offset_ns: i64,
        generator: ids.Generator = .{},
        sequence: session.SequenceCounter = .{},
        replay: [replay_capacity]u64 = undefined,
        replay_len: usize = 0,
        sent: [sent_capacity]Sent = undefined,
        sent_len: usize = 0,
        sent_next: usize = 0,
        acks: [ack_capacity]u64 = undefined,
        ack_len: usize = 0,
        limits: service.Limits = .{},
        incoming_options: incoming.Options = .{},

        pub fn init(session_id: u64, salt: u64, server_time: u32, local_now: Time) Error!Self {
            if (session_id == 0) return error.InvalidSession;
            const local = try timeNs(local_now);
            const server: i64 = @as(i64, server_time) * 1_000_000_000;
            return .{ .session_id = session_id, .salt = salt, .offset_ns = std.math.sub(i64, server, local) catch return error.Overflow };
        }
        pub fn serverNow(self: *const Self, now: Time) Error!Time {
            const ns = std.math.add(i64, try timeNs(now), self.offset_ns) catch return error.Overflow;
            if (ns < 0 or @divTrunc(ns, 1_000_000_000) > std.math.maxInt(u32)) return error.Overflow;
            return .{ .unix_seconds = @intCast(@divTrunc(ns, 1_000_000_000)), .nanoseconds = @intCast(@mod(ns, 1_000_000_000)) };
        }
        /// Allocates and tracks ID + seq atomically. Ping and msgs_ack use content=false.
        /// Tracking is last-N sends; callers must not silently discard an allocated send.
        pub fn allocateSend(self: *Self, now: Time, content: bool) Error!encrypted.Header {
            var generator = self.generator;
            var sequence = self.sequence;
            const server_now = try self.serverNow(now);
            const id = try generator.next(server_now);
            // A corrected clock cannot make previously allocated future IDs valid.
            // Keep the old state so the caller can establish a fresh session explicitly.
            if ((id.value >> 32) > @as(u64, server_now.unix_seconds) + 30) return error.ClockResetRequired;
            const seq = try sequence.next(content);
            if (self.schedule.len != 0) {
                const active = self.schedule.select(@intCast(id.value >> 32), null) orelse
                    return error.SaltScheduleExpired;
                self.selectSalt(active);
            }
            self.generator = generator;
            self.sequence = sequence;
            self.sent[self.sent_next] = .{ .message_id = id.value, .sequence_no = seq };
            self.sent_next = (self.sent_next + 1) % sent_capacity;
            self.sent_len = @min(self.sent_len + 1, sent_capacity);
            return .{ .server_salt = self.salt, .session_id = self.session_id, .message_id = id, .sequence_no = seq };
        }

        fn selectSalt(self: *Self, active: service.FutureSalt) void {
            // Incoming wall time can move behind the last allocated message ID.
            // Never count an already observed window a second time.
            if (self.latest_window_start) |latest| {
                if (active.valid_since > latest and self.salt != active.salt)
                    self.salt_rotations +|= 1;
            }
            self.latest_window_start = @max(self.latest_window_start orelse 0, active.valid_since);
            self.salt = active.salt;
        }

        /// Reserve exactly one get_future_salts request. Send salt_request_count
        /// as its argument and abandon this session if transmission fails.
        pub fn allocateSaltRequest(self: *Self, now: Time) Error!encrypted.Header {
            if (self.salt_request != null) return error.SaltRequestPending;
            const slot = self.sent_next;
            const header = try self.allocateSend(now, false);
            self.salt_request = self.sent[slot];
            return header;
        }

        pub fn needsSalts(self: *const Self, now: Time) Error!bool {
            if (self.salt_request != null) return false;
            if (self.schedule.len == 0) return true;
            const end = self.schedule.entries[self.schedule.len - 1].valid_until;
            return (try self.serverNow(now)).unix_seconds +| 300 >= end;
        }
        pub fn ackIds(self: *const Self) []const u64 {
            return self.acks[0..self.ack_len];
        }
        /// Commit only after the corresponding encoded ack has been sent successfully.
        pub fn commitAcks(self: *Self, count: usize) Error!void {
            if (count > self.ack_len) return error.InvalidAckCount;
            std.mem.copyForwards(u64, self.acks[0 .. self.ack_len - count], self.acks[count..self.ack_len]);
            self.ack_len -= count;
        }
        fn knownSent(self: *const Self, id: u64, seq: ?i32) ?Sent {
            if (self.salt_request) |pending| {
                if (pending.message_id == id and (seq == null or pending.sequence_no == seq.?))
                    return pending;
            }
            for (self.sent[0..self.sent_len]) |s| if (s.message_id == id and (seq == null or s.sequence_no == seq.?)) return s;
            return null;
        }
        fn checkReplay(self: *const Self, id: u64) Error!void {
            for (self.replay[0..self.replay_len]) |old| if (old == id) return error.Replay;
            if (self.replay_len != 0 and id < self.replay[0]) return error.TooOld;
        }
        fn insertReplay(self: *Self, id: u64) void {
            if (self.replay_len == replay_capacity) {
                if (id < self.replay[0]) return;
                std.mem.copyForwards(u64, self.replay[0 .. replay_capacity - 1], self.replay[1..]);
                self.replay_len -= 1;
            }
            var index = self.replay_len;
            while (index > 0 and self.replay[index - 1] > id) : (index -= 1) self.replay[index] = self.replay[index - 1];
            self.replay[index] = id;
            self.replay_len += 1;
        }
        fn actionFor(self: *const Self, message: incoming.Message, id: u64, now: Time) Error!?Repair {
            return switch (message) {
                .bad_server_salt => |b| blk: {
                    if (b.error_code != 48) return error.InvalidRepair;
                    const sent = self.knownSent(b.bad_msg_id, b.bad_msg_seqno) orelse return error.UncorrelatedRepair;
                    break :blk .{ .salt = .{ .sent = sent, .server_salt = b.new_server_salt } };
                },
                .new_session_created => |n| blk: {
                    _ = self.knownSent(n.first_msg_id, null) orelse return error.UncorrelatedRepair;
                    break :blk .{ .new_session = .{ .first_msg_id = n.first_msg_id, .server_salt = n.server_salt } };
                },
                .bad_msg_notification => |b| blk: {
                    if (b.error_code != 16 and b.error_code != 17) break :blk null;
                    const sent = self.knownSent(b.bad_msg_id, b.bad_msg_seqno) orelse return error.UncorrelatedRepair;
                    const server_ns: i64 = @as(i64, @intCast(id >> 32)) * 1_000_000_000 + @as(i64, @intCast((@as(u128, @as(u32, @truncate(id))) * 1_000_000_000) >> 32));
                    const offset = std.math.sub(i64, server_ns, try timeNs(now)) catch return error.Overflow;
                    break :blk .{ .time = .{ .sent = sent, .offset_ns = offset } };
                },
                else => null,
            };
        }
        fn validateMeta(id: u64, seq: i32, message: incoming.Message, server_now: Time, allow_time_repair: bool) Error!void {
            ids.validateParity(.{ .value = id }, .server) catch return error.InvalidMessageId;
            if (seq < 0) return error.InvalidSequence;
            const content = seq & 1 != 0;
            switch (message) {
                .new_session_created => if (!content) return error.InvalidSequence,
                .get_future_salts => return error.UnsupportedConstructor,
                .rpc_result => {
                    if (!content) return error.InvalidSequence;
                    if (id & 3 != 1) return error.InvalidMessageId;
                },
                .updates => {
                    if (!content) return error.InvalidSequence;
                    // An API Updates envelope does not establish whether the
                    // server emitted it in response to an earlier client send.
                    // Both server residues are valid; RPC correlation stays separate.
                },
                .ping, .msgs_ack, .msg_container, .bad_msg_notification, .bad_server_salt => if (content) return error.InvalidSequence,
                .pong, .future_salts => {
                    if (content) return error.InvalidSequence;
                    if (id & 3 != 1) return error.InvalidMessageId;
                },
            }
            const seconds = id >> 32;
            if (!allow_time_repair and
                (seconds > @as(u64, server_now.unix_seconds) + 30 or
                    seconds + max_frame_age_seconds < server_now.unix_seconds))
                return error.InvalidMessageId;
        }
        fn queueAck(self: *Self, id: u64) Error!void {
            for (self.ackIds()) |old| if (old == id) return;
            if (self.ack_len == ack_capacity) return error.AckCapacity;
            self.acks[self.ack_len] = id;
            self.ack_len += 1;
        }
        fn replacementSalt(action: ?Repair) ?u64 {
            if (action) |a| return switch (a) {
                .salt => |s| s.server_salt,
                .new_session => |n| n.server_salt,
                .time => null,
            };
            return null;
        }
        fn applyTimeRepair(self: *Self, action: ?Repair) void {
            if (action) |a| switch (a) {
                .time => |t| self.offset_ns = t.offset_ns,
                else => {},
            };
        }
        /// Call only with an authenticated encrypted.decode result. Decode with expected_session
        /// set and expected_salt=null so this layer can validate correlated salt repairs. The
        /// encrypted decoder retains its time window; a correlated time-repair notification outside
        /// that window requires caller-supplied broader bounds, with repair correlation still here.
        /// No state changes on any error. Output events borrow view.body; on error ignore output.
        /// Unsupported constructors are rejected explicitly. No automatic RPC replay is performed.
        pub fn receiveAuthenticated(self: *Self, view: encrypted.View, now: Time, events: []Event) Error![]Event {
            return self.receiveAuthenticatedWithStorage(view, now, &.{}, events);
        }

        /// Decompression storage must be disjoint from plaintext, state and events.
        /// Consume returned views before reusing plaintext or decompression storage.
        pub fn receiveAuthenticatedWithStorage(self: *Self, view: encrypted.View, now: Time, storage: []u8, events: []Event) Error![]Event {
            if (view.header.session_id != self.session_id) return error.InvalidSession;
            if (incoming.overlaps(view.body, storage)) return error.OverlappingBuffers;
            const server_now = try self.serverNow(now);
            var decoder: incoming.Decoder = .{ .storage = storage, .limits = self.limits, .options = self.incoming_options };
            const message = try decoder.decode(view.body, false);
            const outer_id = view.header.message_id.value;
            const outer_seq = view.header.sequence_no;
            const action = try self.actionFor(message, outer_id, now);
            const time_repair = if (action) |a| a == .time else false;
            try validateMeta(outer_id, outer_seq, message, server_now, time_repair);
            try self.checkReplay(outer_id);
            var next = self.*;
            var replacement_salt = replacementSalt(action);
            var count: usize = 0;
            switch (message) {
                .msg_container => |container| {
                    if (events.len < container.count) return error.EventCapacity;
                    var it = container.iterator();
                    while (try it.next()) |entry| {
                        if (entry.message_id >= outer_id) return error.InvalidMessageId;
                        if (entry.sequence_no > outer_seq) return error.InvalidSequence;
                        // Validate each ID against the pre-container window, independent of wire order.
                        try self.checkReplay(entry.message_id);
                        for (events[0..count]) |previous| if (previous.message_id == entry.message_id) return error.Replay;
                        const inner_message = try decoder.decode(entry.body, true);
                        const inner_action = try self.actionFor(inner_message, entry.message_id, now);
                        // Time repair inside containers must also satisfy the outer timestamp window.
                        try validateMeta(entry.message_id, entry.sequence_no, inner_message, server_now, false);
                        if (replacementSalt(inner_action)) |candidate| {
                            if (replacement_salt) |existing| {
                                if (existing != candidate) return error.InvalidRepair;
                            } else replacement_salt = candidate;
                        }
                        events[count] = .{ .message_id = entry.message_id, .sequence_no = entry.sequence_no, .message = inner_message, .action = inner_action };
                        count += 1;
                        if (entry.sequence_no & 1 != 0) try next.queueAck(entry.message_id);
                        next.applyTimeRepair(inner_action);
                    }
                },
                else => {
                    if (events.len == 0) return error.EventCapacity;
                    events[0] = .{ .message_id = outer_id, .sequence_no = outer_seq, .message = message, .action = action };
                    count = 1;
                    if (outer_seq & 1 != 0) try next.queueAck(outer_id);
                    next.applyTimeRepair(action);
                },
            }
            // A reply cannot authorize its own enclosing packet. Consult only
            // previously committed windows and correlated repair notifications.
            const seconds: u32 = @intCast(outer_id >> 32);
            const wire_salt = view.header.server_salt;
            const trusted = if (self.schedule.len == 0)
                wire_salt == self.salt
            else
                self.schedule.select(seconds, wire_salt) != null;
            const delayed = !trusted and
                self.schedule.acceptsDelayed(seconds, wire_salt, server_now.unix_seconds);
            if (delayed) {
                // A delayed frame cannot establish a new schedule or repair the session.
                for (events[0..count]) |event| {
                    if (event.action != null or event.message == .future_salts)
                        return error.InvalidSalt;
                }
            } else if (!trusted and wire_salt != replacement_salt) return error.InvalidSalt;
            var refreshed = false;
            var rejected = false;
            for (events[0..count]) |event| switch (event.message) {
                .future_salts => |reply| {
                    const request = next.salt_request orelse return error.UncorrelatedRepair;
                    if (reply.req_msg_id != request.message_id) return error.UncorrelatedRepair;
                    next.schedule = try Schedule.parse(reply, server_now.unix_seconds);
                    if (replacement_salt == null)
                        next.schedule.retainPrevious(&self.schedule, server_now.unix_seconds);
                    next.salt_request = null;
                    refreshed = true;
                },
                .bad_server_salt => |notice| if (self.salt_request) |request| {
                    if (notice.bad_msg_id == request.message_id) rejected = true;
                },
                else => {},
            };
            if (rejected) next.salt_request = null;
            if (replacement_salt) |replacement| {
                // The server can correct an earlier send alongside a valid
                // schedule. A query cannot both succeed and be rejected.
                next.salt = replacement;
                if (refreshed) {
                    if (rejected) return error.InvalidRepair;
                    const window = next.schedule.select(seconds, replacement) orelse
                        return error.InvalidRepair;
                    next.latest_window_start = window.valid_since;
                } else {
                    next.schedule = .{};
                    next.latest_window_start = null;
                }
            } else if (next.schedule.select(server_now.unix_seconds, null)) |active| {
                next.selectSalt(active);
            }
            if (message == .msg_container) {
                for (events[0..count]) |event| next.insertReplay(event.message_id);
            }
            next.insertReplay(outer_id);
            self.* = next;
            return events[0..count];
        }
    };
}
fn timeNs(time: Time) Error!i64 {
    if (time.nanoseconds >= 1_000_000_000) return error.InvalidNanoseconds;
    return @as(i64, time.unix_seconds) * 1_000_000_000 + time.nanoseconds;
}

test {
    _ = @import("client_session_test.zig");
}
