//! Owner-driven account and channel recovery. Only cursors are persisted here;
//! authorization material never leaves the running session.
const std = @import("std");
const zmt = @import("zmtproto");
const sync = zmt.api.update_sync;
const Updates = zmt.api.updates.Updates;
const events = @import("events.zig");
const cursors = @import("cursor_store.zig");
const channel = @import("channel_follow.zig");
const reconnect = @import("reconnect.zig");
const Stage = @import("mox.zig").FollowStage;
const timeout_ns = 15 * std.time.ns_per_s;

/// Per-call counters and the last rejected outer frame type. No account data.
pub const Stats = struct {
    heartbeats: u32 = 0,
    /// Timely matching replies received here, including a ping from an earlier call.
    pongs: u32 = 0,
    salt_requests: u32 = 0,
    salt_schedules: u32 = 0,
    salt_rotations: u32 = 0,
    reconnect_attempts: u32 = 0,
    recoveries: u32 = 0,
    timeouts: u32 = 0,
    last_timeout: ?Stage = null,
    last_failure: ?Stage = null,
    salt_corrections: u32 = 0,
    salt_mismatches: u32 = 0,
    last_mismatch: ?@import("mox.zig").SaltFrame = null,

    fn withActivity(self: Stats, client: anytype, start: Activity) Stats {
        var snapshot = self;
        snapshot.pongs +|= client.pongs -| start.pongs;
        snapshot.salt_schedules +|= client.salt_schedules -| start.schedules;
        snapshot.salt_rotations +|= client.rpc.?.session.salt_rotations -| start.rotations;
        return snapshot;
    }
};

// The transport counters span consecutive short calls on a single connection.
const Activity = struct {
    pongs: u32,
    schedules: u32,
    rotations: u32,
};

pub const Options = struct {
    /// One private directory per account. Session.follow locks it for the call.
    dir: std.Io.Dir,
    /// Optional channel/supergroup subscriptions. Borrowed until follow returns.
    channels: []const channel.Watch = &.{},
    /// Required for users. Borrowed for identity verification after reconnect.
    user_init: ?zmt.api.connection.Init = null,
    retry: reconnect.Policy = .{},
    /// Reset before validation. Read after follow returns, including on error.
    stats: ?*Stats = null,
    /// Receives a copy after catch-up and each sent heartbeat on the owner thread.
    /// Keep this callback short. Do not reenter the session.
    progress: ?*const fn (?*anyopaque, Stats) void = null,
    progress_context: ?*anyopaque = null,
    max_pages: u16 = 64,
    /// Stop after this many live frames, including service frames. Zero runs
    /// until the deadline. Finish gap recovery only within the receive budget.
    max_frames: u32 = 0,

    pub fn validate(self: Options, api_id: i32, bot: bool) !void {
        try self.retry.validate();
        try channel.validate(self.channels);
        if (self.max_pages == 0) return error.InvalidPageLimit;
        if (!bot) {
            const metadata = self.user_init orelse return error.MissingUserInit;
            if (metadata.api_id != api_id) return error.UnexpectedAccountIdentity;
        }
    }
};

// The marker carries no numeric target. Check its boxed tag without decoding
// unrelated updates a second time during preflight.
fn ptsChanged(item: *const zmt.api.updates.Update) bool {
    if (item.* != .other or item.other.bytes.len != 4) return false;
    return std.mem.readInt(u32, item.other.bytes[0..4], .little) ==
        zmt.api.constructor_ids.updatePtsChanged;
}

fn advance(next: *sync.State, value: Updates) !sync.Decision {
    const sequence = try sync.beginEnvelope(next.*, value);
    if (sequence == .gap) return .gap;
    return switch (value) {
        .too_long => .gap,
        inline .short_message, .short_chat_message, .short_sent_message => |short| blk: {
            break :blk sync.advancePts(next, short.pts, short.pts_count);
        },
        .short => |short| if (ptsChanged(&short.update))
            .gap
        else
            sync.advanceUpdate(next, short.update),
        .updates, .combined => |batch| blk: {
            var applied = batch.updates.count == 0 and sequence == .apply;
            var it = batch.updates.iterator();
            while (try it.next()) |item| {
                if (sequence == .apply and ptsChanged(&item)) break :blk .gap;
                switch (try events.advanceLiveItem(next, item, sequence)) {
                    .duplicate => {},
                    .apply => applied = true,
                    .gap => break :blk .gap,
                }
            }
            break :blk if (applied) .apply else .duplicate;
        },
    };
}

// Keep only order metadata across reads. A difference must cover the gap we
// actually saw; an empty response must not silently skip a known newer pts.
const Target = struct {
    pts: i32 = 0,
    qts: i32 = 0,
    seq: i32 = 0,

    fn reached(self: Target, state: sync.State) bool {
        return state.pts >= self.pts and state.qts >= self.qts and state.seq >= self.seq;
    }

    fn observe(self: *Target, item: zmt.api.updates.Update) !void {
        switch (try item.cursor()) {
            .pts => |v| self.pts = @max(self.pts, v.pts),
            .qts => |v| self.qts = @max(self.qts, v),
            .channel, .none => {},
        }
    }

    fn fromEnvelope(value: Updates) !Target {
        var target: Target = .{};
        switch (value) {
            .too_long => {},
            inline .short_message, .short_chat_message, .short_sent_message => |short| {
                target.pts = short.pts;
            },
            .short => |short| try target.observe(short.update),
            .updates, .combined => |batch| {
                target.seq = batch.seq;
                var items = batch.updates.iterator();
                while (try items.next()) |item| try target.observe(item);
            },
        }
        return target;
    }
};

const Tracker = struct {
    binding: cursors.Binding,
    store: cursors.Store,
    handlers: events.Handlers,
    state: ?sync.State,
    recovering: bool = false,
    dirty: bool = false,
    target: Target = .{},
    channels: channel.Channels = .{},
    // Handler and storage failures must never enter the transport retry path,
    // even if the application returns an error named ConnectionClosed.
    failed: bool = false,
    frames: u32 = 0,
    stage: Stage = .identity,
    listening_since: ?u64 = null,

    fn commit(self: *Tracker, next: sync.State) !void {
        try sync.validate(next);
        if (self.state) |old| if (std.meta.eql(old, next)) return;
        try self.store.save(self.binding, next);
        self.state = next;
    }

    fn notification(context: ?*anyopaque, value: Updates) anyerror!void {
        const self: *Tracker = @ptrCast(@alignCast(context.?));
        errdefer self.failed = true;
        try self.channels.observeEnvelope(value);
        const watched = self.channels.watched();
        const previous = self.state orelse return self.handlers.dispatchEnvelope(value, null, watched);
        // Never move past a gap, even when another push arrives in the same
        // packet. Refetch from the durable cursor instead of retaining wire views.
        var next = previous;
        const decision = try advance(&next, value);
        if (self.recovering or decision == .gap) {
            const target = try Target.fromEnvelope(value);
            // Explicit gap signals need a difference even without newer counters.
            if (decision != .gap and target.reached(previous)) {
                // Unsequenced and channel-only pushes are not recovered by
                // the global cursor. Forward them without moving its date.
                if (decision == .apply) try self.handlers.dispatchEnvelope(value, previous, watched);
                return;
            }
            try self.handlers.dispatchDuringGap(value, previous, watched);
            self.target.pts = @max(self.target.pts, target.pts);
            self.target.qts = @max(self.target.qts, target.qts);
            self.target.seq = @max(self.target.seq, target.seq);
            self.recovering = true;
            self.dirty = true;
            return;
        }
        switch (decision) {
            .gap => unreachable,
            .duplicate => {
                // A fresh seq can wrap already committed pts updates.
                if (value != .updates and value != .combined) return;
                const batch = if (value == .updates) value.updates else value.combined;
                if (batch.seq <= previous.seq) return;
            },
            .apply => try self.handlers.dispatchEnvelope(value, previous, watched),
        }
        sync.finishEnvelope(&next, value);
        try self.commit(next);
    }

    pub fn baseline(self: *Tracker, bytes: []const u8) !bool {
        errdefer self.failed = true;
        if (self.state != null) return error.UnexpectedBaseline;
        try self.commit(try sync.State.decode(bytes, .{}));
        return true;
    }

    /// Called synchronously inside the RPC's pre-ACK scope.
    pub fn difference(self: *Tracker, bytes: []const u8) !bool {
        errdefer self.failed = true;
        const old = self.state.?;
        const result = try sync.Difference.decode(bytes, zmt.api.messages.response_limits);
        var next = old;
        switch (result) {
            .too_long => return error.DifferenceTooLong,
            .empty => |empty| {
                next.seq = empty.seq;
                next.date = empty.date;
            },
            .slice, .complete => |page| {
                next = page.state;
                // Intermediate sequence numbers are not a final boundary.
                if (result == .slice) next.seq = old.seq;
            },
        }
        if (next.pts < old.pts or next.qts < old.qts or next.date < old.date or
            next.seq < old.seq) return error.RegressingUpdateState;
        if (result == .slice and next.pts == old.pts and next.qts == old.qts and
            next.date == old.date) return error.StalledDifference;
        if (result != .slice and !self.dirty and !self.target.reached(next))
            return error.IncompleteDifference;
        switch (result) {
            .slice, .complete => |page| {
                try self.channels.observePage(page);
                try self.handlers.dispatchAccountSince(page, self.channels.watched(), old);
            },
            else => {},
        }
        try self.commit(next);
        return result != .slice;
    }

    fn recover(self: *Tracker, session: anytype, limit: u16, until: u64) !void {
        self.recovering = true;
        for (0..limit) |_| {
            self.dirty = false;
            const deadline = @min(until, session.now() +| timeout_ns);
            const request: sync.GetDifference = .{ .state = self.state.? };
            self.stage = .difference;
            const final = try session.client.callSync(request, self, deadline);
            if (final and !self.dirty) {
                self.recovering = false;
                self.target = .{};
                session.subscribed = true;
                return;
            }
        }
        return error.DifferencePageLimit;
    }

    // Do not reenter the transport from a callback. Interleaved pushes can
    // schedule work on another stream while a difference RPC is in flight.
    fn drain(self: *Tracker, session: anytype, options: Options, until: u64) !void {
        self.channels.resetBudget();
        while (true) {
            if (self.recovering) {
                self.channels.refresh();
                try self.recover(session, options.max_pages, until);
            }
            const i = try self.channels.next(options.max_pages) orelse return;
            const entry = &self.channels.entries[i];
            var account_qts: i32 = 0;
            const receiver: channel.Receiver = .{
                .entry = entry,
                .target = entry.target,
                .binding = .{ .account = self.binding, .channel_id = self.channels.ids[i] },
                .store = .{ .io = self.store.io, .dir = self.store.dir },
                .handlers = self.handlers,
                .failed = &self.failed,
                .account_qts = &account_qts,
            };
            const deadline = @min(until, session.now() +| timeout_ns);
            self.stage = .channel_difference;
            _ = try session.client.callSync(self.channels.request(i), receiver, deadline);
            // A push may have already advanced qts during this RPC.
            if (account_qts > self.state.?.qts) {
                self.target.qts = @max(self.target.qts, account_qts);
                self.recovering = true;
            }
        }
    }

    fn report(client: anytype, options: Options, start: Activity) void {
        const notify = options.progress orelse return;
        const snapshot = options.stats.?.withActivity(client, start);
        client.notification_active = true;
        defer client.notification_active = false;
        notify(options.progress_context, snapshot);
    }

    fn connected(self: *Tracker, session: anytype, options: Options, until: u64) !sync.State {
        const client = &session.client;
        const start: Activity = .{
            .pongs = client.pongs,
            .schedules = client.salt_schedules,
            .rotations = client.rpc.?.session.salt_rotations,
        };
        defer if (options.stats) |stats| {
            stats.* = stats.withActivity(client, start);
        };
        const previous = client.on_notification;
        const context = client.notification_context;
        client.on_notification = notification;
        client.notification_context = self;
        defer {
            client.on_notification = previous;
            client.notification_context = context;
        }
        if (self.state == null) {
            self.stage = .baseline;
            const deadline = @min(until, session.now() +| timeout_ns);
            _ = try client.callSync(zmt.api.messages.GetState{}, self, deadline);
            session.subscribed = true;
        } else {
            self.recovering = true;
        }
        self.channels.refresh();
        try self.drain(session, options, until);
        self.listening_since = session.now();
        if (options.stats) |stats| {
            if (stats.reconnect_attempts != 0) stats.recoveries +|= 1;
        }
        // Consecutive short follow calls share a heartbeat and salt refresh clock.
        const interval = 30 * std.time.ns_per_s;
        if (client.follow_heartbeat_at == null) {
            client.follow_heartbeat_at = session.now() +| interval;
        }
        report(client, options, start);
        while (session.now() < until) {
            if (options.max_frames != 0 and self.frames >= options.max_frames) break;
            if (session.now() >= client.follow_heartbeat_at.?) {
                self.stage = .salt_request;
                if (try client.refreshSaltsUntil(until)) {
                    if (options.stats) |stats| stats.salt_requests +|= 1;
                }
                const send_ping = client.ping == null;
                if (send_ping) {
                    self.stage = .heartbeat;
                    try client.heartbeatUntil(until);
                    if (options.stats) |stats| stats.heartbeats +|= 1;
                }
                client.follow_heartbeat_at = session.now() +| interval;
                if (send_ping) report(client, options, start);
                if (session.now() >= until) break;
            }
            // Stop receiving at the requested deadline. Give the last accepted
            // frame a bounded ACK grace period, never another receive window.
            self.stage = .receive;
            const frame = client.pollUpdatesUntil(
                @min(client.follow_heartbeat_at.?, until),
                until +| std.time.ns_per_s,
            ) catch |err| {
                // A correction can share a frame with successfully delivered updates.
                if (err == error.ServerSaltChanged and !self.failed) self.frames +|= 1;
                return err;
            };
            if (frame != null) {
                self.frames +|= 1;
                if (session.now() < until) try self.drain(session, options, until);
            }
        }
        return self.state.?;
    }
};

// A mismatched packet cannot supply a salt. Only authenticated corrections
// already committed by the session can change the next connection's snapshot.
fn canReconnect(client: anytype, options: Options, attempts: u8, err: anyerror, stage: Stage) bool {
    switch (err) {
        error.SaltScheduleExpired => {},
        error.InvalidSalt => if (options.stats) |stats| {
            stats.salt_mismatches +|= 1;
            stats.last_mismatch = client.salt_mismatch;
        },
        error.ServerSaltChanged => if (options.stats) |stats| {
            stats.salt_corrections +|= 1;
        },
        else => if (!reconnect.retryable(err)) return false,
    }
    if (options.stats) |stats| {
        stats.last_failure = client.failed_stage orelse stage;
        switch (err) {
            error.OperationTimeout, error.RpcTimeout, error.PingTimeout, error.HandshakeTimeout => {
                stats.timeouts +|= 1;
                stats.last_timeout = stats.last_failure;
            },
            else => {},
        }
    }
    return attempts < options.retry.max_attempts;
}

test "follow retains the timeout stage when later attempts fail for another reason" {
    var stats: Stats = .{};
    const options: Options = .{ .dir = std.Io.Dir.cwd(), .stats = &stats };
    var client = struct {
        failed_stage: ?Stage = .connect,
        salt_mismatch: ?@import("mox.zig").SaltFrame = null,
    }{};
    try std.testing.expect(canReconnect(&client, options, 1, error.OperationTimeout, .identity));
    try std.testing.expect(stats.last_timeout == .connect);
    client.failed_stage = .ack;
    try std.testing.expect(canReconnect(&client, options, 2, error.OperationTimeout, .difference));
    try std.testing.expect(stats.last_timeout == .ack);
    client.failed_stage = null;
    try std.testing.expect(canReconnect(&client, options, 3, error.RpcTimeout, .identity));
    try std.testing.expect(!canReconnect(&client, options, 4, error.TruncatedFrame, .receive));
    try std.testing.expect(stats.last_failure == .receive and stats.last_timeout == .identity);
    try std.testing.expectEqual(3, stats.timeouts);
}

fn pause(client: anytype, policy: reconnect.Policy, failures: u8, until: u64) !void {
    var entropy: u64 = 0;
    if (failures != 0) try client.io.randomSecure(std.mem.asBytes(&entropy));
    const resume_at = client.now() +| policy.delay(failures, entropy);
    while (true) {
        if (client.stop) |stop| if (stop.load(.acquire)) return error.Canceled;
        const now = client.now();
        if (now >= until or resume_at >= until) return error.RpcTimeout;
        if (now >= resume_at) return;
        const ns = @min(resume_at - now, 100 * std.time.ns_per_ms);
        try client.io.sleep(.fromNanoseconds(ns), .awake);
    }
}

/// Reconnect only within this call. Preserve the verified identity and use
/// fresh MTProto sessions; do not retain the login password, token or code.
pub fn run(session: anytype, options: Options, until: u64, comptime restoreBot: anytype) !sync.State {
    const account = session.identity().?;
    const binding: cursors.Binding = .{
        .api_id = session.api_id,
        .account_id = account.id(),
        .bot = account == .bot,
    };
    const client = &session.client;
    const endpoint = client.endpoint;
    const store: cursors.Store = .{ .io = client.io, .dir = options.dir };
    var tracker: Tracker = .{
        .binding = binding,
        .store = store,
        .handlers = session.handlers,
        .state = try store.load(binding),
    };
    try tracker.channels.load(options.channels, .{ .io = client.io, .dir = options.dir }, binding);
    var saved = client.savedAuthorization() orelse return error.ConnectionNotReady;
    defer saved.clear();
    var attempts: u8 = 0;
    while (true) {
        client.failed_stage = null;
        if (attempts != 0) {
            try session.close();
            client.endpoint = endpoint;
            try pause(client, options.retry, attempts - 1, until);
            if (options.stats) |stats| stats.reconnect_attempts +|= 1;
            const deadline = @min(until, session.now() +| timeout_ns);
            const restored = if (binding.bot)
                restoreBot(
                    session,
                    &saved,
                    binding.api_id,
                    binding.account_id,
                    tracker.state,
                    &tracker.failed,
                    deadline,
                )
            else
                restoreUser(session, binding, &saved, options, deadline);
            restored catch |err| {
                if (tracker.failed or !canReconnect(client, options, attempts, err, .identity))
                    return err;
                // A failed verification can still have committed a correlated
                // salt correction before the transport broke on the next read.
                if (client.savedAuthorization()) |current| saved = current;
                attempts += 1;
                continue;
            };
        }
        tracker.listening_since = null;
        return tracker.connected(session, options, until) catch |err| {
            attempts = options.retry.remainingFailures(attempts, tracker.listening_since, session.now());
            if (tracker.failed or !canReconnect(client, options, attempts, err, tracker.stage))
                return err;
            if (client.savedAuthorization()) |current| saved = current;
            attempts += 1;
            continue;
        };
    }
}

fn restoreUser(
    session: anytype,
    binding: cursors.Binding,
    saved: *const zmt.auth.saved.Authorization,
    options: Options,
    deadline: u64,
) !void {
    var snapshot: zmt.auth.user_store.Snapshot = .{
        .api_id = binding.api_id,
        .user_id = binding.account_id,
        .authorization = saved.*,
    };
    defer snapshot.clear();
    try session.restoreUser(options.user_init.?, &snapshot, deadline);
}

const initial_state: sync.State = .{ .pts = 10, .qts = 1, .date = 1000, .seq = 2, .unread_count = 0 };

fn testTracker(dir: std.Io.Dir) Tracker {
    return .{
        .store = .{ .io = std.testing.io, .dir = dir },
        .binding = .{ .api_id = 123, .account_id = 200, .bot = false },
        .state = initial_state,
        .handlers = .{},
    };
}

fn emptyPage(bytes: []u8, slice: bool, state: sync.State) ![]const u8 {
    const tags = zmt.api.constructor_ids;
    var w: zmt.tl.Writer = .{ .output = bytes };
    const tag = if (slice) tags.@"updates.differenceSlice" else tags.@"updates.difference";
    try w.writeInt(u32, tag);
    try w.writeInt(u32, 0);
    for (0..5) |_| try w.writeVectorHeader(0);
    try state.encode(&w);
    return w.written();
}

test "a failed catch-up callback never commits or retries a transport-named error" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    try tracker.store.save(tracker.binding, initial_state);
    tracker.handlers.on_difference = struct {
        fn reject(_: ?*anyopaque, _: sync.Difference.Page) !void {
            return error.ConnectionClosed;
        }
    }.reject;
    var next = initial_state;
    next.pts += 1;
    var bytes: [128]u8 = undefined;
    const page = try emptyPage(&bytes, false, next);
    try std.testing.expectError(error.ConnectionClosed, tracker.difference(page));
    try std.testing.expect(tracker.failed);
    try std.testing.expectEqualDeep(initial_state, tracker.state.?);
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);
}

fn writeReaction(writer: *zmt.tl.Writer, qts: i32) !void {
    const tags = zmt.api.constructor_ids;
    try writer.writeInt(u32, tags.updateBotMessageReactions);
    try writer.writeInt(u32, tags.peerChannel);
    try writer.writeInt(i64, 77);
    try writer.writeInt(i32, 42);
    try writer.writeInt(i32, 1000);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, qts);
}

fn reactionPage(bytes: []u8, counters: []const i32, next: sync.State) ![]const u8 {
    const tags = zmt.api.constructor_ids;
    var writer: zmt.tl.Writer = .{ .output = bytes };
    try writer.writeInt(u32, tags.@"updates.difference");
    try writer.writeInt(u32, 0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(@intCast(counters.len));
    for (counters) |qts| try writeReaction(&writer, qts);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try next.encode(&writer);
    return writer.written();
}

test "reaction-only catch-up preserves the Bot qts checkpoint until the handler succeeds" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    tracker.binding.bot = true;
    try tracker.store.save(tracker.binding, initial_state);
    var next = initial_state;
    next.qts += 1;
    var bytes: [160]u8 = undefined;
    const body = try reactionPage(&bytes, &.{next.qts}, next);

    const Capture = struct {
        calls: u32 = 0,

        fn receive(raw: ?*anyopaque, event: events.Reaction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(42, event.counts.msg_id);
            try std.testing.expectEqual(2, event.counts.qts);
            self.calls += 1;
            if (self.calls == 1) return error.ConnectionClosed;
        }
    };
    var capture: Capture = .{};
    tracker.handlers = .{ .on_reaction = Capture.receive, .context = &capture };
    try std.testing.expectError(error.ConnectionClosed, tracker.difference(body));
    try std.testing.expect(tracker.failed);
    try std.testing.expectEqualDeep(initial_state, tracker.state.?);
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);

    var resumed = testTracker(tmp.dir);
    resumed.binding = tracker.binding;
    resumed.handlers = tracker.handlers;
    resumed.state = try resumed.store.load(resumed.binding);
    try std.testing.expect(try resumed.difference(body));
    try std.testing.expectEqual(2, capture.calls);
    try std.testing.expectEqualDeep(next, (try resumed.store.load(resumed.binding)).?);

    try std.testing.expect(try resumed.difference(body));
    try std.testing.expectEqual(2, capture.calls);
}

test "account recovery checks pts before callbacks and preserves zero-count reads" {
    const Capture = struct {
        pages: usize = 0,
        reads: usize = 0,
        deleted: usize = 0,
        reactions: usize = 0,

        fn page(raw: ?*anyopaque, value: sync.Difference.Page) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(7, value.other_updates.count);
            self.pages += 1;
        }

        fn read(raw: ?*anyopaque, _: events.Read) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.reads += 1;
        }

        fn deletion(raw: ?*anyopaque, _: events.Delete) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.deleted += 1;
        }

        fn reaction(raw: ?*anyopaque, _: events.Reaction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.reactions += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var next = initial_state;
    next.pts += 1;
    next.qts = next.pts;
    const tags = zmt.api.constructor_ids;
    var bytes: [320]u8 = undefined;
    for ([_][2]i32{ .{ -1, 1 }, .{ 11, -1 }, .{ 12, 1 }, .{ 11, 1 } }) |tail| {
        var tracker = testTracker(tmp.dir);
        var capture: Capture = .{};
        tracker.handlers = .{
            .context = &capture,
            .on_difference = Capture.page,
            .on_delete = Capture.deletion,
            .on_read = Capture.read,
            .on_reaction = Capture.reaction,
        };

        var w: zmt.tl.Writer = .{ .output = &bytes };
        try w.writeInt(u32, tags.@"updates.difference");
        try w.writeInt(u32, 0);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(7);
        // The same number in a different stream must survive pts filtering.
        for (0..2) |_| try writeReaction(&w, next.qts);
        for ([_]i32{ 42, 43 }) |id| {
            try w.writeInt(u32, tags.updateReadHistoryOutbox);
            try w.writeInt(u32, tags.peerUser);
            try w.writeInt(i64, 201);
            for ([_]i32{ id, 11, 0 }) |v| try w.writeInt(i32, v);
        }
        for ([_][2]i32{ .{ 10, 1 }, .{ 11, 1 }, tail }) |counter| {
            try w.writeInt(u32, tags.updateDeleteMessages);
            try w.writeVectorHeader(1);
            for ([_]i32{ counter[0], counter[0], counter[1] }) |v| try w.writeInt(i32, v);
        }
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        try next.encode(&w);
        const body = try w.written();

        if (tail[0] != 11 or tail[1] != 1) {
            try std.testing.expectError(error.InvalidUpdateState, tracker.difference(body));
            try std.testing.expect(tracker.failed);
            try std.testing.expectEqualDeep(Capture{}, capture);
            try std.testing.expect(try tracker.store.load(tracker.binding) == null);
            continue;
        }
        try std.testing.expect(try tracker.difference(body));
        try std.testing.expect(try tracker.difference(body));
        try std.testing.expectEqual(2, capture.pages);
        try std.testing.expectEqual(4, capture.reads);
        try std.testing.expectEqual(1, capture.deleted);
        try std.testing.expectEqual(1, capture.reactions);
        try std.testing.expectEqualDeep(next, (try tracker.store.load(tracker.binding)).?);
    }
}

test "account recovery checks all qts before callbacks and preserves distinct wire order" {
    const Fixture = struct {
        pages: usize = 0,
        seen: [2]i32 = undefined,
        count: usize = 0,

        fn reaction(raw: ?*anyopaque, event: events.Reaction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.count == self.seen.len) return error.UnexpectedReaction;
            self.seen[self.count] = event.counts.qts;
            self.count += 1;
        }

        fn page(raw: ?*anyopaque, value: sync.Difference.Page) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.pages += 1;
            try std.testing.expectEqual(5, value.other_updates.count);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bytes: [320]u8 = undefined;
    var capture: Fixture = .{};
    for ([_]i32{ -1, 5, 2 }) |tail| {
        var tracker = testTracker(tmp.dir);
        tracker.binding.bot = true;
        tracker.handlers = .{
            .context = &capture,
            .on_reaction = Fixture.reaction,
            .on_difference = Fixture.page,
        };
        var next = initial_state;
        next.qts = 4;
        const body = try reactionPage(&bytes, &.{ 1, 4, 2, 4, tail }, next);
        if (tail != 2) {
            try std.testing.expectError(error.InvalidUpdateState, tracker.difference(body));
            try std.testing.expect(tracker.failed);
            try std.testing.expectEqual(0, capture.pages);
            try std.testing.expectEqual(0, capture.count);
            try std.testing.expect(try tracker.store.load(tracker.binding) == null);
            continue;
        }
        try std.testing.expect(try tracker.difference(body));
        try std.testing.expectEqual(1, capture.pages);
        try std.testing.expectEqual(2, capture.count);
        try std.testing.expectEqualSlices(i32, &.{ 4, 2 }, &capture.seen);
        try std.testing.expectEqual(4, (try tracker.store.load(tracker.binding)).?.qts);
    }
}

test "account recovery filters the last qts in a full page without limiting the counter range" {
    const limit = zmt.api.messages.response_limits.max_vector_items;
    const Capture = struct {
        count: i32 = 0,

        fn receive(raw: ?*anyopaque, event: events.Reaction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(std.math.maxInt(i32) - self.count, event.counts.qts);
            self.count += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    var capture: Capture = .{};
    tracker.binding.bot = true;
    tracker.handlers = .{ .context = &capture, .on_reaction = Capture.receive };
    var next = initial_state;
    next.qts = std.math.maxInt(i32);
    var counters: [limit]i32 = undefined;
    for (&counters, 0..) |*value, i| value.* = next.qts - @as(i32, @intCast(i));
    counters[limit - 1] = next.qts;
    var bytes: [limit * 36 + 128]u8 = undefined;
    const body = try reactionPage(&bytes, &counters, next);
    try std.testing.expect(try tracker.difference(body));
    try std.testing.expectEqual(@as(i32, limit - 1), capture.count);
    try std.testing.expectEqualDeep(next, (try tracker.store.load(tracker.binding)).?);
}

test "global recovery refuses regression, stalled slices and an unmet gap target" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bytes: [128]u8 = undefined;
    for ([_]anyerror{
        error.RegressingUpdateState,
        error.StalledDifference,
        error.IncompleteDifference,
        error.DifferenceTooLong,
    }, 0..) |expected, index| {
        var tracker = testTracker(tmp.dir);
        var state = initial_state;
        if (index == 0) state.qts -= 1;
        if (index == 1) state.seq += 1;
        if (index == 2) tracker.target.pts = state.pts + 1;
        const body = if (index == 3)
            &[_]u8{ 0x6d, 0x8f, 0xfe, 0x4a, 99, 0, 0, 0 }
        else
            try emptyPage(&bytes, index == 1, state);
        try std.testing.expectError(expected, tracker.difference(body));
        try std.testing.expectEqualDeep(initial_state, tracker.state.?);
        try std.testing.expect(try tracker.store.load(tracker.binding) == null);
    }
}

test "the final frame gets a bounded ACK grace without extending receive or recovery" {
    const Mock = struct {
        client: Receiver = .{},
        subscribed: bool = false,

        fn now(self: *const @This()) u64 {
            return self.client.clock;
        }

        const Receiver = struct {
            clock: u64 = 1,
            notification_active: bool = false,
            pongs: u32 = 0,
            rpc: ?struct { session: struct { salt_rotations: u32 = 0 } = .{} } = .{},
            salt_schedules: u32 = 0,
            follow_heartbeat_at: ?u64 = null,
            ping: ?u64 = null,
            on_notification: ?*const fn (?*anyopaque, Updates) anyerror!void = null,
            notification_context: ?*anyopaque = null,

            fn refreshSaltsUntil(_: *@This(), _: u64) !bool {
                return error.UnexpectedSaltRequest;
            }

            fn heartbeatUntil(_: *@This(), _: u64) !void {
                return error.UnexpectedHeartbeat;
            }

            fn callSync(_: *@This(), query: anytype, _: anytype, _: u64) !bool {
                if (@TypeOf(query) != sync.GetDifference) return error.UnexpectedQuery;
                return true;
            }

            fn pollUpdatesUntil(self: *@This(), wake_at: u64, ack_until: u64) !?usize {
                try std.testing.expectEqual(100, wake_at);
                try std.testing.expectEqual(100 + std.time.ns_per_s, ack_until);
                try self.on_notification.?(self.notification_context, .too_long);
                self.clock = 101;
                return 1;
            }
        };
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    var mock: Mock = .{};
    const state = try tracker.connected(&mock, .{ .dir = tmp.dir }, 100);
    try std.testing.expectEqualDeep(initial_state, state);
    try std.testing.expect(tracker.recovering and tracker.frames == 1);
    try std.testing.expect(mock.client.on_notification == null);
}

test "Pong progress snapshots do not recount replies across reconnects" {
    const Client = struct {
        rpc: ?struct { session: struct { salt_rotations: u32 = 0 } = .{} } = .{},
        salt_schedules: u32 = 0,
        notification_active: bool = false,
        pongs: u32,
    };
    const Capture = struct {
        values: [4]u32 = undefined,
        count: usize = 0,

        fn collect(context: ?*anyopaque, stats: Stats) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.values[self.count] = stats.pongs;
            self.count += 1;
        }
    };
    var stats: Stats = .{};
    var capture: Capture = .{};
    const options: Options = .{
        .dir = std.Io.Dir.cwd(),
        .stats = &stats,
        .progress = Capture.collect,
        .progress_context = &capture,
    };
    var client: Client = .{ .pongs = 9 };
    const first: Activity = .{ .pongs = 7, .schedules = 0, .rotations = 0 };
    Tracker.report(&client, options, first);
    Tracker.report(&client, options, first);
    try std.testing.expectEqual(0, stats.pongs);
    stats = stats.withActivity(&client, first);
    const fresh: Activity = .{ .pongs = 0, .schedules = 0, .rotations = 0 };
    client.pongs = 0;
    Tracker.report(&client, options, fresh);
    client.pongs = 1;
    Tracker.report(&client, options, fresh);
    stats = stats.withActivity(&client, fresh);
    try std.testing.expectEqualSlices(u32, &.{ 2, 2, 2, 3 }, &capture.values);
    try std.testing.expectEqual(3, stats.pongs);
}

test "short follow windows share the service timer across calls" {
    const Capture = struct {
        samples: [3]Stats = undefined,
        count: usize = 0,
        clock: *u64,

        fn collect(context: ?*anyopaque, stats: Stats) void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.samples[self.count] = stats;
            self.count += 1;
            // A slow observer must not trigger another receive after the deadline.
            if (stats.heartbeats == 1) self.clock.* += 11 * std.time.ns_per_s;
        }
    };
    const Mock = struct {
        client: Receiver = .{},
        subscribed: bool = true,

        fn now(self: *const @This()) u64 {
            return self.client.clock;
        }

        const Receiver = struct {
            clock: u64 = 0,
            notification_active: bool = false,
            pongs: u32 = 5,
            rpc: ?struct { session: struct { salt_rotations: u32 = 0 } = .{} } = .{},
            salt_schedules: u32 = 0,
            follow_heartbeat_at: ?u64 = null,
            ping: ?u64 = null,
            on_notification: ?*const fn (?*anyopaque, Updates) anyerror!void = null,
            notification_context: ?*anyopaque = null,

            fn refreshSaltsUntil(self: *@This(), _: u64) !bool {
                try std.testing.expectEqual(30 * std.time.ns_per_s, self.clock);
                return true;
            }

            fn heartbeatUntil(self: *@This(), _: u64) !void {
                try std.testing.expectEqual(30 * std.time.ns_per_s, self.clock);
                self.ping = 1;
                self.salt_schedules += 1;
                self.rpc.?.session.salt_rotations += 1;
            }

            fn callSync(_: *@This(), query: anytype, _: anytype, _: u64) !bool {
                if (@TypeOf(query) != sync.GetDifference) return error.UnexpectedQuery;
                return true;
            }

            fn pollUpdatesUntil(self: *@This(), wake_at: u64, _: u64) !?usize {
                try std.testing.expect(wake_at > self.clock);
                if (self.ping != null) {
                    self.pongs += 1;
                    self.ping = null;
                    return 0;
                }
                self.clock = wake_at;
                return null;
            }
        };
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var mock: Mock = .{};
    var capture: Capture = .{ .clock = &mock.client.clock };
    var stats: Stats = .{ .salt_schedules = 3, .salt_rotations = 2 };
    for ([_]u64{ 20, 40 }) |seconds| {
        var tracker = testTracker(tmp.dir);
        const options: Options = .{
            .dir = tmp.dir,
            .stats = &stats,
            .progress = Capture.collect,
            .progress_context = &capture,
        };
        _ = try tracker.connected(&mock, options, seconds * std.time.ns_per_s);
        try std.testing.expect(!mock.client.notification_active);
    }
    try std.testing.expectEqual(3, capture.count);
    try std.testing.expectEqual(41 * std.time.ns_per_s, mock.client.clock);
    try std.testing.expectEqual(60 * std.time.ns_per_s, mock.client.follow_heartbeat_at.?);
    try std.testing.expectEqual(0, capture.samples[0].heartbeats);
    try std.testing.expectEqualDeep(capture.samples[0], capture.samples[1]);
    try std.testing.expectEqualDeep(stats, capture.samples[2]);
    try std.testing.expectEqual(1, stats.salt_requests);
    try std.testing.expectEqual(3, stats.salt_rotations);
    try std.testing.expectEqual(4, stats.salt_schedules);
    try std.testing.expectEqual(1, stats.heartbeats);
    try std.testing.expectEqual(0, stats.pongs);

    // A later window receives the pending Pong once. No new heartbeat is due.
    for ([_]u64{ 45, 50 }, 0..) |seconds, i| {
        var tracker = testTracker(tmp.dir);
        var window: Stats = .{};
        const options: Options = .{ .dir = tmp.dir, .stats = &window };
        _ = try tracker.connected(&mock, options, seconds * std.time.ns_per_s);
        try std.testing.expectEqual(0, window.heartbeats);
        try std.testing.expectEqual(@as(u32, @intFromBool(i == 0)), window.pongs);
    }
}

test "recovery stops at a page budget even when slices advance" {
    const Mock = struct {
        client: Sender = .{},
        subscribed: bool = false,

        fn now(_: *const @This()) u64 {
            return 1;
        }

        const Sender = struct {
            calls: u16 = 0,

            fn callSync(
                self: *@This(),
                query: sync.GetDifference,
                tracker: *Tracker,
                deadline: u64,
            ) !bool {
                try std.testing.expectEqual(100, deadline);
                try std.testing.expectEqual(initial_state.pts + self.calls, query.state.pts);
                var state = query.state;
                state.pts += 1;
                state.seq = 0;
                self.calls += 1;
                var bytes: [128]u8 = undefined;
                return tracker.difference(try emptyPage(&bytes, true, state));
            }
        };
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    var mock: Mock = .{};
    try std.testing.expectError(error.DifferencePageLimit, tracker.recover(&mock, 2, 100));
    try std.testing.expectEqual(2, mock.client.calls);
    try std.testing.expect(!mock.subscribed);
    const saved = (try tracker.store.load(tracker.binding)).?;
    try std.testing.expect(saved.pts == 12 and saved.seq == initial_state.seq);
}

test "a new baseline commits before ordered pushes in the same receive batch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    tracker.state = null;
    var bytes: [32]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try initial_state.encode(&writer);
    try std.testing.expect(try tracker.baseline(try writer.written()));
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);
    const update: Updates = .{ .short_sent_message = .{
        .id = 20,
        .out = true,
        .pts = 11,
        .pts_count = 1,
        .date = 1001,
        .entities = null,
        .ttl_period = null,
    } };
    try Tracker.notification(&tracker, update);
    try Tracker.notification(&tracker, update);
    const saved = (try tracker.store.load(tracker.binding)).?;
    try std.testing.expect(saved.pts == 11 and saved.date == 1001);
    try std.testing.expectError(error.UnexpectedBaseline, tracker.baseline(try writer.written()));
    try std.testing.expectEqualDeep(saved, tracker.state.?);
}

// A sequence-only mapping, an old text, another text and an independent vote.
fn liveBatch(bytes: []u8, seq: i32, pts: i32, qts: i32) !Updates {
    const tags = zmt.api.constructor_ids;
    var w: zmt.tl.Writer = .{ .output = bytes };
    try w.writeInt(u32, tags.updates);
    try w.writeVectorHeader(4);
    try w.writeInt(u32, tags.updateMessageID);
    try w.writeInt(i32, 41);
    try w.writeInt(i64, 42);
    for ([_]i32{ initial_state.pts, pts }, 1..) |point, id| {
        try w.writeInt(u32, tags.updateNewMessage);
        try w.writeInt(u32, tags.message);
        try w.writeInt(u32, 0);
        try w.writeInt(u32, 0);
        try w.writeInt(i32, @intCast(id));
        try w.writeInt(u32, tags.peerUser);
        try w.writeInt(i64, 200);
        try w.writeInt(i32, 999);
        try w.writeString("hello");
        try w.writeInt(i32, point);
        try w.writeInt(i32, 1);
    }
    try w.writeInt(u32, tags.updateMessagePollVote);
    try w.writeInt(i64, 77);
    try w.writeInt(u32, tags.peerUser);
    try w.writeInt(i64, 200);
    try w.writeVectorHeader(0);
    try w.writeVectorHeader(0);
    try w.writeInt(i32, qts);
    try w.writeVectorHeader(0);
    try w.writeVectorHeader(0);
    try w.writeInt(i32, 999);
    try w.writeInt(i32, seq);
    return Updates.decode(try w.written(), .{});
}

const Delivery = struct {
    envelopes: usize = 0,
    texts: usize = 0,

    fn handlers(self: *Delivery) events.Handlers {
        return .{ .context = self, .on_updates = raw, .on_text = text };
    }

    fn raw(context: ?*anyopaque, value: Updates) !void {
        const self: *Delivery = @ptrCast(@alignCast(context.?));
        try std.testing.expectEqual(4, value.updates.updates.count);
        self.envelopes += 1;
    }

    fn text(context: ?*anyopaque, event: events.Text) !void {
        const self: *Delivery = @ptrCast(@alignCast(context.?));
        try std.testing.expectEqual(2, event.id);
        self.texts += 1;
    }
};

test "a short pts change schedules recovery even when it advertises no numeric gap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    try tracker.store.save(tracker.binding, initial_state);
    const tags = zmt.api.constructor_ids;
    var bytes: [12]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, tags.updateShort);
    try writer.writeInt(u32, tags.updatePtsChanged);
    try writer.writeInt(i32, initial_state.date + 1);
    const hint = try Updates.decode(&bytes, .{});
    try Tracker.notification(&tracker, hint);
    try std.testing.expect(tracker.recovering and tracker.dirty);
    try std.testing.expectEqualDeep(initial_state, tracker.state.?);
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);

    const Mock = struct {
        client: Sender,
        subscribed: bool = false,

        fn now(_: *const @This()) u64 {
            return 1;
        }

        const Sender = struct {
            marker: Updates,
            calls: usize = 0,
            repeat: bool = false,

            fn callSync(
                self: *@This(),
                query: sync.GetDifference,
                receiver: *Tracker,
                _: u64,
            ) !bool {
                try std.testing.expectEqualDeep(initial_state, query.state);
                self.calls += 1;
                if (self.repeat or self.calls == 1) {
                    try Tracker.notification(receiver, self.marker);
                }
                var page: [128]u8 = undefined;
                return receiver.difference(try emptyPage(&page, false, query.state));
            }
        };
    };
    var mock: Mock = .{ .client = .{ .marker = hint } };
    try tracker.recover(&mock, 2, 100);
    try std.testing.expectEqual(2, mock.client.calls);
    try std.testing.expect(mock.subscribed and !tracker.recovering);

    mock = .{ .client = .{ .marker = hint, .repeat = true } };
    try std.testing.expectError(error.DifferencePageLimit, tracker.recover(&mock, 2, 100));
    try std.testing.expectEqual(2, mock.client.calls);
    try std.testing.expect(!mock.subscribed);
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);
}

test "a pts change in a fresh or unsequenced batch defers even contiguous ordered updates" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]i32{ 0, 3, 2 }) |seq| {
        var tracker = testTracker(tmp.dir);
        var delivery: Delivery = .{};
        tracker.handlers = delivery.handlers();
        var bytes: [256]u8 = undefined;
        const batch = try liveBatch(&bytes, seq, 11, 2);
        var items = batch.updates.updates.iterator();
        _ = try items.next();
        var marker: [4]u8 = undefined;
        std.mem.writeInt(u32, &marker, zmt.api.constructor_ids.updatePtsChanged, .little);
        const entries = [_]zmt.api.updates.Update{
            (try items.next()).?,
            (try items.next()).?,
            (try items.next()).?,
            .{ .other = .{ .bytes = &marker, .limits = .{} } },
        };
        var mixed = batch;
        mixed.updates.updates = try @TypeOf(batch.updates.updates).fromSlice(&entries, .{});
        try Tracker.notification(&tracker, mixed);
        if (seq == initial_state.seq) {
            // An old marker cannot invalidate fresh independent counters.
            try std.testing.expect(!tracker.recovering);
            try std.testing.expectEqual(1, delivery.texts);
            try std.testing.expectEqual(11, tracker.state.?.pts);
            try std.testing.expectEqual(2, tracker.state.?.qts);
            continue;
        }
        try std.testing.expect(tracker.recovering and tracker.dirty);
        try std.testing.expectEqual(11, tracker.target.pts);
        try std.testing.expectEqual(2, tracker.target.qts);
        try std.testing.expectEqual(seq, tracker.target.seq);
        try std.testing.expectEqual(0, delivery.envelopes);
        try std.testing.expectEqual(0, delivery.texts);
        try std.testing.expectEqualDeep(initial_state, tracker.state.?);
        try std.testing.expect(try tracker.store.load(tracker.binding) == null);
    }
}

test "old seq and date still deliver fresh pts and qts without replaying old texts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    var delivery: Delivery = .{};
    tracker.handlers = delivery.handlers();
    var bytes: [256]u8 = undefined;

    const mixed = try liveBatch(&bytes, 1, 11, 2);
    try Tracker.notification(&tracker, mixed);
    try Tracker.notification(&tracker, mixed);
    try std.testing.expectEqual(1, delivery.envelopes);
    try std.testing.expectEqual(1, delivery.texts);
    var expected = initial_state;
    expected.pts = 11;
    expected.qts = 2;
    try std.testing.expectEqualDeep(expected, (try tracker.store.load(tracker.binding)).?);

    try Tracker.notification(&tracker, try liveBatch(&bytes, 2, 11, 3));
    try std.testing.expectEqual(2, delivery.envelopes);
    try std.testing.expectEqual(1, delivery.texts);
    expected.qts = 3;
    try std.testing.expectEqualDeep(expected, tracker.state.?);

    // seq=0 is unsequenced, so the mapping still reaches the raw callback.
    try Tracker.notification(&tracker, try liveBatch(&bytes, 0, 11, 3));
    try std.testing.expectEqual(3, delivery.envelopes);
    try std.testing.expectEqual(1, delivery.texts);
    try std.testing.expectEqualDeep(expected, tracker.state.?);
}

test "pts and qts gaps inside a repeated seq recover the whole batch before delivery" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bytes: [256]u8 = undefined;
    for ([_]i32{ 12, 11 }, [_]i32{ 2, 3 }) |pts, qts| {
        var tracker = testTracker(tmp.dir);
        var delivery: Delivery = .{};
        tracker.handlers = delivery.handlers();
        try Tracker.notification(&tracker, try liveBatch(&bytes, 2, pts, qts));

        try std.testing.expect(tracker.recovering and tracker.dirty);
        try std.testing.expectEqual(pts, tracker.target.pts);
        try std.testing.expectEqual(qts, tracker.target.qts);
        try std.testing.expectEqual(0, delivery.envelopes);
        try std.testing.expectEqual(0, delivery.texts);
        try std.testing.expectEqualDeep(initial_state, tracker.state.?);
        try std.testing.expect(try tracker.store.load(tracker.binding) == null);
    }
}

test "gaps preserve chat actions, Bot queries and unwatched channel events in wire order" {
    const full = zmt.api.full;
    const Capture = struct {
        ids: [8]i64 = undefined,
        count: usize = 0,

        fn record(raw: ?*anyopaque, id: i64) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.count >= self.ids.len) return error.DuplicateQuery;
            self.ids[self.count] = id;
            self.count += 1;
        }

        fn button(raw: ?*anyopaque, event: events.Callback) !void {
            try record(raw, event.query_id);
        }

        fn activity(raw: ?*anyopaque, event: events.ChatAction) !void {
            try record(raw, event.sender.user);
        }

        fn query(raw: ?*anyopaque, event: events.InlineQuery) !void {
            try record(raw, event.query_id);
        }

        fn media(raw: ?*anyopaque, event: events.Media) !void {
            try record(raw, event.id);
        }

        fn reject(_: ?*anyopaque, _: events.Media) !void {
            return error.ConnectionClosed;
        }

        fn service(raw: ?*anyopaque, event: events.Service) !void {
            try std.testing.expectEqual(78, event.peer.channel);
            try std.testing.expect(event.action == .messageActionPinMessage);
            try record(raw, event.id);
        }

        fn deleted(raw: ?*anyopaque, event: events.Delete) !void {
            try record(raw, event.channel_id orelse return error.UnexpectedAccountDeletion);
        }

        fn unexpected(_: ?*anyopaque, _: Updates) !void {
            return error.UnexpectedRawEnvelope;
        }

        fn vote(_: ?*anyopaque, _: events.Poll) !void {
            return error.UnexpectedVote;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]i32{ 0, 2, 3, 5 }) |seq| {
        var tracker = testTracker(tmp.dir);
        var capture: Capture = .{};
        try tracker.channels.load(&.{.{
            .peer = .{ .channel = .{ .id = 77, .access_hash = 55 } },
            .initial_pts = 20,
        }}, .{ .io = std.testing.io, .dir = tmp.dir }, tracker.binding);
        tracker.handlers = .{
            .context = &capture,
            .on_updates = Capture.unexpected,
            .on_callback = Capture.button,
            .on_inline_query = Capture.query,
            .on_poll = Capture.vote,
            .on_media = Capture.media,
            .on_service = Capture.service,
            .on_chat_action = Capture.activity,
            .on_delete = Capture.deleted,
        };
        const messages = try full.Vector(i32).fromSlice(&.{41}, .{});
        // Force a qts gap except in the seq-only gap case.
        const items = [_]full.Update{
            .{ .updateBotCallbackQuery = .{
                .flags = 1,
                .query_id = 9,
                .user_id = 7,
                .peer = .{ .peerUser = .{ .user_id = 7 } },
                .msg_id = 10,
                .chat_instance = 11,
                .data = "a",
            } },
            .{ .updateNewChannelMessage = .{
                .message = .{ .message = .{
                    .flags = 1 << 9,
                    .flags2 = 0,
                    .id = 41,
                    .peer_id = .{ .peerChannel = .{ .channel_id = 78 } },
                    .date = 1001,
                    .message = "caption",
                    .media = .messageMediaUnsupported,
                } },
                .pts = 21,
                .pts_count = 1,
            } },
            .{ .updateUserTyping = .{
                .flags = 0,
                .user_id = 15,
                .action = .{ .sendMessageTypingAction = .{} },
            } },
            .{ .updateMessagePollVote = .{
                .poll_id = 5,
                .peer = .{ .peerUser = .{ .user_id = 7 } },
                .options = try full.Vector([]const u8).fromSlice(&.{"b"}, .{}),
                .positions = try full.Vector(i32).fromSlice(&.{0}, .{}),
                .qts = if (seq == 5) 2 else 4,
            } },
            .{ .updateBotInlineQuery = .{
                .flags = 0,
                .query_id = 8,
                .user_id = 7,
                .query = "find",
                .offset = "",
            } },
            .{ .updateNewChannelMessage = .{
                .message = .{ .messageService = .{
                    .flags = 0,
                    .id = 42,
                    .peer_id = .{ .peerChannel = .{ .channel_id = 78 } },
                    .date = 1001,
                    .action = .messageActionPinMessage,
                } },
                .pts = 22,
                .pts_count = 1,
            } },
            .{ .updateDeleteChannelMessages = .{
                .channel_id = 77,
                .messages = messages,
                .pts = 21,
                .pts_count = 1,
            } },
            .{ .updateDeleteChannelMessages = .{
                .channel_id = 78,
                .messages = messages,
                .pts = 23,
                .pts_count = 1,
            } },
            .{ .updateDeleteMessages = .{ .messages = messages, .pts = 11, .pts_count = 1 } },
            .{ .updateChannelUserTyping = .{
                .flags = 0,
                .channel_id = 77,
                .from_id = .{ .peerUser = .{ .user_id = 16 } },
                .action = .{ .sendMessageCancelAction = .{} },
            } },
            .{ .updateInlineBotCallbackQuery = .{
                .flags = 1,
                .query_id = 6,
                .user_id = 7,
                .msg_id = .{ .inputBotInlineMessageID = .{
                    .dc_id = 2,
                    .id = 50,
                    .access_hash = 12,
                } },
                .chat_instance = 11,
                .data = "b",
            } },
        };
        var bytes: [512]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &bytes };
        const combined = seq == 5;
        const tags = zmt.api.constructor_ids;
        try writer.writeInt(u32, if (combined) tags.updatesCombined else tags.updates);
        try writer.writeVectorHeader(items.len);
        for (items) |item| try item.encode(&writer);
        try writer.writeVectorHeader(0);
        try writer.writeVectorHeader(0);
        try writer.writeInt(i32, 1001);
        if (combined) try writer.writeInt(i32, seq - 1);
        try writer.writeInt(i32, seq);
        const envelope = try Updates.decode(try writer.written(), .{});
        try Tracker.notification(&tracker, envelope);
        if (seq == initial_state.seq) {
            try std.testing.expectEqual(0, capture.count);
        } else {
            const expected = [_]i64{ 9, 41, 15, 8, 42, 78, 16, 6 };
            try std.testing.expectEqualSlices(i64, &expected, capture.ids[0..capture.count]);
            capture.count = 0;
            tracker.handlers = .{ .context = &capture, .on_chat_action = Capture.activity };
            try Tracker.notification(&tracker, envelope);
            try std.testing.expectEqualSlices(i64, &.{ 15, 16 }, capture.ids[0..capture.count]);
            capture.count = 0;
            tracker.handlers = .{ .context = &capture, .on_service = Capture.service };
            try Tracker.notification(&tracker, envelope);
            try std.testing.expectEqualSlices(i64, &.{42}, capture.ids[0..capture.count]);
            // While catch-up is pending, a media-only subscriber must still
            // receive the event and its failure must prevent transport retries.
            tracker.handlers = .{ .on_media = Capture.reject };
            try std.testing.expectError(
                error.ConnectionClosed,
                Tracker.notification(&tracker, envelope),
            );
            try std.testing.expect(tracker.failed);
        }
        try std.testing.expect(tracker.recovering and tracker.dirty);
        try std.testing.expectEqualDeep(initial_state, tracker.state.?);
        try std.testing.expect(try tracker.store.load(tracker.binding) == null);
    }
}

test "rejecting a fresh text under a repeated combined seq keeps the old checkpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var tracker = testTracker(tmp.dir);
    try tracker.store.save(tracker.binding, initial_state);
    tracker.handlers.on_text = struct {
        fn reject(_: ?*anyopaque, event: events.Text) !void {
            try std.testing.expectEqual(2, event.id);
            return error.TextRejected;
        }
    }.reject;
    var bytes: [256]u8 = undefined;
    var batch = (try liveBatch(&bytes, 2, 11, 1)).updates;
    batch.seq_start = 1;

    const value: Updates = .{ .combined = batch };
    try std.testing.expectError(error.TextRejected, Tracker.notification(&tracker, value));
    try std.testing.expect(tracker.failed);
    try std.testing.expectEqualDeep(initial_state, tracker.state.?);
    try std.testing.expectEqualDeep(initial_state, (try tracker.store.load(tracker.binding)).?);
}
