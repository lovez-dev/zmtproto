//! Reconnect supervisor. Checkpoints commit application effects before transport
//! ACKs. Unsupported schema and storage failures stop rather than skip progress.

const std = @import("std");
const randomInt = @import("io.zig").randomInt;
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const recovery = @import("recovery.zig");
const Store = @import("store.zig").Store;
const Snapshot = recovery.Snapshot;
const stop = @import("stop.zig");
const timeout = 15 * std.time.ns_per_s;
const services = @import("services.zig");
const Rotation = driver.key_rotation.Manager(driver.Client);

pub const Options = struct {
    echo: bool = false,
    echo_first: bool = false,
    duration: u64 = 0,
    max_replies: usize = 0,
    stop_file: ?[]const u8 = null,
    state_dir: ?[]const u8 = null,
    reconnect_after: u64 = 0,
    discard_unknown: bool = false,
    interactive: bool = false,
    discard_actions: bool = false,
    reset_baseline: bool = false,
    pfs_seconds: u32 = 0,
    recover_from_id: ?i32 = null,
    recover_through_id: ?i32 = null,
    subscriptions: []const Subscription = &.{},
};
pub const Subscription = union(enum) {
    group: i64,
    channel: struct { id: i64, access_hash: i64 },

    pub fn validate(self: Subscription) !void {
        switch (self) {
            .group => |id| if (id <= 0) return error.InvalidGroup,
            .channel => |peer| {
                if (peer.id <= 0 or peer.access_hash == 0) return error.InvalidChannel;
            },
        }
    }

    pub fn samePeer(self: Subscription, other: Subscription) bool {
        return switch (self) {
            .group => |id| other == .group and other.group == id,
            .channel => |peer| other == .channel and other.channel.id == peer.id,
        };
    }
};

/// Stages an authoritative first state or an explicitly requested global reset.
/// Outbox, delivery uncertainty, action answers, dedup and channel cursors survive.
fn stageInitialState(candidate: *Snapshot, bytes: []const u8, reset: bool) !void {
    const state = try zmt.api.messages.State.decode(bytes, .{});
    try zmt.api.update_sync.validate(state);
    if (candidate.updates != null and !reset) return error.ExistingUpdateState;
    candidate.updates = state;
    if (reset) candidate.history.clear();
}

const Runtime = struct {
    client: *driver.Client,
    store: *Store,
    current: *Snapshot,
    candidate: *Snapshot,
    options: Options,
    until: u64,
    initial_confirmed: usize,
    forced: bool = false,
    valid_authorization: bool = false,
    persistence_failed: bool = false,
    pfs: ?Rotation = null,
    reset_requested: bool = false,

    fn deadline(self: *Runtime) !u64 {
        const now = self.client.loop.now();
        const requested = @min(self.until, now + timeout);
        if (self.pfs) |*keys| return keys.trafficDeadline(now, requested);
        return requested;
    }

    fn request(self: *Runtime, query: anytype) !u64 {
        return self.client.request(query, try self.deadline());
    }

    fn rotate(self: *Runtime, api_id: i32) !void {
        const keys = if (self.pfs) |*value| value else return;
        try keys.rotate(self.client, @min(self.until, self.client.loop.now() + timeout));
        // A newly bound connection still needs API initialization and identity verification.
        try self.client.verifyBot(api_id, self.current.flow.bot_id);
    }
    pub fn stopped(self: *const Runtime) !bool {
        if (stop.requested.load(.acquire) or self.client.loop.now() >= self.until) return true;
        if (self.options.max_replies != 0 and self.current.flow.confirmed - self.initial_confirmed >= self.options.max_replies) return true;
        if (self.options.stop_file) |path| {
            if (std.Io.Dir.cwd().access(self.client.io, path, .{})) |_| return true else |err| if (err != error.FileNotFound) return err;
        }
        return false;
    }

    pub fn commit(self: *Runtime) !void {
        if (self.valid_authorization) {
            self.candidate.authorization = if (self.pfs) |*keys|
                keys.permanentAuthorization()
            else
                self.client.savedAuthorization();
        }
        // A test run borrows the listener's authorization, never its durable outbox or cursor.
        if (!self.options.echo_first) self.store.save(self.candidate) catch |err| {
            // Publication may have happened before a later sync failed. Never
            // overwrite that checkpoint using an older in-memory cursor.
            self.persistence_failed = true;
            return err;
        };
        self.current.clear();
        self.current.* = self.candidate.*;
        self.candidate.clear();
    }

    fn preserve(self: *Runtime) !void {
        self.candidate.* = self.current.*;
        self.candidate.flow.disconnected();
        self.candidate.actions.disconnected();
        try self.commit();
    }

    fn historyBounds(self: *const Runtime) services.Bounds {
        return .{ .from_id = self.options.recover_from_id, .through_id = self.options.recover_through_id };
    }
    fn saveTransient(self: *Runtime, value: zmt.api.updates.Updates) !void {
        if (!self.options.interactive) return;
        self.candidate.* = self.current.*;
        if (try self.candidate.collectTransient(value)) {
            try self.commit();
        } else self.candidate.clear();
    }

    fn notification(context: ?*anyopaque, value: zmt.api.updates.Updates) anyerror!void {
        const self: *Runtime = @ptrCast(@alignCast(context orelse return error.MissingNotificationContext));
        try self.saveTransient(value);
    }
    fn rpcBytes(self: *Runtime, outcome: zmt.mtproto.rpc.Outcome) ![]const u8 {
        return switch (outcome) {
            .success => |bytes| bytes,
            .rpc_error => |failure| {
                self.client.last_rpc_error = failure.code;
                self.client.migration_dc = driver.Client.migrationTarget(failure);
                self.client.migration = zmt.api.dc_migration.classify(failure);
                self.client.retry_after_seconds = driver.Client.retryAfter(failure);
                if (failure.code == 401) return error.AuthorizationExpired;
                return error.ApplicationRpcError;
            },
        };
    }

    fn connected(self: *Runtime, credentials: zmt.auth.bot.Credentials, dc: i32) !void {
        const client = self.client;
        const loop = client.loop;
        self.valid_authorization = false;
        client.on_notification = notification;
        client.notification_context = self;
        if (self.pfs) |*keys| keys.clear();
        self.pfs = null;
        if (self.current.actions.blocked) return error.ActionRejected;
        if (self.current.authorization) |*saved| {
            try client.openSaved(saved);
            // The encrypted checkpoint already binds this key to the verified Bot.
            // Keep that identity available if the fresh self-query redirects the account.
            client.account_id = self.current.flow.bot_id;
            self.valid_authorization = true;
            try client.verifyBot(credentials.api_id, self.current.flow.bot_id);
            std.debug.print("Authorization restored on DC {d}; new session created.\n", .{saved.key.dc});
        } else {
            try client.open(dc);
            const bot_id = try client.authorizeBot(credentials);
            if (bot_id != self.current.flow.bot_id) return error.UnexpectedBotIdentity;
            std.debug.print("Bot authorization established on DC {d}.\n", .{dc});
        }
        self.valid_authorization = true;
        if (self.options.pfs_seconds != 0) {
            var permanent = client.savedAuthorization() orelse return error.MissingAuthorization;
            defer permanent.clear();
            self.pfs = try Rotation.init(&permanent, .{ .expires_in = self.options.pfs_seconds });
            try self.rotate(credentials.api_id);
        }
        self.candidate.* = self.current.*;
        try self.commit();

        var auxiliary: services.State = .{};
        var sync_request: ?u64 = null;
        var sync_initial = false;
        var needs_sync = true;
        var sync_dirty = false;
        var pages: usize = 0;
        var peer_request: ?u64 = null;
        var ready = false;
        var unknown_reported = false;
        const connected_at = loop.now();
        var next_ping = connected_at + 30 * std.time.ns_per_s;
        var next_channel_poll = connected_at + 30 * std.time.ns_per_s;
        while (!try self.stopped()) {
            if (self.options.reconnect_after != 0 and !self.forced and loop.now() - connected_at >= self.options.reconnect_after * std.time.ns_per_s) {
                self.forced = true;
                return error.ForcedReconnect;
            }
            var rotation_due = false;
            if (self.pfs) |*keys| {
                rotation_due = keys.needsRotation(loop.now());
                if (rotation_due and client.rpc.?.pendingCount() == 0 and
                    sync_request == null and peer_request == null and auxiliary.pending == null and
                    self.current.flow.pending == null and self.current.actions.pending_id == null)
                {
                    try self.rotate(credentials.api_id);
                    needs_sync = true;
                    pages = 0;
                    rotation_due = false;
                }
                try keys.requireActive(loop.now());
            }
            if (client.notifications_pending) {
                needs_sync = true;
                client.notifications_pending = false;
            }
            const drain_replies = self.current.flow.echo and self.current.flow.len != 0 and
                !self.current.flow.uncertain and !self.reset_requested;
            if (needs_sync and sync_request == null and auxiliary.pending == null and
                (self.reset_requested or !auxiliary.recovering(self.current)) and !rotation_due and
                self.current.flow.pending == null and self.current.actions.pending_id == null and
                !drain_replies)
            {
                if (pages >= 1024) return error.DifferencePageLimit;
                pages += 1;
                if (!self.reset_requested and self.current.updates != null) {
                    const state = self.current.updates.?;
                    sync_initial = false;
                    const free_slots: i32 = @intCast(self.current.flow.queue.len - self.current.flow.len);
                    sync_request = try self.request(zmt.api.update_sync.GetDifference{
                        .state = state,
                        .pts_limit = @max(1, free_slots),
                    });
                } else {
                    if (self.reset_requested) std.debug.print(
                        "Explicit global baseline reset requested; unavailable updates are skipped.\n",
                        .{},
                    );
                    sync_initial = true;
                    sync_request = try self.request(zmt.api.messages.GetState{});
                }
                sync_dirty = false;
                needs_sync = false;
            }
            const batch = try client.next(@min(try self.deadline(), loop.now() + 100 * std.time.ns_per_ms));
            if (batch) |events| {
                for (events) |event| switch (event.message.message) {
                    .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                    .updates => |value| {
                        if (sync_request != null or needs_sync or
                            auxiliary.recovering(self.current))
                        {
                            try self.saveTransient(value);
                            sync_dirty = true;
                            continue;
                        }
                        self.candidate.* = self.current.*;
                        if (try self.candidate.ingest(client.io, value)) {
                            try self.commit();
                        } else {
                            self.candidate.clear();
                            try self.saveTransient(value);
                            needs_sync = true;
                            pages = 0;
                            std.debug.print("Update gap detected; recovering from the saved cursor.\n", .{});
                        }
                    },
                    .rpc_result => |result| {
                        const response = event.response.?;
                        if (response == .unmatched) continue;
                        const outcome = response.completed;
                        if (outcome == .rpc_error and
                            (outcome.rpc_error.code == 401 or
                                zmt.api.dc_migration.classify(outcome.rpc_error) != null or
                                driver.Client.retryAfter(outcome.rpc_error) != null))
                        {
                            // Explicit rejection proves the send was not accepted.
                            self.candidate.* = self.current.*;
                            if (self.candidate.flow.pending == result.request_message_id) {
                                self.candidate.flow.pending = null;
                                self.candidate.flow.intent = false;
                                self.candidate.flow.uncertain = false;
                            }
                            if (self.candidate.actions.pending_id == result.request_message_id)
                                self.candidate.actions.pending_id = null;
                            try self.commit();
                            _ = try self.rpcBytes(outcome);
                            unreachable;
                        }
                        if (sync_request != null and result.request_message_id == sync_request.?) {
                            const bytes = try self.rpcBytes(outcome);
                            self.candidate.* = self.current.*;
                            var done = true;
                            if (sync_initial) {
                                try stageInitialState(self.candidate, bytes, self.reset_requested);
                            } else {
                                const difference = try zmt.api.update_sync.Difference.decode(
                                    bytes,
                                    zmt.api.messages.response_limits,
                                );
                                if (difference == .too_long) {
                                    try auxiliary.beginHistory(self.historyBounds());
                                    done = false;
                                } else {
                                    done = try self.candidate.difference(client.io, difference);
                                }
                            }
                            try self.commit();
                            if (sync_initial) {
                                if (self.reset_requested) std.debug.print(
                                    "Global baseline reset committed; saved send intents are retained.\n",
                                    .{},
                                );
                                self.reset_requested = false;
                            }
                            sync_request = null;
                            needs_sync = !done or sync_dirty;
                            if (!needs_sync) {
                                pages = 0;
                                if (self.options.echo_first) {
                                    std.debug.print("Updates synchronized in memory.\n", .{});
                                } else std.debug.print("Updates synchronized and checkpoint saved.\n", .{});
                            }
                        } else if (auxiliary.matches(result.request_message_id)) {
                            const bytes = try self.rpcBytes(outcome);
                            self.candidate.* = self.current.*;
                            const applied = try auxiliary.complete(self.candidate, client.io, result.request_message_id, bytes, self.historyBounds());
                            if (applied == .unmatched) return error.UnexpectedRecoveryReply;
                            try self.commit();
                            if (applied == .resynchronize) {
                                needs_sync = true;
                                pages = 0;
                            }
                        } else if (self.current.actions.pending_id != null and
                            result.request_message_id == self.current.actions.pending_id.?)
                        {
                            self.candidate.* = self.current.*;
                            const matched = self.candidate.actions.complete(result.request_message_id, outcome) catch |err|
                                {
                                    if (outcome == .rpc_error)
                                        client.last_rpc_error = outcome.rpc_error.code;
                                    try self.commit();
                                    return err;
                                };
                            if (!matched) return error.UnexpectedActionReply;
                            try self.commit();
                        } else if (peer_request != null and result.request_message_id == peer_request.?) {
                            const users = try zmt.api.full.UsersGetUsers.Result.decode(try self.rpcBytes(outcome), .{});
                            self.candidate.* = self.current.*;
                            var it = users.iterator();
                            while (try it.next()) |user| self.candidate.flow.learn(user);
                            if (self.candidate.flow.peer == null) return error.MissingPeer;
                            try self.commit();
                            peer_request = null;
                        } else if (self.current.flow.pending != null and result.request_message_id == self.current.flow.pending.?) {
                            self.candidate.* = self.current.*;
                            _ = self.candidate.flow.complete(
                                result.request_message_id,
                                outcome,
                            ) catch |err| {
                                if (outcome == .rpc_error) client.last_rpc_error = outcome.rpc_error.code;
                                try self.commit();
                                return err;
                            };
                            try self.commit();
                            // Outgoing RPC results also carry pts/seq. Persist a
                            // confirmation even when its update state has a gap.
                            const value = try zmt.api.updates.Updates.decode(
                                outcome.success,
                                zmt.api.messages.response_limits,
                            );
                            self.candidate.* = self.current.*;
                            if (needs_sync or auxiliary.recovering(self.current) or
                                !try self.candidate.ingest(client.io, value))
                            {
                                self.candidate.* = self.current.*;
                                _ = try self.candidate.collectTransient(value);
                                needs_sync = true;
                                pages = 0;
                            }
                            try self.commit();
                            std.debug.print("Reply confirmed. Total confirmed {d}.\n", .{
                                self.current.flow.confirmed,
                            });
                        } else return error.UnexpectedReply;
                    },
                    .ping => |ping_id| {
                        var pong: [4 + 2 * @sizeOf(i64)]u8 = undefined;
                        const body = try zmt.mtproto.service.encode(.{ .pong = .{ .msg_id = event.message.message_id, .ping_id = ping_id } }, &pong, .{});
                        const header = try client.rpc.?.session.allocateSend(try driver.wallTime(client.io), false);
                        try client.sendService(header, body, try self.deadline());
                    },
                    else => {},
                };
                try client.acknowledge();
            }
            try client.checkDeadlines();
            const drain_now = self.current.flow.echo and self.current.flow.len != 0 and
                !self.current.flow.uncertain;
            if (!rotation_due and sync_request == null and peer_request == null and
                self.current.flow.pending == null and self.current.actions.pending_id == null and
                !drain_now and (!needs_sync or auxiliary.recovering(self.current)))
            {
                _ = try auxiliary.schedule(client, self.current, try self.deadline());
            }
            if (sync_request != null or auxiliary.pending != null or rotation_due or
                (needs_sync and !drain_now) or
                (auxiliary.recovering(self.current) and !drain_now)) continue;
            if (loop.now() >= next_channel_poll and !needs_sync and !drain_now) {
                self.candidate.* = self.current.*;
                self.candidate.channels.subscribe();
                try self.commit();
                next_channel_poll = loop.now() + 30 * std.time.ns_per_s;
            }
            if (self.current.flow.echo and self.current.flow.peer == null and
                self.current.flow.len != 0 and self.current.flow.queue[0].target.kind == .private and
                peer_request == null)
            {
                const input_users = [_]zmt.api.full.InputUser{.{ .inputUser = .{ .user_id = self.current.flow.allowed_user_id.?, .access_hash = 0 } }};
                peer_request = try self.request(zmt.api.full.UsersGetUsers{
                    .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
                });
            }
            if (peer_request != null) continue;
            if (!ready and !needs_sync) {
                std.debug.print("Bot ready: mode={s}, DC {d}.\n", .{
                    if (self.options.echo_first) "echo-first" else if (self.options.echo) "echo" else "listen",
                    client.key.?.dc,
                });
                ready = true;
            }
            if (self.current.flow.uncertain) {
                if (!unknown_reported) std.debug.print("A saved reply has an unknown outcome; automatic sending is paused.\n", .{});
                unknown_reported = true;
            } else if (!try self.stopped()) {
                if (try self.current.flow.next()) |_| {
                    self.candidate.* = self.current.*;
                    try self.candidate.flow.prepare();
                    try self.commit();
                    const query = (try self.current.flow.next()).?;
                    const request_id = try self.request(query);
                    try self.current.flow.sent(request_id);
                }
            }
            if (self.options.interactive and !needs_sync and
                !auxiliary.recovering(self.current) and self.current.flow.pending == null)
            {
                if (self.current.actions.pending()) |query| {
                    // The durable encoding reserves an attempt before any bytes leave.
                    self.candidate.* = self.current.*;
                    try self.commit();
                    const id = self.request(query) catch |err| {
                        try self.current.actions.submissionFailed();
                        return err;
                    };
                    try self.current.actions.sent(id);
                }
            }
            if (loop.now() >= next_ping) {
                try client.heartbeat();
                next_ping = loop.now() + 30 * std.time.ns_per_s;
            }
        }
    }
};

pub fn run(client: *driver.Client, credentials: zmt.auth.bot.Credentials, initial_dc: i32, allowed: ?i64, options: Options) !void {
    return runWithSession(client, credentials, initial_dc, allowed, options, Runtime.connected);
}

/// Internal lifecycle seam for the offline process fixture. The production entry
/// always uses connected; loading, preservation, close and retry stay shared.
pub fn runWithSession(client: *driver.Client, credentials: zmt.auth.bot.Credentials, initial_dc: i32, allowed: ?i64, options: Options, comptime session: anytype) !void {
    const allocator = std.heap.page_allocator;
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(client.io, options.state_dir orelse return error.MissingStateDirectory, credentials);
    defer store.deinit();
    const current = try allocator.create(Snapshot);
    defer allocator.destroy(current);
    const candidate = try allocator.create(Snapshot);
    defer allocator.destroy(candidate);
    defer candidate.clear();
    const token_end = std.mem.indexOfScalar(u8, credentials.bot_token, ':') orelse return error.InvalidBotToken;
    const bot_id = try std.fmt.parseInt(i64, credentials.bot_token[0..token_end], 10);
    current.* = (try store.load(options.echo, allowed)) orelse .{
        .flow = try @import("flow.zig").Flow.init(options.echo, allowed, bot_id),
    };
    defer current.clear();
    if (current.flow.bot_id != bot_id) return error.CheckpointIdentityMismatch;
    if (options.echo_first) {
        // Always start at a fresh updates.getState baseline, even with a saved login.
        current.* = .{
            .authorization = current.authorization,
            .flow = try @import("flow.zig").Flow.initFirst(bot_id),
        };
    }
    if ((options.recover_from_id == null) != (options.recover_through_id == null) or
        (options.reset_baseline and options.recover_from_id != null))
        return error.InvalidHistoryBounds;
    if (options.interactive and allowed == null) return error.MissingAllowedUser;
    if (options.pfs_seconds != 0 and
        (options.pfs_seconds < 60 or options.pfs_seconds > 86400))
        return error.InvalidLifetime;
    if (options.discard_actions) {
        current.actions.clear();
        try store.save(current);
    }
    if (!options.interactive and current.actions.len != 0)
        return error.PendingActionsRequireInteractive;
    if (current.actions.blocked) return error.ActionRejected;
    current.actions_enabled = options.interactive;
    var groups: [16]i64 = undefined;
    var channels: [16]@import("flow.zig").Channel = undefined;
    var group_count: usize = 0;
    var channel_count: usize = 0;
    for (options.subscriptions) |subscription| {
        try subscription.validate();
        switch (subscription) {
            .group => |id| {
                if (group_count == groups.len) return error.TooManySubscriptions;
                groups[group_count] = id;
                group_count += 1;
            },
            .channel => |peer| {
                if (channel_count == channels.len) return error.TooManySubscriptions;
                channels[channel_count] = .{ .id = peer.id, .access_hash = peer.access_hash };
                channel_count += 1;
            },
        }
    }
    try current.configurePeers(.{ .groups = groups[0..group_count], .channels = channels[0..channel_count] });
    if (current.history.active and options.recover_from_id != null and
        (current.history.bounds.from_id != options.recover_from_id.? or
            current.history.bounds.through_id != options.recover_through_id))
        return error.HistoryBoundsMismatch;
    if (options.discard_unknown) {
        try current.flow.discardUnknown();
        try store.save(current);
        std.debug.print("Unknown reply discarded by explicit operator request.\n", .{});
    }
    if (current.flow.rejected != null) return error.SavedReplyRejected;
    var runtime: Runtime = .{
        .client = client,
        .store = store,
        .current = current,
        .candidate = candidate,
        .options = options,
        .until = if (options.duration == 0) std.math.maxInt(u64) else client.loop.now() + options.duration * std.time.ns_per_s,
        .initial_confirmed = current.flow.confirmed,
        .reset_requested = options.reset_baseline,
    };
    const previous_handler = client.on_notification;
    const previous_context = client.notification_context;
    defer {
        client.on_notification = previous_handler;
        client.notification_context = previous_context;
    }
    defer if (runtime.pfs) |*keys| keys.clear();
    var dc = if (current.authorization) |saved| saved.key.dc else initial_dc;
    var backoff: recovery.Backoff = .{};
    while (!try runtime.stopped()) {
        const started = client.loop.now();
        var failure: ?anyerror = null;
        session(&runtime, credentials, dc) catch |err| {
            failure = err;
        };
        if (runtime.persistence_failed) {
            std.debug.print("Checkpoint save failed ({s}); the process will not reconnect. Publication may have completed before a later sync error, so preserve and inspect the state directory before restarting.\n", .{@errorName(failure orelse error.CheckpointSaveFailed)});
            client.close() catch |err| fatal("connection close", err);
            return failure orelse error.CheckpointSaveFailed;
        }
        if (client.last_rpc_error) |code| std.debug.print("Bot RPC error: code {d}\n", .{code});
        var migration = client.migration_dc;
        const retry_after = client.retry_after_seconds;
        const expired = failure != null and failure.? == error.AuthorizationExpired;
        if (expired) {
            runtime.valid_authorization = false;
            current.authorization = null;
        }
        // Complete all accepted I/O before resetting this client. No snapshot
        // or buffer is released on a close failure.
        runtime.preserve() catch |err| {
            client.close() catch |close_err| fatal("connection close", close_err);
            return err;
        };
        if (migration) |target| {
            // Notification checkpoints during export/import must retain the
            // verified source key until the target identity has been validated.
            runtime.valid_authorization = false;
            if (current.authorization != null) {
                const redirect = client.migration orelse return error.UnexpectedMigration;
                if (redirect.reason != .user) return error.UnexpectedMigration;
                if (client.is_temporary) {
                    try client.close();
                    try client.reinitialize();
                    try client.openSaved(&current.authorization.?);
                    client.account_id = current.flow.bot_id;
                }
                client.migrateAuthorization(target, credentials.api_id, @min(runtime.until, client.loop.now() + 3 * timeout)) catch |err|
                    {
                        failure = err;
                        migration = null;
                    };
                if (migration != null) {
                    // Keep the source checkpoint until a verified import succeeds.
                    current.authorization.?.clear();
                    current.authorization = client.savedAuthorization() orelse
                        return error.MissingAuthorization;
                    if (!options.echo_first) try store.save(current);
                }
            }
        }
        if (runtime.pfs) |*keys| keys.clear();
        runtime.pfs = null;
        client.close() catch |err| fatal("connection close", err);
        if (failure == null or try runtime.stopped()) break;
        const err = failure.?;
        if (err == error.Canceled and stop.requested.load(.acquire)) break;
        if (migration) |target| {
            dc = target;
            // A verified USER_MIGRATE retains its imported permanent key.
            // Login migration has no authorization to transfer.
            if (!options.echo_first) try store.save(current);
        } else if (!expired and retry_after == null and !recovery.retryable(err)) return err;
        if (client.loop.now() - started >= 60 * std.time.ns_per_s) backoff.reset();
        const delay = if (retry_after) |seconds| @as(u64, seconds) * std.time.ns_per_s else backoff.next(try randomInt(u16, client.io));
        std.debug.print("Connection interrupted ({s}); retrying in {d} ms.\n", .{ @errorName(err), delay / std.time.ns_per_ms });
        const retry_at = @min(runtime.until, client.loop.now() + delay);
        while (client.loop.now() < retry_at and !try runtime.stopped()) try client.io.sleep(.fromMilliseconds(100), .awake);
        try client.init(client.io, client.loop, &stop.requested);
    }
    if (options.echo_first) {
        std.debug.print("One-shot echo stopped: received {d}, confirmed {d}.\n", .{
            current.flow.received, current.flow.confirmed,
        });
        if (current.flow.uncertain) return error.SendOutcomeUnknown;
        return;
    }
    std.debug.print("Bot stopped: received {d}, ignored {d}, confirmed {d}; checkpoint retained.\n", .{ current.flow.received, current.flow.ignored, current.flow.confirmed });
}

test "commit stops on OS replacement failure without publishing the candidate" {
    const fixture = @import("store_test_fixture.zig");
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{try randomInt(u64, std.testing.io)});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(std.testing.io, path, .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" });
    defer store.deinit();
    var current: Snapshot = .{ .flow = try @import("flow.zig").Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    current.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(current.flow.queue[0].text[0..5], "hello");
    current.flow.len = 1;
    try store.save(&current);
    try fixture.blockReplacement(std.testing.io, store.dir);

    var candidate = current;
    defer candidate.clear();
    try candidate.flow.prepare();
    candidate.updates.?.pts = 11;
    // With no valid authorization, commit needs neither a client nor a network loop.
    var runtime: Runtime = .{
        .client = undefined,
        .store = store,
        .current = &current,
        .candidate = &candidate,
        .options = .{},
        .until = 0,
        .initial_confirmed = 0,
    };
    if (runtime.commit()) |_| return error.ExpectedReplacementFailure else |err| try fixture.expectReplacementError(err);
    try std.testing.expect(runtime.persistence_failed);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), current.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
    try std.testing.expectEqual(@as(i64, 77), current.flow.queue[0].random_id);
    try std.testing.expect(!current.flow.intent and !current.flow.uncertain and current.flow.pending == null);
    try std.testing.expect(candidate.flow.intent);
    try std.testing.expectEqual(@as(i32, 11), candidate.updates.?.pts);
    try fixture.expectOnlyFiles(std.testing.io, store.dir, &.{ "checkpoint.lock", "checkpoint.saved", "checkpoint.bin" });

    try fixture.restoreCheckpoint(std.testing.io, store.dir);
    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqualDeep(current.updates, restored.updates);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expect(!restored.flow.uncertain);
}

fn testBaselineBytes(output: []u8, state: zmt.api.messages.State) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, 0xa56c2a3e);
    for ([_]i32{ state.pts, state.qts, state.date, state.seq, state.unread_count }) |value|
        try writer.writeInt(i32, value);
    return writer.written();
}

test "runtime baseline reset preserves unknown sends and channel cursors" {
    const old: zmt.api.messages.State = .{
        .pts = 10,
        .qts = 2,
        .date = 1000,
        .seq = 2,
        .unread_count = 0,
    };
    var snapshot: Snapshot = .{
        .flow = try @import("flow.zig").Flow.init(true, 100, 200),
        .updates = old,
    };
    defer snapshot.clear();
    snapshot.flow.queue[0] = .{
        .message_id = 42,
        .user_id = 100,
        .random_id = 77,
        .len = 5,
    };
    @memcpy(snapshot.flow.queue[0].text[0..5], "hello");
    snapshot.flow.len = 1;
    snapshot.flow.intent = true;
    snapshot.flow.uncertain = true;
    try snapshot.channels.watch(7, 99);
    try snapshot.history.begin(old, old, .{ .from_id = 7, .through_id = 9 });
    const fresh: zmt.api.messages.State = .{
        .pts = 20,
        .qts = 5,
        .date = 1001,
        .seq = 3,
        .unread_count = 0,
    };
    var output: [24]u8 = undefined;
    try stageInitialState(&snapshot, try testBaselineBytes(&output, fresh), true);
    try std.testing.expectEqualDeep(fresh, snapshot.updates.?);
    try std.testing.expect(!snapshot.history.active);
    try std.testing.expectEqual(@as(usize, 1), snapshot.flow.len);
    try std.testing.expectEqual(@as(i64, 77), snapshot.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("hello", snapshot.flow.queue[0].text[0..5]);
    try std.testing.expect(snapshot.flow.intent and snapshot.flow.uncertain);
    try std.testing.expectEqual(@as(i32, 1), snapshot.channels.get(7).?.pts);
    try std.testing.expectEqual(@as(i64, 99), snapshot.channels.get(7).?.access_hash);
}

test "runtime baseline requires reset permission and validates before mutation" {
    const state: zmt.api.messages.State = .{
        .pts = 10,
        .qts = 2,
        .date = 1000,
        .seq = 2,
        .unread_count = 0,
    };
    var snapshot: Snapshot = .{
        .flow = try @import("flow.zig").Flow.init(false, 100, 200),
    };
    defer snapshot.clear();
    var output: [24]u8 = undefined;
    try stageInitialState(&snapshot, try testBaselineBytes(&output, state), false);
    try std.testing.expectEqualDeep(state, snapshot.updates.?);
    try snapshot.history.begin(state, state, .{ .from_id = 7, .through_id = 9 });
    try std.testing.expectError(error.ExistingUpdateState, stageInitialState(&snapshot, try testBaselineBytes(&output, state), false));
    var invalid = state;
    invalid.qts = -1;
    try std.testing.expectError(error.InvalidUpdateState, stageInitialState(&snapshot, try testBaselineBytes(&output, invalid), true));
    try std.testing.expectEqualDeep(state, snapshot.updates.?);
    try std.testing.expect(snapshot.history.active);
    if (stageInitialState(&snapshot, output[0..23], true)) |_|
        return error.ExpectedTruncatedBaseline
    else |_| {}
    try std.testing.expectEqualDeep(state, snapshot.updates.?);
    try std.testing.expect(snapshot.history.active);
}

test "echo-first commits only in memory and preserves the listener checkpoint" {
    var candidate: Snapshot = .{
        .flow = try @import("flow.zig").Flow.initFirst(200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer candidate.clear();
    try candidate.flow.ingest(std.testing.io, .{ .short_message = .{
        .out = false,
        .mentioned = false,
        .media_unread = false,
        .silent = false,
        .id = 42,
        .user_id = 100,
        .message = "hello",
        .pts = 11,
        .pts_count = 1,
        .date = 1001,
        .fwd_from = null,
        .via_bot_id = null,
        .reply_to = null,
        .entities = null,
        .ttl_period = null,
    } });

    var current: Snapshot = .{ .flow = try @import("flow.zig").Flow.initFirst(200) };
    defer current.clear();
    var runtime: Runtime = .{
        .client = undefined,
        .store = undefined,
        .current = &current,
        .candidate = &candidate,
        .options = .{ .echo_first = true },
        .until = 0,
        .initial_confirmed = 0,
    };
    try runtime.commit();
    try std.testing.expectEqual(@as(?i64, 100), current.flow.allowed_user_id);
    try std.testing.expectEqual(@as(usize, 1), current.flow.len);
    try std.testing.expectEqual(@as(i32, 10), current.updates.?.pts);
    try current.flow.sent(12);
    try runtime.preserve();
    try std.testing.expect(current.flow.uncertain);
    try std.testing.expectError(error.SendOutcomeUnknown, current.flow.next());
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
