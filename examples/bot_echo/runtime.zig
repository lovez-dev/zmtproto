//! Reconnect supervisor. Checkpoints commit application effects before transport
//! ACKs. Unsupported schema and storage failures stop rather than skip progress.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const recovery = @import("recovery.zig");
const Store = @import("store.zig").Store;
const Snapshot = recovery.Snapshot;
const stop = @import("stop.zig");
const timeout = 15 * std.time.ns_per_s;

pub const Options = struct {
    echo: bool = false,
    duration: u64 = 0,
    max_replies: usize = 0,
    stop_file: ?[]const u8 = null,
    state_dir: ?[]const u8 = null,
    reconnect_after: u64 = 0,
    discard_unknown: bool = false,
};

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

    pub fn stopped(self: *const Runtime) !bool {
        if (stop.requested.load(.acquire) or self.client.loop.now() >= self.until) return true;
        if (self.options.max_replies != 0 and self.current.flow.confirmed - self.initial_confirmed >= self.options.max_replies) return true;
        if (self.options.stop_file) |path| {
            if (std.fs.cwd().access(path, .{})) |_| return true else |err| if (err != error.FileNotFound) return err;
        }
        return false;
    }

    pub fn commit(self: *Runtime) !void {
        if (self.valid_authorization) self.candidate.authorization = self.client.savedAuthorization();
        self.store.save(self.candidate) catch |err| {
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
        try self.commit();
    }

    fn rpcBytes(self: *Runtime, outcome: zmt.mtproto.rpc.Outcome) ![]const u8 {
        return switch (outcome) {
            .success => |bytes| bytes,
            .rpc_error => |failure| {
                self.client.last_rpc_error = failure.code;
                self.client.migration_dc = driver.Client.migrationTarget(failure);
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
        if (self.current.authorization) |*saved| {
            try client.openSaved(saved);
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
        self.candidate.* = self.current.*;
        try self.commit();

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
        while (!try self.stopped()) {
            if (self.options.reconnect_after != 0 and !self.forced and loop.now() - connected_at >= self.options.reconnect_after * std.time.ns_per_s) {
                self.forced = true;
                return error.ForcedReconnect;
            }
            const drain_replies = self.options.echo and self.current.flow.len != 0 and !self.current.flow.uncertain;
            if (needs_sync and sync_request == null and self.current.flow.pending == null and !drain_replies) {
                if (pages >= 1024) return error.DifferencePageLimit;
                pages += 1;
                if (self.current.updates) |state| {
                    sync_initial = false;
                    const free_slots: i32 = @intCast(self.current.flow.queue.len - self.current.flow.len);
                    sync_request = try client.request(zmt.api.update_sync.GetDifference{ .state = state, .pts_limit = @max(1, free_slots) }, loop.now() + timeout);
                } else {
                    sync_initial = true;
                    sync_request = try client.request(zmt.api.messages.GetState{}, loop.now() + timeout);
                }
                sync_dirty = false;
                needs_sync = false;
            }
            const batch = try client.next(@min(self.until, loop.now() + 100 * std.time.ns_per_ms));
            if (batch) |events| {
                for (events) |event| switch (event.message.message) {
                    .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                    .updates => |value| {
                        if (sync_request != null or needs_sync) {
                            sync_dirty = true;
                            continue;
                        }
                        self.candidate.* = self.current.*;
                        if (try self.candidate.ingest(value)) {
                            try self.commit();
                        } else {
                            self.candidate.clear();
                            needs_sync = true;
                            pages = 0;
                            std.debug.print("Update gap detected; recovering from the saved cursor.\n", .{});
                        }
                    },
                    .rpc_result => |result| {
                        const response = event.response.?;
                        if (response == .unmatched) continue;
                        const outcome = response.completed;
                        if (sync_request != null and result.request_message_id == sync_request.?) {
                            const bytes = try self.rpcBytes(outcome);
                            self.candidate.* = self.current.*;
                            var done = true;
                            if (sync_initial) {
                                const state = try zmt.api.messages.State.decode(bytes, .{});
                                try zmt.api.update_sync.validate(state);
                                self.candidate.updates = state;
                            } else {
                                const difference = try zmt.api.update_sync.Difference.decode(bytes, .{});
                                done = try self.candidate.difference(difference);
                            }
                            try self.commit();
                            sync_request = null;
                            needs_sync = !done or sync_dirty;
                            if (!needs_sync) {
                                pages = 0;
                                std.debug.print("Updates synchronized and checkpoint saved.\n", .{});
                            }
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
                            const confirmed_id = self.candidate.flow.complete(result.request_message_id, outcome) catch |err| {
                                if (outcome == .rpc_error) client.last_rpc_error = outcome.rpc_error.code;
                                try self.commit();
                                return err;
                            };
                            try self.commit();
                            // Outgoing RPC results also carry pts/seq. Persist a
                            // confirmation even when its update state has a gap.
                            const value = try zmt.api.updates.Updates.decode(outcome.success, .{});
                            self.candidate.* = self.current.*;
                            if (!try self.candidate.ingest(value)) {
                                self.candidate.* = self.current.*;
                                needs_sync = true;
                                pages = 0;
                            }
                            try self.commit();
                            std.debug.print("Reply confirmed: message {d}, total {d}.\n", .{ confirmed_id, self.current.flow.confirmed });
                        } else return error.UnexpectedReply;
                    },
                    .ping => |ping_id| {
                        const body = try zmt.mtproto.service.encode(.{ .pong = .{ .msg_id = event.message.message_id, .ping_id = ping_id } }, &client.body, .{});
                        const header = try client.rpc.?.session.allocateSend(try driver.wallTime(), false);
                        try client.sendService(header, body, loop.now() + timeout);
                    },
                    else => {},
                };
                try client.acknowledge();
            }
            try client.checkDeadlines();
            if (sync_request != null or (needs_sync and !drain_replies)) continue;
            if (self.options.echo and self.current.flow.peer == null and peer_request == null) {
                const input_users = [_]zmt.api.full.InputUser{.{ .inputUser = .{ .user_id = self.current.flow.allowed_user_id.?, .access_hash = 0 } }};
                peer_request = try client.request(zmt.api.full.UsersGetUsers{
                    .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
                }, loop.now() + timeout);
            }
            if (peer_request != null) continue;
            if (!ready and !needs_sync) {
                std.debug.print("Bot ready: mode={s}, DC {d}.\n", .{ if (self.options.echo) @as([]const u8, "echo") else "listen", client.key.?.dc });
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
                    const request_id = try client.request(query, loop.now() + timeout);
                    try self.current.flow.sent(request_id);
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
    try store.init(options.state_dir orelse return error.MissingStateDirectory, credentials);
    defer store.deinit();
    const current = try allocator.create(Snapshot);
    defer allocator.destroy(current);
    const candidate = try allocator.create(Snapshot);
    defer allocator.destroy(candidate);
    defer candidate.clear();
    const token_end = std.mem.indexOfScalar(u8, credentials.bot_token, ':') orelse return error.InvalidBotToken;
    const bot_id = try std.fmt.parseInt(i64, credentials.bot_token[0..token_end], 10);
    current.* = (try store.load(options.echo, allowed)) orelse .{ .flow = try @import("flow.zig").Flow.init(options.echo, allowed, bot_id) };
    defer current.clear();
    if (current.flow.bot_id != bot_id) return error.CheckpointIdentityMismatch;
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
    };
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
        const migration = client.migration_dc;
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
        client.close() catch |err| fatal("connection close", err);
        if (failure == null or try runtime.stopped()) break;
        const err = failure.?;
        if (err == error.Canceled and stop.requested.load(.acquire)) break;
        if (migration) |target| {
            dc = target;
            if (current.authorization) |*saved| saved.clear();
            current.authorization = null;
            try store.save(current);
        } else if (!expired and retry_after == null and !recovery.retryable(err)) return err;
        if (client.loop.now() - started >= 60 * std.time.ns_per_s) backoff.reset();
        const delay = if (retry_after) |seconds| @as(u64, seconds) * std.time.ns_per_s else backoff.next(std.crypto.random.int(u16));
        std.debug.print("Connection interrupted ({s}); retrying in {d} ms.\n", .{ @errorName(err), delay / std.time.ns_per_ms });
        const retry_at = @min(runtime.until, client.loop.now() + delay);
        while (client.loop.now() < retry_at and !try runtime.stopped()) std.time.sleep(100 * std.time.ns_per_ms);
        try client.init(client.loop, &stop.requested);
    }
    std.debug.print("Bot stopped: received {d}, ignored {d}, confirmed {d}; checkpoint retained.\n", .{ current.flow.received, current.flow.ignored, current.flow.confirmed });
}

test "commit stops on OS replacement failure without publishing the candidate" {
    const fixture = @import("store_test_fixture.zig");
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{std.crypto.random.int(u64)});
    defer allocator.free(path);
    defer std.fs.cwd().deleteTree(path) catch {};
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(path, .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" });
    defer store.deinit();
    var current: Snapshot = .{ .flow = try @import("flow.zig").Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer current.clear();
    current.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(current.flow.queue[0].text[0..5], "hello");
    current.flow.len = 1;
    try store.save(&current);
    try fixture.blockReplacement(store.dir);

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
    try fixture.expectOnlyFiles(store.dir, &.{ "checkpoint.lock", "checkpoint.saved", "checkpoint.bin" });

    try fixture.restoreCheckpoint(store.dir);
    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqualDeep(current.updates, restored.updates);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expect(!restored.flow.uncertain);
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
