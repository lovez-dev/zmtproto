//! Single-connection driver. The caller owns the loop and keeps this instance at
//! a stable address until close returns. Sends serialize; one receive may overlap.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const tcp = @import("../transport/mox_tcp.zig");
const proxy = @import("proxy.zig");
const invites = @import("invites.zig");
const RestoreQueries = @import("events.zig").RestoreQueries;
const RpcError = zmt.mtproto.rpc.RpcError;

pub const RpcFailure = @import("rpc_failure.zig").RpcFailure;

/// A join can require approval or a separate web flow. The SDK never opens a
/// WebView. Only a confirmed join delivers nested updates to the application.
pub const JoinOutcome = union(enum) {
    joined,
    requested,
    web_view: struct { bot_id: i64, query_id: i64 },
};

pub const Connection = tcp.Connection;
pub const Kind = tcp.Kind;
pub const Error = tcp.Error;
/// Four fixed file buffers plus bounded session/event state. Allocate the default
/// client in final heap storage; ClientWithLimits keeps smaller control/test uses
/// explicit. The slack covers TL, MTProto, padding and transport envelopes.
pub const file_frame_bytes = 1024 * 1024 + 16 * 1024;
pub const Client = ClientWithLimits(mox.DefaultLoop, file_frame_bytes, file_frame_bytes);
const ConnectionRole = enum { control, media, cdn };
const operation_timeout = 15 * std.time.ns_per_s;
const poll_interval = 100 * std.time.ns_per_ms;

/// Applies to the control connection and every auxiliary DC connection.
pub const Network = struct {
    tunnel: ?proxy.Config = null,
    prefer_ipv6: bool = false,

    pub fn validate(self: Network) !void {
        if (self.tunnel) |config| try config.validate();
    }

    fn bootstrap(self: Network, dc: i32) !mox.types.Address {
        if (dc < 1 or dc > 5) return error.InvalidDc;
        const index: usize = @intCast(dc - 1);
        if (self.prefer_ipv6) {
            const hosts = [_][]const u8{
                "2001:b28:f23d:f001::a",
                "2001:67c:4e8:f002::a",
                "2001:b28:f23d:f003::a",
                "2001:67c:4e8:f004::a",
                "2001:b28:f23f:f005::a",
            };
            const ip = try std.Io.net.IpAddress.parse(hosts[index], 443);
            return .ipv6(ip.ip6.bytes, 443, 0);
        }
        const hosts = [_][4]u8{
            .{ 149, 154, 175, 53 },
            .{ 149, 154, 167, 51 },
            .{ 149, 154, 175, 100 },
            .{ 149, 154, 167, 91 },
            .{ 91, 108, 56, 130 },
        };
        return .ipv4(hosts[index], 443);
    }
};

/// Operations that can fail during a follow window or its identity check.
pub const FollowStage = enum {
    connect,
    proxy,
    transport_marker,
    identity,
    baseline,
    difference,
    channel_difference,
    receive,
    ack,
    heartbeat,
    salt_request,
};

/// Outer frame type only. Never retain the rejected payload, salt or identifiers.
pub const SaltFrame = enum {
    pong,
    updates,
    container,
    rpc_result,
    other,

    fn classify(body: []const u8) SaltFrame {
        const tag = std.mem.readInt(u32, body[0..4], .little);
        if (zmt.api.updates.Updates.isConstructor(tag)) return .updates;
        const service = zmt.mtproto.service.Constructor;
        return switch (tag) {
            @backingInt(service.pong) => .pong,
            @backingInt(service.msg_container) => .container,
            @backingInt(service.rpc_result) => .rpc_result,
            else => .other,
        };
    }
};

fn randomInt(comptime T: type, io: std.Io) std.Io.RandomSecureError!T {
    const bits = @typeInfo(T).int.bits;
    const byte_count = @divCeil(bits, 8);
    var bytes: [byte_count]u8 = undefined;
    try io.randomSecure(&bytes);
    const value = std.mem.readInt(@Int(.unsigned, byte_count * 8), &bytes, .little);
    const truncated: @Int(.unsigned, bits) = @truncate(value);
    return @bitCast(truncated);
}

test "network bootstrap covers both families for all production DCs" {
    const ipv6 = Network{ .prefer_ipv6 = true };
    const default = Network{};
    for (1..6) |index| {
        const dc: i32 = @intCast(index);
        try std.testing.expectEqual(.ipv4, (try default.bootstrap(dc)).family);
        const address = try ipv6.bootstrap(dc);
        try std.testing.expectEqual(.ipv6, address.family);
        try std.testing.expectEqual(443, address.port);
        try std.testing.expectEqual(index, address.bytes[7]);
    }
    try std.testing.expectError(error.InvalidDc, ipv6.bootstrap(6));
    try std.testing.expectError(error.InvalidDc, default.bootstrap(0));
}

test "RPC failure snapshots survive a Bot verification timeout and a failed login attempt" {
    const SmallClient = ClientWithLimits(mox.DefaultLoop, 4096, 8192);
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer loop.deinit() catch @panic("loop cleanup failed");
    var client: SmallClient = undefined;
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("client cleanup failed");

    const redirect: RpcError = .{ .code = 303, .message = "USER_MIGRATE_3" };
    client.captureRpcFailure(redirect);
    const saved = client.lastRpcFailure().?;
    try std.testing.expectEqual(SmallClient.migrationTarget(redirect), client.migration_dc);

    try std.testing.expectError(error.RpcTimeout, client.verifyBotUntil(1, 2, client.now()));
    try std.testing.expect(client.lastRpcFailure() == null);
    try std.testing.expect(client.migration_dc == null and client.migration == null);
    try std.testing.expectEqual(0, client.rpc_error_text_len);
    try std.testing.expect(std.mem.allEqual(u8, &client.rpc_error_text, 0));
    try std.testing.expectEqual(.migration, saved.kind);
    try std.testing.expectEqual(3, saved.migration.?.dc);

    const wait: RpcError = .{ .code = 420, .message = "FLOOD_WAIT_10" };
    client.captureRpcFailure(wait);
    try std.testing.expectEqual(SmallClient.retryAfter(wait), client.retry_after_seconds);
    const credentials: zmt.auth.bot.Credentials = .{
        .api_id = 1,
        .api_hash = "fake",
        .bot_token = "test",
    };
    try std.testing.expectError(error.ConnectionNotReady, client.authorizeBot(credentials));
    try std.testing.expect(client.lastRpcFailure() == null);
    try std.testing.expect(client.retry_after_seconds == null);
    try std.testing.expect(std.mem.allEqual(u8, &client.rpc_error_text, 0));

    // Validate against the complete server response before truncating the
    // compatibility buffer. Its first 128 bytes alone describe a valid wait.
    const prefix = "FLOOD_WAIT_";
    var message: [129]u8 = @splat('0');
    @memcpy(message[0..prefix.len], prefix);
    @memcpy(message[127..], "9s");
    client.captureRpcFailure(.{ .code = 420, .message = &message });
    try std.testing.expectEqual(128, client.rpc_error_text_len);
    try std.testing.expect(client.lastRpcFailure().?.retry_after_seconds == null);
    try std.testing.expectError(error.ConnectionNotReady, client.pollUpdates(client.now()));
    try std.testing.expect(client.lastRpcFailure() == null);
}

const CloseLoop = struct {
    const handle: mox.types.Handle = .{ .index = 0, .generation = 1 };

    submit_error: ?mox.Error = null,
    status: mox.types.Status = .ok,
    trailing: []const mox.types.Completion = &.{},
    state: enum { open, queued, released } = .open,

    ticks: u64 = 0,

    fn now(self: *const CloseLoop) u64 {
        return self.ticks;
    }

    fn close(self: *CloseLoop, target: mox.types.Handle, mode: mox.types.CloseMode, _: usize) !void {
        try std.testing.expectEqual(handle, target);
        try std.testing.expectEqual(.cancel, mode);
        try std.testing.expectEqual(.open, self.state);
        if (self.submit_error) |err| {
            if (err == error.NativeFailure) self.state = .queued;
            return err;
        }
        self.state = .queued;
    }

    fn poll(self: *CloseLoop, out: []mox.types.Completion, _: mox.types.Wait) !usize {
        try std.testing.expectEqual(.queued, self.state);
        out[0] = .{ .id = null, .handle = handle, .kind = .close, .status = self.status };
        self.state = .released;
        @memcpy(out[1..][0..self.trailing.len], self.trailing);
        return 1 + self.trailing.len;
    }
};

test "bot salt retry retires an expired identity check without losing other waits" {
    const SmallClient = ClientWithLimits(CloseLoop, 4096, 8192);
    var loop: CloseLoop = .{};
    var client: SmallClient = undefined;
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("client cleanup failed");
    const wall: zmt.mtproto.client_session.Time = .{ .unix_seconds = 1000, .nanoseconds = 0 };
    client.rpc = try SmallClient.Rpc.init(1, 2, 1000, wall);
    const rpc = &client.rpc.?;
    const first = try rpc.allocateRequest(wall, 0, 5);
    const other = try rpc.allocateRequest(wall, 0, 10);
    loop.ticks = 5;
    try std.testing.expectError(error.RpcTimeout, client.finishRejectedCheck(first.message_id.value, 5));
    try std.testing.expectEqual(1, rpc.pendingCount());
    try client.finishRejectedCheck(other.message_id.value, 10);
    try std.testing.expectEqual(0, rpc.pendingCount());
}

test "client close polls a queued native retry but propagates admission errors" {
    var loop: CloseLoop = .{ .submit_error = error.WrongThread };
    var client: ClientWithLimits(CloseLoop, 4096, 8192) = undefined;
    try client.init(std.testing.io, &loop, null);
    client.handle = CloseLoop.handle;

    try std.testing.expectError(error.WrongThread, client.close());
    try std.testing.expectEqual(.open, loop.state);
    try std.testing.expectEqual(CloseLoop.handle, client.handle.?);

    loop.submit_error = error.NativeFailure;
    try client.close();
    try std.testing.expectEqual(.released, loop.state);
    try std.testing.expect(client.handle == null);
}

test "client close drains cancellations after a failed close in the same batch" {
    const read_id: mox.types.OpId = .{ .index = 1, .generation = 1 };
    const send_id: mox.types.OpId = .{ .index = 2, .generation = 1 };
    var loop: CloseLoop = .{
        .status = .failed,
        .trailing = &.{
            .{ .id = read_id, .handle = CloseLoop.handle, .kind = .recv, .status = .canceled },
            .{ .id = send_id, .handle = CloseLoop.handle, .kind = .send, .status = .canceled },
        },
    };
    var client: ClientWithLimits(CloseLoop, 4096, 8192) = undefined;
    try client.init(std.testing.io, &loop, null);
    client.handle = CloseLoop.handle;
    _ = try client.stream.writable();
    client.read_id = read_id;
    client.pending = .{ .id = send_id, .kind = .send, .bytes = 1 };
    client.tx[0] = 42;

    try std.testing.expectError(error.CloseFailed, client.close());
    try std.testing.expectEqual(.released, loop.state);
    try std.testing.expect(client.read_id == null and client.pending == null);
    try std.testing.expectEqual(42, client.tx[0]);

    try client.close();
    try std.testing.expect(client.handle == null);
    try std.testing.expectEqual(0, client.tx[0]);
}

test "client wait reports the same timeout before and after Mox delivers completion" {
    const SmallClient = ClientWithLimits(mox.DefaultLoop, 4096, 8192);
    for ([_]bool{ false, true }) |deadline_first| {
        var loop: mox.DefaultLoop = undefined;
        try loop.init(mox.mem.PageAllocator.allocator(), .{
            .operations = 16,
            .resources = 4,
            .events = 16,
            .inbox = 16,
            .file_threads = 0,
        });
        defer loop.deinit() catch @panic("loop cleanup failed");
        var client: SmallClient = undefined;
        try client.init(std.testing.io, &loop, null);
        errdefer client.close() catch @panic("client cleanup failed");

        // Mox expires queued requests before native submission. Only the driver's
        // wait deadline varies, so neither ordering depends on network timing.
        const target = mox.types.Address.ipv4(.{ 127, 0, 0, 1 }, 1);
        client.handle = try loop.openTcp(target.family);
        const expired = loop.now();
        const id = try loop.connect(client.handle.?, target, .{ .deadline = expired });
        client.pending = .{ .id = id, .kind = .connect, .bytes = 0 };
        const until = if (deadline_first) expired else expired + operation_timeout;

        try std.testing.expectError(error.OperationTimeout, client.wait(until));
        try std.testing.expectEqual(deadline_first, client.pending != null);
        try std.testing.expect(client.terminal == null);
        if (deadline_first) {
            try std.testing.expectError(error.ConnectionNotReady, client.requireTx());
            try loop.pump(.none);
            try std.testing.expectEqual(1, loop.stats().completions_queued);
        }

        try client.close();
        try std.testing.expect(client.pending == null and client.terminal == null);
        try std.testing.expect(client.handle == null);
        const stats = loop.stats();
        try std.testing.expectEqual(1, stats.timed_out);
        try std.testing.expectEqual(0, stats.active_operations);
        try std.testing.expectEqual(0, stats.active_resources);
        try std.testing.expectEqual(0, stats.completions_queued);
        try std.testing.expectEqual(0, stats.timers_active);
    }
}

test "client wait preserves non-timeout results delivered at the deadline" {
    var loop: CloseLoop = .{};
    var client: ClientWithLimits(CloseLoop, 4096, 8192) = undefined;
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("client cleanup failed");

    for ([_]mox.types.Status{ .ok, .failed, .canceled, .eof }) |status| {
        client.terminal = .{
            .id = .{ .index = 1, .generation = 1 },
            .handle = CloseLoop.handle,
            .kind = .recv,
            .status = status,
            .bytes = 1,
        };
        if (status == .ok) {
            try std.testing.expectEqual(1, try client.waitCompletion(loop.now()));
        } else {
            try std.testing.expectError(error.OperationFailed, client.waitCompletion(loop.now()));
        }
        try std.testing.expect(client.terminal == null);
    }
}

pub fn wallTime(io: std.Io) !zmt.mtproto.message_id.Time {
    const nanos = std.Io.Clock.real.now(io).nanoseconds;
    if (nanos < 0 or @divTrunc(nanos, std.time.ns_per_s) > std.math.maxInt(u32)) return error.ClockOutOfRange;
    return .{ .unix_seconds = @intCast(@divTrunc(nanos, std.time.ns_per_s)), .nanoseconds = @intCast(@mod(nanos, std.time.ns_per_s)) };
}

pub fn ClientWithLimits(comptime Loop: type, comptime frame_bytes: usize, comptime expansion_bytes: usize) type {
    return struct {
        const Self = @This();
        const request_capacity = 16;
        pub const Rpc = zmt.mtproto.rpc_session.State(256, 64, 128, request_capacity);
        pub const Role = ConnectionRole;
        io: std.Io,
        loop: *Loop,
        stop: ?*const std.atomic.Value(bool),
        handle: ?mox.types.Handle = null,
        pending: ?struct { id: mox.types.OpId, kind: mox.types.Kind, bytes: usize } = null,
        terminal: ?mox.types.Completion = null,
        read_id: ?mox.types.OpId = null,
        read_status: ?mox.types.Status = null,
        close_seen: bool = false,
        closing: bool = false,
        broken: bool = false,
        stream: zmt.transport.receive.Stream,
        key: ?zmt.auth.handshake.AuthKey = null,
        rpc: ?Rpc = null,
        handshake: zmt.auth.handshake.Handshake = .{},
        rx: [frame_bytes + 4]u8 = undefined,
        tx: [frame_bytes + 4]u8 = undefined,
        plaintext: [frame_bytes]u8 = undefined,
        expanded: [expansion_bytes]u8 = undefined,
        scratch: [128]zmt.mtproto.client_session.Event = undefined,
        events: [128]zmt.mtproto.rpc_session.Event = undefined,
        ping: ?struct { message_id: u64, ping_id: u64, deadline: u64 } = null,
        salt_mismatch: ?SaltFrame = null,
        salt_deadline: ?u64 = null,
        salt_refresh_after: u64 = 0,
        salt_schedules: u32 = 0,
        pongs: u32 = 0,
        follow_heartbeat_at: ?u64 = null,
        failed_stage: ?FollowStage = null,
        last_rpc_error: ?i32 = null,
        migration_dc: ?i32 = null,
        retry_after_seconds: ?u32 = null,
        role: Role = .control,
        media_only: bool = false,
        endpoint: ?mox.types.Address = null,
        network: Network = .{},
        /// Additional cancellation source for a router borrowing this client.
        call_stop: ?*const std.atomic.Value(bool) = null,
        /// Optional authenticated CDN keys. Keep this slice alive through open.
        trusted_keys: ?[]const zmt.crypto.rsa.PublicKey = null,
        open_deadline: ?u64 = null,
        is_temporary: bool = false,
        /// Conservative monotonic expiry, measured before the temporary handshake.
        temporary_deadline: ?u64 = null,
        /// Sticky until the owner completes its own difference/resync operation.
        notifications_pending: bool = false,
        /// Synchronous call/identity notifications borrow receive storage only until
        /// the handler returns. Copy retained fields and never reenter receive or
        /// reset this client. A handler failure requires closing the connection.
        on_notification: ?*const fn (?*anyopaque, zmt.api.updates.Updates) anyerror!void = null,
        notification_context: ?*anyopaque = null,
        notification_active: bool = false,
        migration: ?zmt.api.dc_migration.Migration = null,
        rpc_error_text: [128]u8 = @splat(0),
        rpc_error_text_len: usize = 0,
        account_id: ?i64 = null,

        pub fn now(self: *const Self) u64 {
            return self.loop.now();
        }

        /// Copy the last synchronous RPC rejection before the next call or close.
        /// Local failures do not carry server diagnostics.
        pub fn lastRpcFailure(self: *const Self) ?RpcFailure {
            const code = self.last_rpc_error orelse return null;
            return RpcFailure.fromFields(code, self.retry_after_seconds, self.migration);
        }

        /// Forget a previous rejection before validating a new high-level request.
        pub fn clearRpcFailure(self: *Self) void {
            self.last_rpc_error = null;
            self.migration_dc = null;
            self.migration = null;
            self.retry_after_seconds = null;
            self.rpc_error_text_len = 0;
            std.crypto.secureZero(u8, &self.rpc_error_text);
        }

        fn captureRpcFailure(self: *Self, failure: RpcError) void {
            const details = RpcFailure.classify(failure);
            self.last_rpc_error = details.code;
            self.migration = details.migration;
            self.migration_dc = if (details.migration) |value| value.dc else null;
            self.retry_after_seconds = details.retry_after_seconds;

            // Login and file transfer still match specific names on the same client.
            const length = @min(failure.message.len, self.rpc_error_text.len);
            @memcpy(self.rpc_error_text[0..length], failure.message[0..length]);
            self.rpc_error_text_len = length;
        }

        fn requireActiveKey(self: *const Self) !void {
            if (self.is_temporary) {
                const expires = self.temporary_deadline orelse return error.TemporaryKeyExpired;
                if (self.now() >= expires) return error.TemporaryKeyExpired;
            }
        }

        fn encryptedDeadline(self: *const Self, until: u64) !u64 {
            try self.requireActiveKey();
            return @min(until, self.temporary_deadline orelse std.math.maxInt(u64));
        }

        fn deadline(self: *const Self) u64 {
            return @min(@min(self.open_deadline orelse std.math.maxInt(u64), self.temporary_deadline orelse std.math.maxInt(u64)), self.now() +| operation_timeout);
        }

        fn notify(self: *Self, value: zmt.api.updates.Updates) !void {
            self.notifications_pending = true;
            if (self.on_notification) |handler| {
                self.notification_active = true;
                defer self.notification_active = false;
                handler(self.notification_context, value) catch |err| {
                    // Do not acknowledge any part of a batch whose application
                    // callback failed, or permit later traffic to acknowledge it.
                    self.broken = true;
                    return err;
                };
            }
        }

        /// Serialized synchronous RPC. Results belong to output. Only a rejected
        /// restore-time identity check can retry after a correlated salt correction.
        /// Updates encountered while waiting set notifications_pending; the owner
        /// must resynchronize before clearing that flag. This never advances an
        /// application update cursor. Error details remain valid until next call.
        pub fn call(self: *Self, query: anytype, output: []u8, until: u64) ![]const u8 {
            return self.callImpl(query, output, until, .bytes);
        }

        /// For RPCs returning Updates, dispatch the result in wire order alongside
        /// unsolicited updates, before ACK. The result borrows receive storage.
        pub fn callUpdates(self: *Self, query: anytype, until: u64) !zmt.api.updates.Updates {
            return self.callImpl(query, &.{}, until, .updates);
        }

        /// Journaled sends need both pre-ACK event delivery and the exact RPC
        /// body. Never redispatch the body when replaying a completed journal.
        pub fn callUpdateBody(self: *Self, query: anytype, output: []u8, until: u64) ![]const u8 {
            return self.callImpl(query, output, until, .update_body);
        }

        /// Decode the layer-238 envelope before acknowledging the RPC. Returning
        /// only owned identifiers keeps the outcome valid across future receives.
        pub fn callJoin(self: *Self, query: anytype, until: u64) !JoinOutcome {
            return self.callImpl(query, &.{}, until, .join);
        }

        /// Publish a baseline or difference before ACK, in the same order as
        /// pushes in this batch. The receiver must not retain borrowed bytes.
        pub fn callSync(
            self: *Self,
            query: anytype,
            receiver: anytype,
            until: u64,
        ) !bool {
            const Query = @TypeOf(query);
            if (Query != zmt.api.update_sync.GetDifference and
                Query != zmt.api.channel_sync.GetChannelDifference and
                Query != zmt.api.messages.GetState)
                @compileError("Expected an update state or difference query");
            const request_data = .{ .query = query, .receiver = receiver };
            return self.callImpl(request_data, &.{}, until, .sync_page);
        }

        const ResultMode = enum { bytes, updates, update_body, join, sync_page };

        fn Result(comptime mode: ResultMode) type {
            return switch (mode) {
                .bytes, .update_body => []const u8,
                .updates => zmt.api.updates.Updates,
                .join => JoinOutcome,
                .sync_page => bool,
            };
        }

        fn handleJoin(self: *Self, bytes: []const u8) !JoinOutcome {
            errdefer self.broken = true;
            switch (try invites.decodeJoin(bytes)) {
                .joined => |updates| {
                    try self.notify(updates);
                    return .joined;
                },
                .web_view => |view| return .{ .web_view = .{
                    .bot_id = view.bot_id,
                    .query_id = view.query_id,
                } },
            }
        }

        fn callImpl(
            self: *Self,
            query: anytype,
            output: []u8,
            until: u64,
            comptime mode: ResultMode,
        ) !Result(mode) {
            if (self.notification_active) return error.NotificationReentry;
            self.clearRpcFailure();
            if (self.stopped()) return error.Canceled;
            if (self.now() >= until) return error.RpcTimeout;
            if (self.rpc == null or self.rpc.?.pendingCount() != 0) return error.ConnectionNotReady;
            const wire_query = if (mode == .sync_page) query.query else query;
            var request_id = try self.request(wire_query, until);
            var salt_retries: u8 = 0;
            defer self.retireRequest(request_id);
            while (self.now() < until) {
                const received = (try self.next(until)) orelse return error.RpcTimeout;
                var result: ?Result(mode) = null;
                var failure: ?anyerror = null;
                var rejection: ?RpcError = null;
                var salt_rejected = false;
                var service_corrected = false;
                for (received) |event| {
                    if (event.message.message == .updates) try self.notify(event.message.message.updates);
                    if (event.message.message == .bad_server_salt) {
                        // The authenticated receive path already validated code 48 and
                        // the sent sequence number, and installed the replacement salt.
                        const notice = event.message.message.bad_server_salt;
                        const may_resume = mode == .sync_page or
                            @TypeOf(wire_query) == zmt.auth.user.VerifySelf;
                        if (mode == .sync_page and notice.bad_msg_seqno & 1 == 0) {
                            // An earlier service send can be rejected during catch-up.
                            service_corrected = true;
                        } else if (may_resume and notice.bad_msg_id == request_id) {
                            salt_rejected = true;
                        } else {
                            failure = error.ServerRejectedRequest;
                        }
                    } else if (event.message.message == .bad_msg_notification) {
                        failure = error.ServerRejectedRequest;
                    }
                    if (event.response) |response| {
                        if (response != .completed) continue;
                        if (event.message.message.rpc_result.request_message_id != request_id) {
                            failure = error.UnexpectedReply;
                            continue;
                        }
                        switch (response.completed) {
                            .success => |bytes| {
                                if (mode == .sync_page) {
                                    self.notification_active = true;
                                    defer self.notification_active = false;
                                    const receiver = query.receiver;
                                    const page = if (@TypeOf(wire_query) == zmt.api.messages.GetState)
                                        receiver.baseline(bytes)
                                    else
                                        receiver.difference(bytes);
                                    result = page catch |err| {
                                        self.broken = true;
                                        return err;
                                    };
                                    continue;
                                }
                                if (mode == .join) {
                                    result = try self.handleJoin(bytes);
                                    continue;
                                }
                                if (mode != .bytes) {
                                    const limits: zmt.api.ResponseLimits = if (mode == .update_body)
                                        @import("file_media.zig").limits
                                    else
                                        zmt.api.messages.response_limits;
                                    const value = zmt.api.updates.Updates.decode(bytes, limits) catch |err| {
                                        self.broken = true;
                                        return err;
                                    };
                                    try self.notify(value);
                                    if (mode == .updates) {
                                        result = value;
                                        continue;
                                    }
                                }
                                if (bytes.len > output.len) {
                                    failure = error.NoSpace;
                                } else {
                                    @memcpy(output[0..bytes.len], bytes);
                                    result = output[0..bytes.len];
                                }
                            },
                            .rpc_error => |rpc_failure| {
                                if (mode == .join and rpc_failure.code == 400 and
                                    std.mem.eql(u8, rpc_failure.message, "INVITE_REQUEST_SENT"))
                                {
                                    result = .requested;
                                    continue;
                                }
                                rejection = rpc_failure;
                            },
                        }
                    }
                }
                // All borrowed responses and notifications have been consumed
                // before any subsequent receive can replace plaintext storage.
                // A correlated RPC rejection takes priority over service notices
                // in either order, but only after callbacks and the ACK succeed.
                // A committed sync page gets the same final ACK window as a live
                // frame. Do not extend the deadline for another receive or RPC.
                const ack_until = if (mode == .sync_page and result != null)
                    until +| std.time.ns_per_s
                else
                    until;
                try self.acknowledgeUntil(ack_until);
                if (rejection) |rpc_failure| {
                    self.captureRpcFailure(rpc_failure);
                    if (self.migration != null) return error.DcMigration;
                    if (self.retry_after_seconds != null) return error.FloodWait;
                    if (rpc_failure.code == 401) return error.AuthorizationExpired;
                    return error.RpcError;
                }
                if (failure) |err| return err;
                if (service_corrected and !salt_rejected) return error.ServerSaltChanged;
                if (salt_rejected) {
                    if (result != null or salt_retries >= 2) return error.ServerRejectedRequest;
                    // Only follow owns the checkpoint and the reconnect budget.
                    if (mode == .sync_page) return error.ServerSaltChanged;
                    self.retireRequest(request_id);
                    salt_retries += 1;
                    request_id = try self.request(wire_query, until);
                    continue;
                }
                if (result) |value| return value;
            }
            return error.RpcTimeout;
        }

        /// Process one unsolicited frame. Null means idle; zero denotes a service
        /// frame. A handler error invalidates the connection without an ACK.
        pub fn pollUpdates(self: *Self, until: u64) !?usize {
            return self.pollUpdatesUntil(until, until);
        }

        /// Wake an idle receiver for scheduled work without imposing that wakeup
        /// on the ACK of a frame already being processed. ServerSaltChanged means
        /// a service send was rejected and the processed frame needs a fresh session.
        pub fn pollUpdatesUntil(self: *Self, wake_at: u64, until: u64) !?usize {
            if (self.notification_active) return error.NotificationReentry;
            self.clearRpcFailure();
            if (self.rpc == null or self.rpc.?.pendingCount() != 0) return error.ConnectionNotReady;
            errdefer self.broken = true;
            try self.checkDeadlines();
            const receive_until = @min(wake_at, until);
            const end = if (self.ping) |ping| @min(receive_until, ping.deadline) else receive_until;
            const batch = (try self.next(end)) orelse {
                try self.checkDeadlines();
                return null;
            };
            var count: usize = 0;
            var corrected = false;
            for (batch) |event| switch (event.message.message) {
                .updates => |value| {
                    try self.notify(value);
                    count += 1;
                },
                .bad_server_salt => |notice| {
                    // A rejected service query or ACK has no business side effects.
                    if (notice.bad_msg_seqno & 1 != 0) return error.ServerRejectedRequest;
                    corrected = true;
                },
                .bad_msg_notification => return error.ServerRejectedRequest,
                else => {},
            };
            try self.acknowledgeUntil(@min(until, self.now() +| operation_timeout));
            if (corrected) return error.ServerSaltChanged;
            return count;
        }

        /// Move this account's permanent authorization to another main DC.
        /// The caller preserves its source saved authorization until success.
        /// On failure after close, this client may hold an incomplete target
        /// session; close it before restoring the caller's source snapshot.
        pub fn migrateAuthorization(self: *Self, target_dc: i32, api_id: i32, until: u64) !void {
            self.clearRpcFailure();
            if (target_dc < 1 or target_dc > 5 or api_id <= 0) return error.InvalidDc;
            if (self.is_temporary or self.role != .control) return error.MigrationNotPermitted;
            const source_dc = (self.key orelse return error.ConnectionNotReady).dc;
            if (target_dc == source_dc) return;
            var result: [32 * 1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &result);
            const account_id = self.account_id orelse blk: {
                const users = [_]zmt.api.full.InputUser{.{ .inputUserSelf = .{} }};
                const query = zmt.api.full.UsersGetUsers{
                    .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&users, .{}),
                };
                const identity = try zmt.api.full.UsersGetUsers.Result.decode(
                    try self.call(query, &result, until),
                    .{},
                );
                if (identity.count != 1) return error.UnexpectedAccountIdentity;
                var iterator = identity.iterator();
                const user = (try iterator.next()).?;
                if (user != .user or !user.user.self) return error.UnexpectedAccountIdentity;
                break :blk user.user.id;
            };
            var exported: [8192]u8 = undefined;
            defer std.crypto.secureZero(u8, &exported);
            const transfer = try zmt.api.dc_migration.ExportedAuthorization.decode(
                try self.call(zmt.api.dc_migration.ExportAuthorization{ .dc_id = target_dc }, &exported, until),
                .{},
            );
            // transfer.bytes belongs to exported, not the receive buffer erased
            // by close, and remains alive until the import send completes.
            try self.close();
            self.open_deadline = until;
            defer self.open_deadline = null;
            try self.open(target_dc);
            const Wrapped = struct {
                api_id: i32,
                transfer: zmt.api.full.AuthImportAuthorization,
                pub fn encode(value: @This(), writer: *zmt.tl.Writer) !void {
                    try (zmt.api.connection.Init{
                        .api_id = value.api_id,
                        .device_model = "zmtproto",
                        .system_version = @tagName(@import("builtin").os.tag),
                    }).encode(writer, value.transfer);
                }
            };
            const imported = try zmt.api.full.AuthAuthorization.decode(try self.call(Wrapped{
                .api_id = api_id,
                .transfer = .{ .id = transfer.id, .bytes = transfer.bytes },
            }, &result, until), .{});
            if (imported != .authorization or imported.authorization.user != .user or
                !imported.authorization.user.user.self or imported.authorization.user.user.id != account_id)
            {
                return error.UnexpectedAccountIdentity;
            }
            self.account_id = account_id;
            self.notifications_pending = true;
        }

        /// Initialize in final storage; do not copy an initialized client.
        /// The caller serializes calls, owns the loop and may atomically set stop.
        /// The caller keeps the Io implementation alive until close completes.
        pub fn init(self: *Self, io: std.Io, loop: *Loop, stop: ?*const std.atomic.Value(bool)) !void {
            self.* = .{ .io = io, .loop = loop, .stop = stop, .stream = undefined };
            self.stream = try zmt.transport.receive.Stream.init(.abridged, &self.rx, frame_bytes);
        }

        /// Reset an initialized, closed client while retaining its notification
        /// handler/context and network policy. Initial allocation requires init.
        pub fn reinitialize(self: *Self) !void {
            if (self.notification_active or self.handle != null or self.pending != null or
                self.read_id != null) return error.ConnectionStillOpen;
            const io = self.io;
            const loop = self.loop;
            const stop = self.stop;
            const handler = self.on_notification;
            const context = self.notification_context;
            const network = self.network;
            try self.init(io, loop, stop);
            self.network = network;
            self.on_notification = handler;
            self.notification_context = context;
        }

        fn stopped(self: *const Self) bool {
            if (self.stop) |flag| if (flag.load(.acquire)) return true;
            return if (self.call_stop) |flag| flag.load(.acquire) else false;
        }

        fn sameId(a: mox.types.OpId, b: mox.types.OpId) bool {
            return a.index == b.index and a.generation == b.generation;
        }

        fn pump(self: *Self, until: u64) !void {
            var completions: [8]mox.types.Completion = undefined;
            const count = try self.loop.poll(&completions, .{
                .until = @min(until, self.loop.now() + poll_interval),
            });
            var close_failed = false;
            for (completions[0..count]) |completion| {
                const handle = self.handle orelse return error.UnexpectedCompletion;
                if (completion.handle.index != handle.index or completion.handle.generation != handle.generation) return error.UnexpectedCompletion;
                if (completion.id) |id| {
                    if (self.read_id) |expected| {
                        if (sameId(id, expected)) {
                            if (completion.kind != .recv) return error.UnexpectedCompletion;
                            self.read_id = null;
                            try self.stream.commit(completion.bytes);
                            if (completion.status != .ok or completion.bytes == 0) self.read_status = if (completion.status == .ok) .eof else completion.status;
                            continue;
                        }
                    }
                    const expected = self.pending orelse return error.UnexpectedCompletion;
                    if (!sameId(id, expected.id) or completion.kind != expected.kind or self.terminal != null) return error.UnexpectedCompletion;
                    self.pending = null;
                    self.terminal = completion;
                } else {
                    if (!self.closing or completion.kind != .close or self.close_seen)
                        return error.UnexpectedCompletion;
                    // Poll already released the slot and every other result in this batch.
                    self.close_seen = true;
                    close_failed = completion.status != .ok;
                }
            }
            if (close_failed) return error.CloseFailed;
        }

        fn waitCompletion(self: *Self, until: u64) !usize {
            while (self.terminal == null) {
                if (self.stopped()) return error.Canceled;
                if (self.loop.now() >= until) return error.OperationTimeout;
                try self.pump(until);
            }
            const completion = self.terminal.?;
            self.terminal = null;
            return switch (completion.status) {
                .ok => completion.bytes,
                .timed_out => error.OperationTimeout,
                .failed, .canceled, .eof => error.OperationFailed,
            };
        }

        fn wait(self: *Self, until: u64) !void {
            const expected = self.pending orelse return error.OperationNotPending;
            if (try self.waitCompletion(until) != expected.bytes) return error.ByteCountMismatch;
        }

        // A timed-out send may still borrow tx until close drains it. Check before
        // staging anything, not just before submitting the next send.
        fn requireTx(self: *const Self) !void {
            if (self.broken or self.closing or self.pending != null or self.terminal != null) return error.ConnectionNotReady;
        }

        fn clearTx(self: *Self) void {
            if (self.pending == null) std.crypto.secureZero(u8, &self.tx);
        }

        fn stageBody(self: *Self) ![]u8 {
            try self.requireTx();
            if (frame_bytes < zmt.mtproto.encrypted.body_offset) return error.NoSpace;
            return self.tx[4 + zmt.mtproto.encrypted.body_offset ..];
        }

        fn sendFrame(self: *Self, length: usize, until: u64) !void {
            try self.requireTx();
            if (self.stopped()) return error.Canceled;
            const handle = self.handle orelse return error.ConnectionNotReady;
            const bytes = try zmt.transport.abridged.frameInPlace(self.tx[0 .. 4 + length], frame_bytes);
            const id = try self.loop.sendAll(handle, bytes, .{ .deadline = until });
            self.pending = .{ .id = id, .kind = .send, .bytes = bytes.len };
            errdefer self.broken = true;
            try self.wait(until);
        }

        /// Returned payload retains internal rx storage until the next frame call.
        /// A null result means the polling deadline elapsed; the receive remains
        /// active in client storage, so heartbeat sends and close are safe.
        fn frame(self: *Self, until: u64) !?[]const u8 {
            if (self.broken or self.closing) return error.ConnectionNotReady;
            while (true) {
                if (self.stopped()) return error.Canceled;
                if (self.read_id == null) {
                    if (try self.stream.next()) |event| return switch (event) {
                        .payload => |payload| payload,
                        .transport_error => error.RemoteTransportError,
                    };
                    if (self.read_status) |status| {
                        if (status == .eof) {
                            try self.stream.finish();
                            return error.ConnectionClosed;
                        }
                        return error.ReceiveFailed;
                    }
                }
                if (self.loop.now() >= until) return null;
                if (self.read_id == null) {
                    const output = try self.stream.writable();
                    const id = self.loop.recv(self.handle.?, output, .{}) catch |err| {
                        try self.stream.commit(0);
                        return err;
                    };
                    self.read_id = id;
                }
                try self.pump(until);
            }
        }

        // A timeout can outlive the negotiation stack. Only lend the loop the
        // client's stable buffers, which close drains before it clears them.
        const Tunnel = struct {
            client: *Self,

            fn check(self: Tunnel, until: u64) !void {
                if (self.client.stopped()) return error.Canceled;
                if (self.client.now() >= until) return error.OperationTimeout;
            }

            pub fn proxySend(self: Tunnel, bytes: []const u8, until: u64) !void {
                try self.check(until);
                const c = self.client;
                if (bytes.len > c.tx.len) return error.NoSpace;
                const buffer = c.tx[0..bytes.len];
                @memcpy(buffer, bytes);
                const id = try c.loop.sendAll(c.handle.?, buffer, .{ .deadline = until });
                c.pending = .{ .id = id, .kind = .send, .bytes = buffer.len };
                try c.wait(until);
            }

            pub fn proxyRead(self: Tunnel, output: []u8, until: u64) !usize {
                try self.check(until);
                const c = self.client;
                const buffer = c.rx[0..@min(output.len, c.rx.len)];
                const id = try c.loop.recv(c.handle.?, buffer, .{ .deadline = until });
                c.pending = .{ .id = id, .kind = .recv, .bytes = 0 };
                const n = try c.waitCompletion(until);
                if (n == 0) return error.ConnectionClosed;
                if (n > buffer.len) return error.ByteCountMismatch;
                @memcpy(output[0..n], buffer[0..n]);
                return n;
            }
        };

        fn connect(self: *Self, dc: i32) !void {
            var stage: FollowStage = .connect;
            errdefer self.failed_stage = stage;
            if (self.handle != null) return error.ConnectionNotReady;
            if (dc <= 0) return error.InvalidDc;
            if (self.stopped()) return error.Canceled;
            try self.network.validate();
            const target = self.endpoint orelse try self.network.bootstrap(dc);
            const address = if (self.network.tunnel) |tunnel| tunnel.address else target;
            const until = self.deadline();
            if (self.now() >= until) return error.OperationTimeout;
            self.stream = try zmt.transport.receive.Stream.init(.abridged, &self.rx, frame_bytes);
            self.pending = null;
            self.terminal = null;
            self.read_status = null;
            self.close_seen = false;
            self.closing = false;
            self.broken = false;
            self.handle = try self.loop.openTcp(address.family);
            errdefer self.broken = true;
            const id = try self.loop.connect(self.handle.?, address, .{ .deadline = until });
            self.pending = .{ .id = id, .kind = .connect, .bytes = 0 };
            try self.wait(until);
            if (self.network.tunnel) |config| {
                stage = .proxy;
                const tunnel = Tunnel{ .client = self };
                try proxy.negotiate(tunnel, config, target, until);
                try tunnel.check(until);
            }
            stage = .transport_marker;
            self.tx[0] = 0xef;
            const marker = try self.loop.sendAll(self.handle.?, self.tx[0..1], .{ .deadline = until });
            self.pending = .{ .id = marker, .kind = .send, .bytes = 1 };
            try self.wait(until);
        }

        pub fn open(self: *Self, dc: i32) !void {
            return self.openKey(dc, null);
        }

        /// Temporary keys must be bound before account API use. They are never
        /// returned by savedAuthorization and are erased by close.
        pub fn openTemporary(self: *Self, dc: i32, expires_in: u32) !void {
            return self.openKey(dc, expires_in);
        }

        fn openKey(self: *Self, dc: i32, expires_in: ?u32) !void {
            if (self.handle != null) return error.ConnectionNotReady;
            if (expires_in) |seconds| {
                if (seconds == 0 or seconds > std.math.maxInt(i32)) return error.InvalidLifetime;
            }
            self.is_temporary = expires_in != null;
            self.temporary_deadline = if (expires_in) |seconds|
                std.math.add(u64, self.now(), @as(u64, seconds) * std.time.ns_per_s) catch return error.InvalidLifetime
            else
                null;
            if (self.role == .cdn and (self.trusted_keys == null or self.trusted_keys.?.len == 0)) {
                return error.UntrustedServerKey;
            }
            try self.connect(dc);
            errdefer self.broken = true;
            const until = self.deadline();
            var generator: zmt.mtproto.message_id.Generator = .{};
            const wire_dc = if (self.media_only and self.role != .cdn) -dc else dc;
            var packet = if (expires_in) |seconds|
                try self.handshake.startTemporary(self.io, wire_dc, seconds)
            else
                try self.handshake.start(self.io, wire_dc);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&packet));
            for (0..8) |_| {
                try self.requireTx();
                defer self.clearTx();
                const envelope = try zmt.mtproto.plain_envelope.encode(.{ .message_id = try generator.next(try wallTime(self.io)), .body = packet.bytes() }, self.tx[4..]);
                try self.sendFrame(envelope.len, until);
                const payload = (try self.frame(until)) orelse return error.HandshakeTimeout;
                const plain = try zmt.mtproto.plain_envelope.parse(payload, frame_bytes);
                try zmt.mtproto.message_id.validateParity(plain.message_id, .server);
                var step = try self.handshake.receive(self.io, plain.body, self.trusted_keys orelse &.{zmt.auth.production_key.key});
                defer std.crypto.secureZero(u8, std.mem.asBytes(&step));
                switch (step) {
                    .send => |packet_to_send| packet = packet_to_send,
                    .authorized => |key| {
                        if (key.dc != wire_dc or key.server_time < 0) return error.UnexpectedDc;
                        self.key = key;
                        self.key.?.dc = dc;
                        var session_id = try randomInt(u64, self.io);
                        while (session_id == 0) session_id = try randomInt(u64, self.io);
                        self.rpc = try Rpc.init(session_id, key.server_salt, @intCast(key.server_time), try wallTime(self.io));
                        self.rpc.?.session.incoming_options.max_decompressed_bytes = expansion_bytes;
                        return;
                    },
                }
            }
            return error.HandshakeMessageLimit;
        }

        /// Reuses an authorization key on a fresh TCP/MTProto session. The saved
        /// value can be erased after return; the client stores its own key copy.
        pub fn openSaved(self: *Self, saved: *const zmt.auth.saved.Authorization) !void {
            if (self.role == .cdn or self.media_only) return error.MigrationNotPermitted;
            self.is_temporary = false;
            self.temporary_deadline = null;
            try saved.validate();
            try self.connect(saved.key.dc);
            errdefer self.broken = true;
            self.key = saved.key;
            var session_id = try randomInt(u64, self.io);
            while (session_id == 0) session_id = try randomInt(u64, self.io);
            const wall_now = try wallTime(self.io);
            self.rpc = try Rpc.init(session_id, saved.key.server_salt, wall_now.unix_seconds, wall_now);
            self.rpc.?.session.offset_ns = saved.clock_offset_ns;
            _ = try self.rpc.?.session.serverNow(wall_now);
            self.rpc.?.session.incoming_options.max_decompressed_bytes = expansion_bytes;
        }

        /// Returns an independent key copy; the caller protects/clears it.
        pub fn savedAuthorization(self: *const Self) ?zmt.auth.saved.Authorization {
            if (self.is_temporary or self.role == .cdn or self.media_only) return null;
            var key = self.key orelse return null;
            const rpc = self.rpc orelse return null;
            key.server_salt = rpc.session.salt;
            return .{ .key = key, .clock_offset_ns = rpc.session.offset_ns };
        }

        /// Initializes a resumed connection's API layer and verifies the Bot
        /// identity without importing authorization again or advancing updates.
        pub fn verifyBot(self: *Self, api_id: i32, expected_bot_id: i64) !void {
            return self.verifyBotUntil(api_id, expected_bot_id, self.now() +| operation_timeout);
        }

        pub fn verifyBotUntil(self: *Self, api_id: i32, expected_bot_id: i64, until: u64) !void {
            return self.verifyBotWithQueries(api_id, expected_bot_id, until, null);
        }

        /// If subscribed queries arrive during verification, the caller must
        /// deliver them after publishing identity and then flush the held ACKs.
        pub fn verifyBotWithQueries(
            self: *Self,
            api_id: i32,
            expected_bot_id: i64,
            until: u64,
            queries: ?*RestoreQueries,
        ) !void {
            self.clearRpcFailure();
            const Query = struct {
                api_id: i32,
                pub fn encode(query: @This(), writer: *zmt.tl.Writer) !void {
                    try writer.writeInt(u32, 0xbf9459b7);
                    const input_users = [_]zmt.api.full.InputUser{.{ .inputUserSelf = .{} }};
                    const users_query = zmt.api.full.UsersGetUsers{
                        .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
                    };
                    try (zmt.api.connection.Init{
                        .api_id = query.api_id,
                        .device_model = "zmtproto bot",
                        .system_version = @tagName(@import("builtin").os.tag),
                    }).encode(writer, users_query);
                }
            };
            // A resumed session can present a server salt the service already
            // rotated. The session applies the replacement carried by the
            // rejection, so resend at most twice before giving up.
            var attempts: usize = 0;
            while (attempts < 3) : (attempts += 1) {
                const request_id = try self.request(Query{ .api_id = api_id }, until);
                errdefer self.retireRequest(request_id);
                var rejected = false;
                var verified = false;
                for (0..16) |_| {
                    const events = (try self.next(until)) orelse return error.RpcTimeout;
                    for (events) |event| {
                        if (event.message.message == .bad_server_salt) {
                            const notice = event.message.message.bad_server_salt;
                            if (notice.bad_msg_id == request_id) rejected = true;
                            continue;
                        }
                        if (event.message.message == .bad_msg_notification) {
                            const notice = event.message.message.bad_msg_notification;
                            if (notice.bad_msg_id == request_id) return error.ServerRejectedRequest;
                            continue;
                        }
                        if (event.message.message == .updates) {
                            const value = event.message.message.updates;
                            if (queries) |pending| {
                                self.notifications_pending = true;
                                try pending.collect(value);
                            } else try self.notify(value);
                        }
                        if (event.response) |response| {
                            if (response == .unmatched) continue;
                            if (event.message.message.rpc_result.request_message_id != request_id) return error.UnexpectedReply;
                            const body = switch (response.completed) {
                                .success => |bytes| bytes,
                                .rpc_error => |failure| {
                                    self.captureRpcFailure(failure);
                                    if (failure.code == 401) return error.AuthorizationExpired;
                                    return error.IdentityRpcError;
                                },
                            };
                            const users = try zmt.api.full.UsersGetUsers.Result.decode(body, .{});
                            if (users.count != 1) return error.UnexpectedBotIdentity;
                            var it = users.iterator();
                            const user = (try it.next()).?;
                            if (user != .user or !user.user.bot or !user.user.self or user.user.id != expected_bot_id) return error.UnexpectedBotIdentity;
                            verified = true;
                        }
                    }
                    // ACKs cover the whole queue. Hold them across receives and
                    // correlated salt retries until the expected Bot is verified.
                    if (verified and rejected) return error.ConflictingBotVerification;
                    if (queries == null or queries.?.writer.position == 0)
                        try self.acknowledgeUntil(until);
                    if (verified) {
                        self.account_id = expected_bot_id;
                        return;
                    }
                    if (rejected) break;
                }
                if (!rejected) return error.AuthorizationMessageLimit;
                try self.finishRejectedCheck(request_id, until);
            }
            return error.ServerRejectedRequest;
        }

        fn finishRejectedCheck(self: *Self, request_id: u64, until: u64) !void {
            self.retireRequest(request_id);
            if (self.now() >= until) return error.RpcTimeout;
        }

        // Cancel only the local wait. An accepted send may still borrow tx until close.
        fn retireRequest(self: *Self, request_id: u64) void {
            const rpc = &self.rpc.?;
            const timestamp = self.now();
            rpc.cancel(request_id, timestamp) catch {
                // Cancellation excludes expired waits, including a send that timed out.
                var expired: [request_capacity]u64 = undefined;
                _ = rpc.expire(timestamp, &expired) catch unreachable;
            };
        }

        /// Encodes immediately. Query slices need remain valid only during this
        /// call; accepted send storage remains in the client through completion.
        pub fn request(self: *Self, query: anytype, until: u64) !u64 {
            if (self.last_rpc_error != null) self.clearRpcFailure();
            try self.requireActiveKey();
            if (self.stopped()) return error.Canceled;
            if (self.now() >= until) return error.RpcTimeout;
            var writer: zmt.tl.Writer = .{ .output = try self.stageBody() };
            errdefer self.clearTx();
            const Query = switch (@typeInfo(@TypeOf(query))) {
                .pointer => |pointer| pointer.child,
                else => @TypeOf(query),
            };
            if (comptime @hasDecl(Query, "encodeForMessage")) {
                const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
                const header = try rpc.allocateRequest(try wallTime(self.io), self.now(), until);
                errdefer {
                    self.retireRequest(header.message_id.value);
                    self.broken = true;
                }
                try query.encodeForMessage(&writer, header.message_id.value);
                try self.sendEncrypted(header, try writer.written(), until);
                return header.message_id.value;
            } else {
                try query.encode(&writer);
                return self.requestBody(try writer.written(), until);
            }
        }

        pub fn requestBody(self: *Self, body: []const u8, until: u64) !u64 {
            if (self.last_rpc_error != null) self.clearRpcFailure();
            try self.requireActiveKey();
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const header = try rpc.allocateRequest(try wallTime(self.io), self.loop.now(), until);
            errdefer {
                self.retireRequest(header.message_id.value);
                self.broken = true;
            }
            try self.sendEncrypted(header, body, until);
            return header.message_id.value;
        }

        fn sendEncrypted(self: *Self, header: zmt.mtproto.encrypted.Header, body: []const u8, until: u64) !void {
            const staged = try self.stageBody();
            defer self.clearTx();
            const send_until = try self.encryptedDeadline(until);
            const key = if (self.key) |*value| value else return error.ConnectionNotReady;
            var padding: [32]u8 = undefined;
            try self.io.randomSecure(&padding);
            defer std.crypto.secureZero(u8, &padding);
            const packet = self.tx[4..];
            const encrypted = if (body.ptr == staged.ptr)
                try zmt.mtproto.encrypted.encodeInPlace(key.id, header, body.len, &key.bytes, .client_to_server, &padding, packet)
            else
                try zmt.mtproto.encrypted.encode(.{ .auth_key_id = key.id, .header = header, .body = body }, &key.bytes, .client_to_server, &padding, packet);
            try self.requireActiveKey();
            if (self.now() >= send_until) return error.RpcTimeout;
            try self.sendFrame(encrypted.len, send_until);
        }

        /// Sends an already allocated service header. Failures require closing
        /// the client because a prefix of the frame may have been transmitted.
        pub fn sendService(self: *Self, header: zmt.mtproto.encrypted.Header, body: []const u8, until: u64) !void {
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
        }

        /// Consume every returned view before the next receive. Sending and ACKs
        /// use separate buffers and therefore do not invalidate these events.
        pub fn next(self: *Self, until: u64) !?[]zmt.mtproto.rpc_session.Event {
            if (self.notification_active) return error.NotificationReentry;
            errdefer self.broken = true;
            const salt_until = self.salt_deadline orelse std.math.maxInt(u64);
            if (self.now() >= salt_until) return error.RpcTimeout;
            const receive_until = try self.encryptedDeadline(@min(until, salt_until));
            const payload = (try self.frame(receive_until)) orelse {
                try self.requireActiveKey();
                if (self.now() >= salt_until) return error.RpcTimeout;
                return null;
            };
            try self.requireActiveKey();
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const key = &self.key.?;
            const time = try wallTime(self.io);
            const server_now = try rpc.session.serverNow(time);
            std.crypto.secureZero(u8, &self.plaintext);
            std.crypto.secureZero(u8, &self.expanded);
            const view = try zmt.mtproto.encrypted.decode(payload, &key.bytes, key.id, &self.plaintext, .{
                .direction = .server_to_client,
                .expected_session = rpc.session.session_id,
                .server_time = server_now.unix_seconds,
            });
            rpc.session.limits.max_body_bytes = frame_bytes;
            rpc.session.incoming_options.max_decompressed_bytes = expansion_bytes;
            rpc.session.incoming_options.response_limits = zmt.api.messages.response_limits;
            const received_at = self.now();
            if (received_at >= salt_until) return error.RpcTimeout;
            const events = rpc.receiveAuthenticatedWithStorage(
                view,
                time,
                received_at,
                &self.expanded,
                &self.scratch,
                &self.events,
            ) catch |err| {
                if (err == error.InvalidSalt) self.salt_mismatch = SaltFrame.classify(view.body);
                return err;
            };
            if (rpc.session.salt_request == null) self.salt_deadline = null;
            for (events) |event| switch (event.message.message) {
                .future_salts => {
                    self.salt_schedules +|= 1;
                },
                .pong => |pong| {
                    const ping = self.ping orelse return error.UnexpectedPong;
                    if (self.loop.now() >= ping.deadline) return error.PingTimeout;
                    if (pong.msg_id != ping.message_id or pong.ping_id != ping.ping_id) return error.UnexpectedPong;
                    self.ping = null;
                    self.pongs +|= 1;
                },
                else => {},
            };
            return events;
        }

        pub fn acknowledge(self: *Self) !void {
            return self.acknowledgeUntil(self.now() +| operation_timeout);
        }

        pub fn acknowledgeUntil(self: *Self, until: u64) !void {
            errdefer self.failed_stage = .ack;
            try self.requireActiveKey();
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const count = rpc.session.ackIds().len;
            if (count == 0) return;
            const output = try self.stageBody();
            errdefer self.clearTx();
            const body = try zmt.mtproto.service.encodeAck(rpc.session.ackIds(), output, .{});
            const header = try rpc.session.allocateSend(try wallTime(self.io), false);
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
            try rpc.session.commitAcks(count);
        }

        /// Called at heartbeat cadence. Limit refreshes even if a server supplies
        /// a short schedule. The reply is processed by the normal receive loop.
        pub fn refreshSaltsUntil(self: *Self, until: u64) !bool {
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            if (self.now() < self.salt_refresh_after) return false;
            if (!try rpc.session.needsSalts(try wallTime(self.io))) return false;
            try self.requestFutureSaltsUntil(until);
            return true;
        }

        /// Submit a single service query without registering a business RPC.
        /// Keep polling for the direct future_salts response or close on timeout.
        pub fn requestFutureSaltsUntil(self: *Self, until: u64) !void {
            if (self.notification_active) return error.NotificationReentry;
            try self.requireActiveKey();
            if (self.stopped()) return error.Canceled;
            if (self.now() >= until) return error.RpcTimeout;
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const output = try self.stageBody();
            errdefer self.clearTx();
            const body = try zmt.mtproto.service.encode(.{
                .get_future_salts = zmt.mtproto.client_session.salt_request_count,
            }, output, .{});
            const header = try rpc.session.allocateSaltRequest(try wallTime(self.io));
            try self.sendService(header, body, @min(until, self.now() +| operation_timeout));
            self.salt_deadline = self.now() +| operation_timeout;
            self.salt_refresh_after = self.now() +| 60 * std.time.ns_per_s;
        }

        pub fn heartbeat(self: *Self) !void {
            return self.heartbeatUntil(self.now() +| operation_timeout);
        }

        pub fn heartbeatUntil(self: *Self, deadline_ns: u64) !void {
            try self.requireActiveKey();
            if (self.ping != null) return error.PingAlreadyPending;
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const ping_id = try randomInt(u64, self.io);
            const output = try self.stageBody();
            errdefer self.clearTx();
            const body = try zmt.mtproto.service.encode(.{ .ping = ping_id }, output, .{});
            const header = try rpc.session.allocateSend(try wallTime(self.io), false);
            const until = @min(deadline_ns, self.now() +| operation_timeout);
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
            self.ping = .{
                .message_id = header.message_id.value,
                .ping_id = ping_id,
                .deadline = self.now() +| operation_timeout,
            };
        }

        pub fn checkDeadlines(self: *Self) !void {
            if (self.salt_deadline) |until| if (self.now() >= until) return error.RpcTimeout;
            if (self.ping) |ping| if (self.loop.now() >= ping.deadline) return error.PingTimeout;
            var expired: [16]u64 = undefined;
            if ((try self.rpc.?.expire(self.loop.now(), &expired)).len != 0) return error.RpcTimeout;
        }

        /// Identity-only authorization is kept separate from update subscription.
        /// Never logs credentials or response bodies. A numeric DC migration can
        /// be extracted with migrationTarget; the caller closes before rerunning.
        pub fn authorizeBot(self: *Self, credentials: zmt.auth.bot.Credentials) !i64 {
            return self.authorizeBotUntil(credentials, std.math.maxInt(u64));
        }

        pub fn authorizeBotUntil(
            self: *Self,
            credentials: zmt.auth.bot.Credentials,
            deadline_ns: u64,
        ) !i64 {
            return self.authorizeBotWithQueries(credentials, deadline_ns, null);
        }

        /// As with verifyBotWithQueries, leave ACKs pending for buffered queries.
        pub fn authorizeBotWithQueries(
            self: *Self,
            credentials: zmt.auth.bot.Credentials,
            deadline_ns: u64,
            queries: ?*RestoreQueries,
        ) !i64 {
            self.clearRpcFailure();
            var flow: zmt.auth.bot.Flow = .authorize;
            var bot_id: i64 = 0;
            for (0..2) |_| {
                const until = @min(deadline_ns, self.now() +| operation_timeout);
                const request_id = blk: {
                    var writer: zmt.tl.Writer = .{ .output = try self.stageBody() };
                    errdefer self.clearTx();
                    try flow.encode(credentials, &writer);
                    break :blk try self.requestBody(try writer.written(), until);
                };
                errdefer self.retireRequest(request_id);
                var accepted = false;
                var packets: usize = 0;
                while (!accepted) {
                    if (packets == 16) return error.AuthorizationMessageLimit;
                    packets += 1;
                    const events = (try self.next(until)) orelse return error.RpcTimeout;
                    for (events) |event| {
                        // A correction for the first step's ACK can accompany
                        // a valid identity reply. Never retry a rejected login.
                        switch (event.message.message) {
                            .bad_server_salt => |notice| {
                                if (notice.bad_msg_id == request_id) return error.ServerRejectedRequest;
                            },
                            .bad_msg_notification => |notice| {
                                if (notice.bad_msg_id == request_id) return error.ServerRejectedRequest;
                            },
                            else => {},
                        }
                        if (event.response) |response| switch (response) {
                            .completed => |outcome| {
                                if (event.message.message.rpc_result.request_message_id != request_id) return error.UnexpectedReply;
                                if (outcome == .rpc_error) {
                                    self.captureRpcFailure(outcome.rpc_error);
                                }
                                try flow.accept(outcome);
                                if (flow == .get_me) bot_id = flow.get_me;
                                accepted = true;
                            },
                            .unmatched => {},
                        };
                        if (event.message.message == .updates) {
                            const value = event.message.message.updates;
                            if (queries) |pending| {
                                self.notifications_pending = true;
                                try pending.collect(value);
                            } else try self.notify(value);
                        }
                    }
                    if (queries == null or queries.?.writer.position == 0)
                        try self.acknowledgeUntil(until);
                }
            }
            if (flow != .done) return error.IncompleteAuthorization;
            self.account_id = bot_id;
            return bot_id;
        }

        pub fn migrationTarget(failure: RpcError) ?i32 {
            const migration = RpcFailure.classify(failure).migration orelse return null;
            return migration.dc;
        }

        pub fn retryAfter(failure: RpcError) ?u32 {
            return RpcFailure.classify(failure).retry_after_seconds;
        }

        /// Cancels and drains all accepted operations before erasing buffers and
        /// keys. On failure keep both client and loop alive and retry close before
        /// releasing their storage. A terminal close failure is reported only once.
        pub fn close(self: *Self) !void {
            if (self.handle) |handle| {
                if (!self.closing) {
                    self.loop.close(handle, .cancel, 0) catch |err| {
                        // Mox queued the detach retry. Poll drives it under the same deadline.
                        if (@as(anyerror, err) != error.NativeFailure) return err;
                    };
                    self.closing = true;
                }
                const until = self.loop.now() + operation_timeout;
                while (!self.close_seen or self.pending != null or self.read_id != null) {
                    if (self.loop.now() >= until) return error.CloseTimeout;
                    try self.pump(until);
                }
                self.handle = null;
            }
            self.handshake.clear();
            if (self.key) |*key| key.clear();
            self.key = null;
            if (self.rpc) |*rpc| std.crypto.secureZero(u8, std.mem.asBytes(rpc));
            self.rpc = null;
            self.is_temporary = false;
            self.temporary_deadline = null;
            self.role = .control;
            self.media_only = false;
            self.endpoint = null;
            self.trusted_keys = null;
            self.open_deadline = null;
            self.call_stop = null;
            self.notifications_pending = false;
            self.account_id = null;
            self.clearRpcFailure();
            self.ping = null;
            self.salt_mismatch = null;
            self.salt_deadline = null;
            self.salt_refresh_after = 0;
            self.salt_schedules = 0;
            self.pongs = 0;
            self.follow_heartbeat_at = null;
            self.pending = null;
            self.terminal = null;
            self.read_status = null;
            inline for (.{ "rx", "tx", "plaintext", "expanded", "scratch", "events" }) |field| std.crypto.secureZero(u8, std.mem.asBytes(&@field(self, field)));
        }
    };
}
