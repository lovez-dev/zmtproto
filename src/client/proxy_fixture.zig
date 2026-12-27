//! Real loopback proxy failures before the abridged transport starts.
const std = @import("std");
const mox = @import("mox_io");
const sdk = @import("zmtproto_mox");
const Loop = mox.DefaultLoop;
const options: mox.types.Options = .{
    .operations = 16,
    .resources = 4,
    .events = 16,
    .inbox = 16,
    .file_threads = 0,
};

fn finish(loop: *Loop) !void {
    try loop.shutdown();
    const deadline = loop.now() + 5 * std.time.ns_per_s;
    var output: [16]mox.types.Completion = undefined;
    while (true) {
        const stats = loop.stats();
        if (stats.active_operations == 0 and stats.active_resources == 0 and
            stats.inbox.queued == 0) break;
        if (loop.now() >= deadline) return error.ShutdownTimeout;
        _ = try loop.poll(&output, .{ .until = deadline });
    }
    try loop.deinit();
}

const Proxy = struct {
    session: *sdk.Session,
    server: *Loop,
    deadline: u64,
    request: []const u8,
    reply: ?[]const u8,
    stop: std.atomic.Value(bool) = .init(false),
    peer: ?mox.types.Handle = null,
    failure: ?anyerror = null,
    buffer: [128]u8 = undefined,

    fn next(self: *Proxy, status: mox.types.Status) !mox.types.Completion {
        var output: [1]mox.types.Completion = undefined;
        while (self.server.now() < self.deadline) {
            if (try self.server.poll(&output, .{ .until = self.deadline }) == 0) continue;
            try std.testing.expectEqual(status, output[0].status);
            return output[0];
        }
        return error.ProxyTimeout;
    }

    // Drive both loops on the owner thread. Waiting for recv avoids a race
    // between canceling the connection and completing the handshake write.
    fn onPoll(context: ?*anyopaque, loop: *Loop) void {
        const self: *Proxy = @ptrCast(@alignCast(context.?));
        self.respond(loop) catch |err| {
            self.failure = err;
            self.stop.store(true, .release);
        };
    }

    fn respond(self: *Proxy, loop: *Loop) !void {
        const client = &self.session.client;
        if (client.closing or client.handle == null) return;
        if (client.pending == null or client.pending.?.kind != .recv) {
            try loop.post(.{ .task = .{ .context = self, .run = onPoll } });
            return;
        }

        const peer = (try self.next(.ok)).accepted orelse return error.AcceptMissing;
        self.peer = peer;
        const request = self.buffer[0..self.request.len];
        _ = try self.server.recvExact(peer, request, .{ .deadline = self.deadline });
        _ = try self.next(.ok);
        try std.testing.expectEqualSlices(u8, self.request, request);
        if (self.reply) |reply| {
            _ = try self.server.sendAll(peer, reply, .{ .deadline = self.deadline });
            _ = try self.next(.ok);
        } else {
            self.stop.store(true, .release);
        }
    }

    fn expectEof(self: *Proxy) !void {
        const peer = self.peer orelse return error.AcceptMissing;
        _ = try self.server.recv(peer, self.buffer[0..1], .{ .deadline = self.deadline });
        const result = try self.next(.eof);
        try std.testing.expectEqual(0, result.bytes);
    }
};

fn run(kind: sdk.proxy.Kind, reply: ?[]const u8, expected: anyerror) !void {
    var server: Loop = undefined;
    try server.init(mox.mem.PageAllocator.allocator(), options);
    defer finish(&server) catch @panic("proxy cleanup failed");
    const listener = try server.listen(.loopback(0), 1);
    const deadline = server.now() + 10 * std.time.ns_per_s;
    _ = try server.accept(listener, .{ .deadline = deadline });
    try server.pump(.none);

    const session = try std.testing.allocator.create(sdk.Session);
    defer std.testing.allocator.destroy(session);
    var proxy: Proxy = .{
        .session = session,
        .server = &server,
        .deadline = deadline,
        .request = switch (kind) {
            .socks5 => &.{ 5, 1, 0 },
            .http_connect => "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
        },
        .reply = reply,
    };
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), options);
    defer finish(&loop) catch @panic("client cleanup failed");
    try session.init(std.testing.io, &loop, &proxy.stop, .{});
    defer session.close() catch @panic("session cleanup failed");
    try session.setNetwork(.{
        .tunnel = .{ .kind = kind, .address = try server.localAddress(listener) },
    });
    session.client.endpoint = .loopback(443);
    try loop.post(.{ .task = .{ .context = &proxy, .run = Proxy.onPoll } });

    const result = session.connectBot(2, .{
        .api_id = 123,
        .api_hash = "test",
        .bot_token = "test",
    }, deadline);
    if (proxy.failure) |err| return err;
    try std.testing.expectError(expected, result);
    try std.testing.expect(session.identity() == null);
    try std.testing.expectError(error.ConnectionNotReady, session.heartbeat());
    if (reply == null) {
        try std.testing.expectEqual(1, loop.stats().active_operations);
        const pending = session.client.pending orelse return error.ReceiveMissing;
        try std.testing.expectEqual(mox.types.Kind.recv, pending.kind);
    }

    try session.close();
    try proxy.expectEof();
    const stats = loop.stats();
    try std.testing.expectEqual(proxy.request.len, stats.bytes_written);
    try std.testing.expectEqual(0, stats.active_operations);
    try std.testing.expectEqual(0, stats.active_resources);
    try std.testing.expectEqual(0, stats.timers_active);
    if (reply == null) try std.testing.expectEqual(1, stats.canceled);
}

test "proxy rejection closes without a transport selector or handshake" {
    try run(.http_connect, "HTTP/1.1 403 Forbidden\r\n\r\n", error.ProxyRejected);
    try run(.socks5, &.{ 5, 0xff }, error.ProxyAuthenticationRequired);
}

test "proxy cancellation drains the pending receive without sending a transport selector" {
    try run(.http_connect, null, error.Canceled);
    try run(.socks5, null, error.Canceled);
}
