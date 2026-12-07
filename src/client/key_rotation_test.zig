const std = @import("std");
const testing = std.testing;
const zmt = @import("zmtproto");
const rotation = @import("key_rotation.zig");
const ns = std.time.ns_per_s;

const Failure = enum { none, rejected, unauthorized, timeout, canceled, malformed, truncated };
const FakeLoop = struct {
    ticks: u64 = 10 * ns,
    generation: u8 = 0,
    bind_calls: usize = 0,
    saved_opens: usize = 0,
    closes: usize = 0,
    failure: Failure = .none,
    open_failure: bool = false,
    restore_failure: bool = false,
    close_failure: bool = false,
    temporary_open_deadline: ?u64 = null,
    saved_open_deadline: ?u64 = null,
    open_elapsed_ns: u64 = 0,
    bind_elapsed_ns: u64 = 0,

    pub fn now(self: *FakeLoop) u64 {
        return self.ticks;
    }
};

const FakeRpc = struct {
    session: struct { session_id: u64 = 0x1020304050607080 } = .{},
    pending: usize = 0,

    pub fn pendingCount(self: *const FakeRpc) usize {
        return self.pending;
    }
};

const FakeClient = struct {
    io: std.Io,
    loop: *FakeLoop,
    stop: ?*const std.atomic.Value(bool) = null,
    key: ?zmt.auth.handshake.AuthKey = null,
    rpc: ?FakeRpc = null,
    is_temporary: bool = false,
    open_deadline: ?u64 = null,

    pub fn init(
        self: *FakeClient,
        io: std.Io,
        loop: *FakeLoop,
        stop: ?*const std.atomic.Value(bool),
    ) !void {
        self.* = .{ .io = io, .loop = loop, .stop = stop };
    }

    pub fn close(self: *FakeClient) !void {
        if (self.loop.close_failure) return error.CloseTimeout;
        self.loop.closes += 1;
        if (self.key) |*key| key.clear();
        self.key = null;
        self.rpc = null;
        self.is_temporary = false;
    }

    pub fn openSaved(self: *FakeClient, saved: *const zmt.auth.saved.Authorization) !void {
        self.loop.saved_open_deadline = self.open_deadline;
        self.loop.saved_opens += 1;
        if (self.loop.restore_failure) return error.ConnectFailed;
        try saved.validate();
        self.key = saved.key;
        self.rpc = .{};
    }

    pub fn openTemporary(self: *FakeClient, dc: i32, expires_in: u32) !void {
        self.loop.temporary_open_deadline = self.open_deadline;
        try testing.expectEqual(@as(i32, 2), dc);
        try testing.expectEqual(@as(u32, 120), expires_in);
        self.loop.generation += 1;
        self.loop.ticks += self.loop.open_elapsed_ns;
        self.key = makeKey(self.loop.generation + 10);
        self.rpc = .{};
        self.is_temporary = true;
        if (self.loop.open_failure) return error.HandshakeTimeout;
    }

    /// Exercises the real encoder and decrypts the transmitted v1 binding at
    /// the network boundary, validating the actual outer message ID/session.
    pub fn call(self: *FakeClient, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        self.loop.bind_calls += 1;
        try testing.expect(self.is_temporary);
        try testing.expect(self.loop.now() < deadline);
        const message_id = 0x6553f10000000000 + @as(u64, self.loop.generation) * 4;
        var wire: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &wire);
        var writer: zmt.tl.Writer = .{ .output = &wire };
        try query.encodeForMessage(&writer, message_id);
        var reader: zmt.tl.Reader = .{ .input = try writer.written() };
        try testing.expectEqual(@as(u32, 0xcdd42a05), try reader.readInt(u32));
        const permanent_id = try reader.readInt(u64);
        const nonce = try reader.readInt(i64);
        const expires_at = try reader.readInt(i32);
        const encrypted = try reader.readBytes(104);
        try testing.expectEqual(reader.input.len, reader.position);
        try testing.expectEqual(@as(usize, 104), encrypted.len);
        try testing.expectEqual(permanent_id, std.mem.readInt(u64, encrypted[0..8], .little));
        const msg_key = encrypted[8..24].*;
        var keys = zmt.auth.pfs.keysV1(&query.permanent.key.bytes, msg_key, 0);
        defer keys.clear();
        var plain: [80]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        try zmt.crypto.ige.decrypt(&plain, encrypted[24..], keys.key, keys.iv);
        const hash = zmt.crypto.hash.sha1(&.{plain[0..72]});
        try testing.expectEqualSlices(u8, hash[4..20], &msg_key);
        try testing.expectEqual(message_id, std.mem.readInt(u64, plain[16..24], .little));
        try testing.expectEqual(@as(i32, 0), std.mem.readInt(i32, plain[24..28], .little));
        try testing.expectEqual(@as(i32, 40), std.mem.readInt(i32, plain[28..32], .little));
        try testing.expectEqual(@as(u32, 0x75a3f765), std.mem.readInt(u32, plain[32..36], .little));
        try testing.expectEqual(nonce, std.mem.readInt(i64, plain[36..44], .little));
        try testing.expectEqual(self.key.?.id, std.mem.readInt(u64, plain[44..52], .little));
        try testing.expectEqual(permanent_id, std.mem.readInt(u64, plain[52..60], .little));
        try testing.expectEqual(
            self.rpc.?.session.session_id,
            std.mem.readInt(u64, plain[60..68], .little),
        );
        try testing.expectEqual(expires_at, std.mem.readInt(i32, plain[68..72], .little));
        try testing.expectEqual(@as(i32, 1_700_000_120), expires_at);

        self.loop.ticks += self.loop.bind_elapsed_ns;
        switch (self.loop.failure) {
            .unauthorized => return error.AuthorizationExpired,
            .timeout => {
                self.loop.ticks = deadline;
                return error.RpcTimeout;
            },
            .canceled => return error.Canceled,
            else => {},
        }
        const constructor: u32 = switch (self.loop.failure) {
            .rejected => 0xbc799737,
            .malformed => 0x01020304,
            else => 0x997275b5,
        };
        std.mem.writeInt(u32, output[0..4], constructor, .little);
        return output[0..if (self.loop.failure == .truncated) @as(usize, 3) else 4];
    }
};

fn makeKey(byte: u8) zmt.auth.handshake.AuthKey {
    const bytes: [256]u8 = @splat(byte);
    return .{
        .bytes = bytes,
        .id = zmt.crypto.kdf.authKeyId(&bytes),
        .server_salt = 99,
        .dc = 2,
        .server_time = 1_700_000_000,
    };
}

fn savedAuthorization() zmt.auth.saved.Authorization {
    return .{ .key = makeKey(7), .clock_offset_ns = -123456 };
}

const Manager = rotation.Manager(FakeClient);

fn manager(fallback: rotation.Fallback) !Manager {
    var saved = savedAuthorization();
    defer saved.clear();
    return Manager.init(&saved, .{
        .expires_in = 120,
        .rotation_margin_seconds = 20,
        .fallback = fallback,
    });
}

test "rotation binds temporary key and retains independent permanent checkpoint" {
    var loop: FakeLoop = .{};
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try client.openSaved(&controller.permanent);
    try controller.rotate(&client, 500 * ns);
    try controller.requireActive(loop.now());
    try testing.expect(client.is_temporary);
    try testing.expectEqual(@as(usize, 1), loop.bind_calls);
    try testing.expectEqual(@as(?u64, 130 * ns), loop.temporary_open_deadline);
    try testing.expectEqual(@as(?u64, null), client.open_deadline);
    try testing.expect(!controller.needsRotation(109 * ns));
    try testing.expect(controller.needsRotation(110 * ns));
    var checkpoint = controller.permanentAuthorization();
    defer checkpoint.clear();
    try testing.expectEqual(makeKey(7).id, checkpoint.key.id);
    try testing.expectEqual(@as(i64, -123456), checkpoint.clock_offset_ns);
    try testing.expect(checkpoint.key.id != client.key.?.id);
    checkpoint.clear();
    try testing.expectEqual(makeKey(7).id, controller.permanentAuthorization().key.id);
}

test "rotation replaces key at margin and refuses expired traffic" {
    var loop: FakeLoop = .{};
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try controller.rotate(&client, 500 * ns);
    const first_id = client.key.?.id;
    loop.ticks = 110 * ns;
    try controller.rotate(&client, 500 * ns);
    try testing.expect(first_id != client.key.?.id);
    try testing.expectEqual(@as(usize, 2), loop.bind_calls);
    try controller.requireActive(229 * ns);
    try testing.expectError(error.TemporaryKeyExpired, controller.requireActive(230 * ns));
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(231 * ns));
}

test "binding failure restores permanent connection without implicit downgrade" {
    const cases = .{
        .{ Failure.rejected, error.BindingRejected },
        .{ Failure.unauthorized, error.AuthorizationExpired },
        .{ Failure.malformed, error.InvalidBindingResult },
        .{ Failure.truncated, error.InvalidBindingResult },
    };
    inline for (cases) |case| {
        var loop: FakeLoop = .{ .failure = case[0] };
        var client: FakeClient = undefined;
        try client.init(testing.io, &loop, null);
        defer client.close() catch unreachable;
        var controller = try manager(.require_temporary);
        defer controller.clear();
        try testing.expectError(case[1], controller.rotate(&client, 500 * ns));
        try testing.expect(!client.is_temporary);
        try testing.expectEqual(makeKey(7).id, client.key.?.id);
        try testing.expectEqual(@as(usize, 1), loop.bind_calls);
        try testing.expectEqual(@as(usize, 1), loop.saved_opens);
        try testing.expectEqual(@as(?u64, 500 * ns), loop.saved_open_deadline);
        try testing.expectEqual(@as(?u64, null), client.open_deadline);
        try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(loop.now()));
    }
}

test "permanent fallback requires explicit policy after failed binding" {
    var loop: FakeLoop = .{ .failure = .rejected };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try testing.expectError(error.BindingRejected, controller.rotate(&client, 500 * ns));
    try controller.requireActive(loop.now());
    try testing.expect(controller.needsRotation(loop.now()));
}

test "cancellation during binding closes temporary key without reconnecting" {
    var loop: FakeLoop = .{ .failure = .canceled };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try testing.expectError(error.Canceled, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(@as(?zmt.auth.handshake.AuthKey, null), client.key);
    try testing.expectEqual(@as(usize, 0), loop.saved_opens);
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(loop.now()));
}

test "application deadlines are clamped to the monotonic key expiry" {
    var loop: FakeLoop = .{};
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try controller.rotate(&client, 500 * ns);
    try testing.expectEqual(130 * ns, try controller.trafficDeadline(loop.now(), 500 * ns));
    try testing.expectEqual(20 * ns, try controller.trafficDeadline(loop.now(), 20 * ns));
    try testing.expectError(
        error.OperationTimeout,
        controller.trafficDeadline(loop.now(), loop.now()),
    );
    try testing.expectError(
        error.TemporaryKeyExpired,
        controller.trafficDeadline(130 * ns, 500 * ns),
    );
}

test "timeout closes temporary key and retains permanent copy for reconnect" {
    var loop: FakeLoop = .{ .failure = .timeout };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try testing.expectError(error.RpcTimeout, controller.rotate(&client, 30 * ns));
    try testing.expectEqual(@as(?zmt.auth.handshake.AuthKey, null), client.key);
    try testing.expectEqual(@as(usize, 0), loop.saved_opens);
    try testing.expectEqual(makeKey(7).id, controller.permanentAuthorization().key.id);
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(loop.now()));
}

test "handshake and entropy errors wipe failed temporary connection and restore permanent" {
    var loop: FakeLoop = .{ .open_failure = true };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try testing.expectError(error.HandshakeTimeout, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
    loop.open_failure = false;
    client.io = std.Io.failing;
    try testing.expectError(error.EntropyUnavailable, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
    try testing.expectEqual(@as(usize, 0), loop.bind_calls);
}

test "rollback failure keeps permanent material available and manager inactive" {
    var loop: FakeLoop = .{ .failure = .unauthorized, .restore_failure = true };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try testing.expectError(error.RollbackFailed, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(@as(?zmt.auth.handshake.AuthKey, null), client.key);
    try testing.expectEqual(makeKey(7).id, controller.permanentAuthorization().key.id);
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(loop.now()));
}

test "pending requests cancellation and elapsed deadlines prevent rotation" {
    var loop: FakeLoop = .{};
    var stop = std.atomic.Value(bool).init(false);
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, &stop);
    defer client.close() catch unreachable;
    client.key = makeKey(7);
    client.rpc = .{ .pending = 1 };
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try testing.expectError(error.PendingRequests, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
    stop.store(true, .release);
    try testing.expectError(error.Canceled, controller.rotate(&client, 500 * ns));
    stop.store(false, .release);
    try testing.expectError(error.OperationTimeout, controller.rotate(&client, loop.now()));
    try testing.expectEqual(@as(usize, 0), loop.closes);
}

test "long handshakes and binds cannot activate expired or almost expired keys" {
    var loop: FakeLoop = .{ .open_elapsed_ns = 120 * ns };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.require_temporary);
    defer controller.clear();
    try testing.expectError(error.OperationTimeout, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(@as(usize, 0), loop.bind_calls);
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
    loop.open_elapsed_ns = 0;
    loop.bind_elapsed_ns = 100 * ns;
    try testing.expectError(error.InsufficientLifetime, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
}

test "monotonic clock regression invalidates bound keys" {
    var loop: FakeLoop = .{};
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    defer client.close() catch unreachable;
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try controller.rotate(&client, 500 * ns);
    try testing.expectError(error.MonotonicClockRegressed, controller.requireActive(9 * ns));
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(10 * ns));
}

test "close failure leaves client storage intact and prohibits fallback traffic" {
    var loop: FakeLoop = .{ .close_failure = true };
    var client: FakeClient = undefined;
    try client.init(testing.io, &loop, null);
    client.key = makeKey(7);
    var controller = try manager(.allow_permanent);
    defer controller.clear();
    try testing.expectError(error.RollbackFailed, controller.rotate(&client, 500 * ns));
    try testing.expectEqual(makeKey(7).id, client.key.?.id);
    try testing.expectEqual(@as(usize, 0), loop.bind_calls);
    try testing.expectError(error.TemporaryKeyRequired, controller.requireActive(loop.now()));
    loop.close_failure = false;
    try client.close();
}

test "manager clear erases permanent key material and active state" {
    var controller = try manager(.require_temporary);
    controller.clear();
    const cleared: [@sizeOf(Manager)]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &cleared, std.mem.asBytes(&controller));
}

test "rotation validates lifetime and permanent authorization before connecting" {
    var saved = savedAuthorization();
    defer saved.clear();
    try testing.expectError(error.InvalidLifetime, Manager.init(&saved, .{ .expires_in = 0 }));
    try testing.expectError(error.InvalidLifetime, Manager.init(&saved, .{ .expires_in = 30 }));
    try testing.expectError(
        error.InvalidLifetime,
        Manager.init(&saved, .{ .expires_in = 0x80000000 }),
    );
    saved.key.id ^= 1;
    try testing.expectError(
        error.InvalidSavedAuthorization,
        Manager.init(&saved, .{ .expires_in = 120 }),
    );
}
