//! Deterministic completion-order tests for cancellation and buffer retirement.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const handle: mox.types.Handle = .{ .index = 1, .generation = 2 };
const read_id: mox.types.OpId = .{ .index = 3, .generation = 4 };
const send_id: mox.types.OpId = .{ .index = 5, .generation = 6 };

const FakeLoop = struct {
    ticks: u64 = 0,
    items: [3]mox.types.Completion = undefined,
    count: usize = 0,
    cursor: usize = 0,
    close_calls: usize = 0,
    watch: ?[]const u8 = null,

    pub fn now(self: *const FakeLoop) u64 {
        return self.ticks;
    }

    pub fn close(self: *FakeLoop, actual: mox.types.Handle, mode: mox.types.CloseMode, _: usize) !void {
        try std.testing.expectEqualDeep(handle, actual);
        try std.testing.expectEqual(mox.types.CloseMode.cancel, mode);
        self.close_calls += 1;
    }

    pub fn recv(_: *FakeLoop, _: mox.types.Handle, _: []u8, _: mox.types.SubmitOptions) !mox.types.OpId {
        return read_id;
    }

    pub fn poll(self: *FakeLoop, output: []mox.types.Completion, wait: mox.types.Wait) !usize {
        if (self.watch) |bytes| for (bytes) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
        if (self.cursor == self.count) {
            self.ticks = wait.until;
            return 0;
        }
        output[0] = self.items[self.cursor];
        self.cursor += 1;
        self.ticks += 1;
        return 1;
    }
};

const Client = driver.ClientWithLimits(FakeLoop, 512, 1024);

fn closing() mox.types.Completion {
    return .{ .id = null, .handle = handle, .kind = .close, .status = .ok };
}
fn canceled(id: mox.types.OpId, kind: mox.types.Kind) mox.types.Completion {
    return .{ .id = id, .handle = handle, .kind = kind, .status = .canceled };
}

test "driver drains both directions even when close completes before canceled operations" {
    for (0..3) |close_index| {
        var loop: FakeLoop = .{};
        var client: Client = undefined;
        try client.init(std.testing.io, &loop, null);
        client.handle = handle;
        @memset(&client.rx, 0xaa);
        @memset(&client.tx, 0xaa);
        loop.watch = &client.tx;
        _ = try client.stream.writable();
        client.read_id = read_id;
        client.pending = .{ .id = send_id, .kind = .send, .bytes = 12 };
        loop.items[close_index] = closing();
        loop.items[(close_index + 1) % 3] = canceled(read_id, .recv);
        loop.items[(close_index + 2) % 3] = canceled(send_id, .send);
        loop.count = 3;
        client.key = .{ .bytes = @splat(7), .id = 9, .server_salt = 10, .dc = 5, .server_time = 1000 };
        try client.close();
        try std.testing.expectEqual(@as(usize, 3), loop.cursor);
        try std.testing.expectEqual(@as(usize, 1), loop.close_calls);
        try std.testing.expect(client.handle == null and client.key == null and client.read_id == null and client.pending == null);
        for (client.tx) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    }
}

test "driver poll deadlines retain receive storage and cancellation is drained by close" {
    var flag = std.atomic.Value(bool).init(false);
    var loop: FakeLoop = .{};
    var client: Client = undefined;
    try client.init(std.testing.io, &loop, &flag);
    client.handle = handle;
    @memset(&client.rx, 0xaa);
    try std.testing.expect((try client.next(10)) == null);
    try std.testing.expectEqualDeep(read_id, client.read_id.?);
    try std.testing.expect(client.stream.offered != null);
    flag.store(true, .release);
    try std.testing.expectError(error.Canceled, client.next(20));
    try std.testing.expect(client.read_id != null);
    loop.items[0] = canceled(read_id, .recv);
    loop.items[1] = closing();
    loop.count = 2;
    loop.watch = &client.rx;
    try client.close();
    try std.testing.expect(client.stream.offered == null);
    try std.testing.expectEqual(@as(usize, 2), loop.cursor);
}

test "driver cleanup failures never erase buffers with pending I/O" {
    var loop: FakeLoop = .{};
    var client: Client = undefined;
    try client.init(std.testing.io, &loop, null);
    client.handle = handle;
    @memset(&client.rx, 0xaa);
    @memset(&client.tx, 0xaa);
    _ = try client.stream.writable();
    client.read_id = read_id;
    loop.items[0] = closing();
    loop.items[0].status = .failed;
    loop.count = 1;
    try std.testing.expectError(error.CloseFailed, client.close());
    try std.testing.expect(client.handle != null and client.read_id != null);
    for (client.rx) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
    // Also reject a stale operation generation, without clearing the live one.
    loop.items[1] = canceled(read_id, .recv);
    loop.items[1].id.?.generation += 1;
    loop.count = 2;
    try std.testing.expectError(error.UnexpectedCompletion, client.close());
    try std.testing.expect(client.read_id != null);
    for (client.tx) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
}

test "driver validates numeric migration targets without exposing RPC text" {
    try std.testing.expectEqual(@as(?i32, 5), Client.migrationTarget(.{ .code = 303, .message = "USER_MIGRATE_5" }));
    for ([_][]const u8{ "USER_MIGRATE_0", "USER_MIGRATE_6", "USER_MIGRATE_5junk", "USER_MIGRATE_-1" }) |message| {
        try std.testing.expect(Client.migrationTarget(.{ .code = 303, .message = message }) == null);
    }
    try std.testing.expect(Client.migrationTarget(.{ .code = 400, .message = "USER_MIGRATE_5" }) == null);
}

test "driver bounds numeric flood waits and does not interpret arbitrary RPC text" {
    try std.testing.expectEqual(@as(?u32, 60), Client.retryAfter(.{ .code = 420, .message = "FLOOD_WAIT_60" }));
    for ([_][]const u8{ "FLOOD_WAIT_0", "FLOOD_WAIT_86401", "FLOOD_WAIT_-1", "FLOOD_WAIT_60junk" }) |message| {
        try std.testing.expect(Client.retryAfter(.{ .code = 420, .message = message }) == null);
    }
    try std.testing.expect(Client.retryAfter(.{ .code = 400, .message = "FLOOD_WAIT_60" }) == null);
}

test "saved authorization copies current salt and clock state without retaining session IDs" {
    var loop: FakeLoop = .{};
    var client: Client = undefined;
    try client.init(std.testing.io, &loop, null);
    const key: [256]u8 = @splat(7);
    client.key = .{ .bytes = key, .id = zmt.crypto.kdf.authKeyId(&key), .server_salt = 1, .dc = 5, .server_time = 1000 };
    const now = try driver.wallTime(std.testing.io);
    client.rpc = try Client.Rpc.init(9, 88, now.unix_seconds, now);
    client.rpc.?.session.offset_ns = 123;
    var saved = client.savedAuthorization().?;
    try saved.validate();
    try std.testing.expectEqual(@as(u64, 88), saved.key.server_salt);
    try std.testing.expectEqual(@as(i64, 123), saved.clock_offset_ns);
    saved.clear();
    try std.testing.expectEqualSlices(u8, &key, &client.key.?.bytes);
    try client.close();
}

test "driver heartbeat confirms both correlation IDs and enforces the pong deadline" {
    for (0..4) |case| {
        var loop: FakeLoop = .{};
        var client: Client = undefined;
        try client.init(std.testing.io, &loop, null);
        defer client.close() catch @panic("fake client cleanup failed");
        const key: [256]u8 = @splat(7);
        const key_id = zmt.crypto.kdf.authKeyId(&key);
        client.key = .{ .bytes = key, .id = key_id, .server_salt = 7, .dc = 5, .server_time = 1000 };
        client.rpc = try Client.Rpc.init(9, 7, 1000, try driver.wallTime(std.testing.io));
        client.ping = .{ .message_id = 4, .ping_id = 123, .deadline = 100 };
        var body_storage: [32]u8 = undefined;
        const body = try zmt.mtproto.service.encode(.{ .pong = .{ .msg_id = if (case == 1) 8 else 4, .ping_id = if (case == 2) 124 else 123 } }, &body_storage, .{});
        var ciphertext: [256]u8 = undefined;
        const packet = try zmt.mtproto.encrypted.encode(.{
            .auth_key_id = key_id,
            .header = .{ .server_salt = 7, .session_id = 9, .message_id = .{ .value = (@as(u64, 1000) << 32) | 1 }, .sequence_no = 0 },
            .body = body,
        }, &key, .server_to_client, &@as([32]u8, @splat(0x88)), &ciphertext);
        var framed: [260]u8 = undefined;
        const wire = try zmt.transport.abridged.encodeFrame(packet, &framed, 512);
        _ = try client.stream.feed(wire);
        if (case == 3) loop.ticks = 100;
        if (case == 0) {
            try std.testing.expectEqual(@as(usize, 1), (try client.next(200)).?.len);
            try std.testing.expect(client.ping == null);
        } else {
            try std.testing.expectError(if (case == 3) error.PingTimeout else error.UnexpectedPong, client.next(200));
            try std.testing.expect(client.ping != null);
            try std.testing.expect(client.broken);
        }
    }
}
