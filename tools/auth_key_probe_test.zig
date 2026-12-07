//! Offline parsing and authenticated Pong fixtures; no network or credentials.
const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const probe = @import("auth_key_probe.zig");

const handle: mox.types.Handle = .{ .index = 1, .generation = 1 };
const send_id: mox.types.OpId = .{ .index = 1, .generation = 1 };
const read_id: mox.types.OpId = .{ .index = 2, .generation = 1 };

const FakeLoop = struct {
    ticks: u64 = 0,
    sent_bytes: ?usize = null,
    read_pending: bool = false,
    closing: bool = false,

    pub fn now(self: *const FakeLoop) u64 {
        return self.ticks;
    }

    pub fn sendAll(
        self: *FakeLoop,
        _: mox.types.Handle,
        bytes: []const u8,
        _: mox.types.SubmitOptions,
    ) !mox.types.OpId {
        self.sent_bytes = bytes.len;
        return send_id;
    }

    pub fn recv(
        self: *FakeLoop,
        _: mox.types.Handle,
        _: []u8,
        _: mox.types.SubmitOptions,
    ) !mox.types.OpId {
        self.read_pending = true;
        return read_id;
    }

    pub fn close(self: *FakeLoop, _: mox.types.Handle, _: mox.types.CloseMode, _: usize) !void {
        self.closing = true;
    }

    pub fn poll(self: *FakeLoop, output: []mox.types.Completion, wait: mox.types.Wait) !usize {
        if (self.sent_bytes) |bytes| {
            self.sent_bytes = null;
            self.ticks += 1;
            output[0] = .{
                .id = send_id,
                .handle = handle,
                .kind = .send,
                .status = .ok,
                .bytes = bytes,
            };
            return 1;
        }
        if (self.closing) {
            if (self.read_pending) {
                self.read_pending = false;
                output[0] = .{
                    .id = read_id,
                    .handle = handle,
                    .kind = .recv,
                    .status = .canceled,
                };
            } else {
                output[0] = .{ .id = null, .handle = handle, .kind = .close, .status = .ok };
            }
            return 1;
        }
        self.ticks = wait.until;
        return 0;
    }
};

const FixtureClient = driver.ClientWithLimits(FakeLoop, 512, 1024);

/// The fixture key/clock are synthetic; heartbeat itself allocates both wire IDs.
fn initialize(client: *FixtureClient, loop: *FakeLoop) !void {
    try client.init(std.testing.io, loop, null);
    client.handle = handle;
    const bytes: [256]u8 = @splat(7);
    client.key = .{
        .bytes = bytes,
        .id = zmt.crypto.kdf.authKeyId(&bytes),
        .server_salt = 7,
        .dc = 2,
        .server_time = 1000,
    };
    client.rpc = try FixtureClient.Rpc.init(9, 7, 1000, try driver.wallTime(std.testing.io));
    try client.heartbeat();
}

fn feed(client: *FixtureClient, message: zmt.mtproto.service.Message) !void {
    var body: [128]u8 = undefined;
    const encoded = try zmt.mtproto.service.encode(message, &body, .{});
    var ciphertext: [256]u8 = undefined;
    const packet = try zmt.mtproto.encrypted.encode(
        .{
            .auth_key_id = client.key.?.id,
            .header = .{
                .server_salt = 7,
                .session_id = 9,
                .message_id = .{ .value = (@as(u64, 1000) << 32) | 1 },
                .sequence_no = 0,
            },
            .body = encoded,
        },
        &client.key.?.bytes,
        .server_to_client,
        &@as([32]u8, @splat(0x88)),
        &ciphertext,
    );
    var framed: [260]u8 = undefined;
    const wire = try zmt.transport.abridged.encodeFrame(packet, &framed, 512);
    _ = try client.stream.feed(wire);
}

fn finish(client: *FixtureClient) void {
    client.close() catch @panic("offline fixture cleanup failed");
}

test "probe defaults and legacy modes remain compatible" {
    const defaults = try probe.Options.parse(&.{});
    try std.testing.expectEqual(probe.Mode.anonymous, defaults.mode);
    try std.testing.expect(defaults.dc == null);
    try std.testing.expectEqual(@as(u8, 30), defaults.duration_seconds);
    try std.testing.expectEqual(probe.Mode.ping, (try probe.Options.parse(&.{"--ping"})).mode);
    try std.testing.expectEqual(
        probe.Mode.bot_self,
        (try probe.Options.parse(&.{"--bot-self"})).mode,
    );
}

test "probe accepts endpoint and duration bounds with mode in any position" {
    const minimum = try probe.Options.parse(&.{ "--ping", "--dc", "1", "--duration", "1" });
    const maximum = try probe.Options.parse(&.{ "--duration", "120", "--dc", "5", "--bot-self" });
    try std.testing.expectEqual(@as(?i32, 1), minimum.dc);
    try std.testing.expectEqual(@as(u8, 1), minimum.duration_seconds);
    try std.testing.expectEqual(@as(?i32, 5), maximum.dc);
    try std.testing.expectEqual(@as(u8, 120), maximum.duration_seconds);
    try std.testing.expectEqual(probe.Mode.bot_self, maximum.mode);
}

test "probe help requires no client or environment" {
    try std.testing.expect((try probe.Options.parse(&.{"--help"})).help);
    try std.testing.expect((try probe.Options.parse(&.{"-h"})).help);
    try std.testing.expectError(
        error.InvalidArgument,
        probe.Options.parse(&.{ "--help", "--dc", "2" }),
    );
}

test "probe rejects missing unknown duplicate and conflicting arguments" {
    try std.testing.expectError(error.InvalidArgument, probe.Options.parse(&.{"--dc"}));
    try std.testing.expectError(error.InvalidArgument, probe.Options.parse(&.{"--duration"}));
    try std.testing.expectError(
        error.InvalidArgument,
        probe.Options.parse(&.{ "--token", "unused" }),
    );
    try std.testing.expectError(
        error.DuplicateOption,
        probe.Options.parse(&.{ "--dc", "2", "--dc", "3" }),
    );
    try std.testing.expectError(
        error.DuplicateOption,
        probe.Options.parse(&.{ "--duration", "1", "--duration", "2" }),
    );
    try std.testing.expectError(
        error.ConflictingMode,
        probe.Options.parse(&.{ "--ping", "--bot-self" }),
    );
    try std.testing.expectError(
        error.ConflictingMode,
        probe.Options.parse(&.{ "--bot-self", "--ping" }),
    );
    try std.testing.expectError(
        error.ConflictingMode,
        probe.Options.parse(&.{ "--ping", "--ping" }),
    );
}

test "probe rejects invalid numeric bounds before networking" {
    for ([_][]const u8{ "", "0", "6", "-1", "+2", "2x", " 2", "9999999999" }) |dc| {
        try std.testing.expectError(error.InvalidDc, probe.Options.parse(&.{ "--dc", dc }));
    }
    for ([_][]const u8{ "", "0", "121", "-1", "+1", "1.5", "1s", "9999999999" }) |duration| {
        try std.testing.expectError(
            error.InvalidDuration,
            probe.Options.parse(&.{ "--duration", duration }),
        );
    }
}

test "probe accepts authenticated pong for the actual SDK heartbeat and clears keys" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);
    const pending = client.ping.?;
    try feed(&client, .{ .pong = .{ .msg_id = pending.message_id, .ping_id = pending.ping_id } });

    try probe.awaitPong(&client, 100);

    try std.testing.expect(client.ping == null);
    try client.close();
    try std.testing.expect(client.key == null and client.rpc == null and client.handle == null);
    for (client.plaintext) |byte| {
        try std.testing.expectEqual(@as(u8, 0), byte);
    }
}

test "probe rejects authenticated pong with another request message ID" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);
    const pending = client.ping.?;
    try feed(&client, .{ .pong = .{
        .msg_id = pending.message_id + 4,
        .ping_id = pending.ping_id,
    } });

    try std.testing.expectError(error.UnexpectedPong, probe.awaitPong(&client, 100));
    try std.testing.expect(client.ping != null);
}

test "probe rejects authenticated pong with another ping ID" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);
    const pending = client.ping.?;
    try feed(&client, .{ .pong = .{
        .msg_id = pending.message_id,
        .ping_id = pending.ping_id ^ 1,
    } });

    try std.testing.expectError(error.UnexpectedPong, probe.awaitPong(&client, 100));
    try std.testing.expect(client.ping != null);
}

test "probe times out a pending receive and drains it before key erasure" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);

    try std.testing.expectError(error.PongTimeout, probe.awaitPong(&client, 100));
    try std.testing.expectEqual(@as(u64, 100), loop.ticks);
    try std.testing.expect(client.read_id != null);
    try std.testing.expect(client.key != null);
    try client.close();
    try std.testing.expect(client.key == null and client.read_id == null);
}

test "probe never accepts an authenticated acknowledgement as pong" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);
    try feed(&client, .{ .msgs_ack = .{ .bytes = &.{} } });

    try std.testing.expectError(error.PongTimeout, probe.awaitPong(&client, 100));
    try std.testing.expect(client.ping != null);
}

test "probe requires an outstanding heartbeat before accepting any response" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try client.init(std.testing.io, &loop, null);
    defer finish(&client);

    try std.testing.expectError(error.PingNotPending, probe.awaitPong(&client, 100));
}

test "probe rejects pong at the registered heartbeat deadline" {
    var loop: FakeLoop = .{};
    var client: FixtureClient = undefined;
    try initialize(&client, &loop);
    defer finish(&client);
    const pending = client.ping.?;
    try feed(&client, .{ .pong = .{ .msg_id = pending.message_id, .ping_id = pending.ping_id } });
    loop.ticks = pending.deadline;

    try std.testing.expectError(error.PongTimeout, probe.awaitPong(&client, pending.deadline + 1));
    try std.testing.expect(client.ping != null);
}
