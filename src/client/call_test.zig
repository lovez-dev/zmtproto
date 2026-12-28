//! Offline encrypted RPC over actual loopback TCP; no Telegram traffic.
const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const integration = @import("zmtproto_mox");
const queries = @import("query_fixture.zig");
const writes = @import("message_fixture.zig");
const transfers = @import("media_fixture.zig");
const social = @import("social_fixture.zig");
const interactions = @import("interaction_fixture.zig");
const dialog_state = @import("dialog_state_fixture.zig");
const organization = @import("organization_fixture.zig");
const rich = @import("rich_fixture.zig");
const accounts = @import("account_fixture.zig");
const community = @import("community_fixture.zig");
const Loop = mox.DefaultLoop;
const Client = integration.ClientWithLimits(Loop, 4096, 8192);
const auth_key: [256]u8 = @splat(0x5a);
const salt: u64 = 7;
const session_id: u64 = 9;

test {
    _ = @import("proxy_fixture.zig");
}

fn finish(loop: *Loop) !void {
    try loop.shutdown();
    var completions: [16]mox.types.Completion = undefined;
    const deadline = loop.now() + 5 * std.time.ns_per_s;
    while (true) {
        const stats = loop.stats();
        if (stats.active_operations == 0 and stats.active_resources == 0 and
            stats.inbox.queued == 0 and stats.inbox.active_producers == 0) break;
        if (loop.now() >= deadline) return error.ShutdownTimeout;
        _ = try loop.poll(&completions, .{ .until = deadline });
    }
    try loop.deinit();
}

fn completion(loop: *Loop, deadline: u64) !mox.types.Completion {
    var output: [1]mox.types.Completion = undefined;
    while (loop.now() < deadline) {
        if (try loop.poll(&output, .{ .until = deadline }) != 0) {
            if (output[0].status != .ok) return error.UnexpectedIoFailure;
            return output[0];
        }
    }
    return error.IoTimeout;
}

const Fixture = struct {
    client_loop: Loop,
    server_loop: Loop,
    client: Client,
    peer: mox.types.Handle,
    stop: std.atomic.Value(bool) = .init(false),

    fn init(self: *Fixture) !void {
        self.stop = .init(false);
        const options: mox.types.Options = .{
            .operations = 16,
            .resources = 4,
            .events = 16,
            .inbox = 16,
            .file_threads = 0,
        };
        try self.client_loop.init(mox.mem.PageAllocator.allocator(), options);
        errdefer finish(&self.client_loop) catch @panic("client loop cleanup failed");
        try self.server_loop.init(mox.mem.PageAllocator.allocator(), options);
        errdefer finish(&self.server_loop) catch @panic("server loop cleanup failed");
        const listener = try self.server_loop.listen(mox.types.Address.loopback(0), 1);
        _ = try self.server_loop.accept(listener, .{});
        // Submit accept before connecting, but do not block waiting for it.
        var empty: [1]mox.types.Completion = undefined;
        _ = try self.server_loop.poll(&empty, .none);
        const handle = try self.client_loop.openTcp(.ipv4);
        const deadline = self.client_loop.now() + 5 * std.time.ns_per_s;
        _ = try self.client_loop.connect(handle, try self.server_loop.localAddress(listener), .{ .deadline = deadline });
        try std.testing.expectEqual(mox.types.Kind.connect, (try completion(&self.client_loop, deadline)).kind);
        const accepted = try completion(&self.server_loop, deadline);
        self.peer = accepted.accepted orelse return error.AcceptMissing;
        try self.client.init(std.testing.io, &self.client_loop, &self.stop);
        self.client.handle = handle;
        const time = try integration.wallTime(std.testing.io);
        self.client.key = .{
            .bytes = auth_key,
            .id = zmt.crypto.kdf.authKeyId(&auth_key),
            .dc = 2,
            .server_salt = salt,
            .server_time = @intCast(time.unix_seconds),
        };
        self.client.rpc = try Client.Rpc.init(session_id, salt, time.unix_seconds, time);
    }

    fn close(self: *Fixture) !void {
        try self.client.close();
        try finish(&self.client_loop);
        try finish(&self.server_loop);
    }

    fn readRequest(self: *Fixture, expected_message_id: u64, permanent: ?*const zmt.auth.saved.Authorization) !void {
        const deadline = self.server_loop.now() + 5 * std.time.ns_per_s;
        var prefix: [1]u8 = undefined;
        _ = try self.server_loop.recvExact(self.peer, &prefix, .{ .deadline = deadline });
        _ = try completion(&self.server_loop, deadline);
        if (prefix[0] >= 0x7f) return error.UnexpectedFrame;
        const length = @as(usize, prefix[0]) * 4;
        var packet: [1024]u8 = undefined;
        _ = try self.server_loop.recvExact(self.peer, packet[0..length], .{ .deadline = deadline });
        _ = try completion(&self.server_loop, deadline);
        var plaintext: [1024]u8 = undefined;
        const decoded = try zmt.mtproto.encrypted.decode(packet[0..length], &auth_key, zmt.crypto.kdf.authKeyId(&auth_key), &plaintext, .{
            .direction = .client_to_server,
            .expected_salt = salt,
            .expected_session = session_id,
            .server_time = (try integration.wallTime(std.testing.io)).unix_seconds,
        });
        try std.testing.expectEqual(expected_message_id, decoded.header.message_id.value);
        if (permanent) |saved| {
            const binding = try zmt.api.full.AuthBindTempAuthKey.decode(decoded.body, .{});
            try std.testing.expectEqual(@as(i64, @bitCast(saved.key.id)), binding.perm_auth_key_id);
            const message = binding.encrypted_message;
            try std.testing.expectEqual(@as(usize, 104), message.len);
            var material = zmt.auth.pfs.keysV1(&saved.key.bytes, message[8..24].*, 0);
            defer material.clear();
            var inner: [80]u8 = undefined;
            defer std.crypto.secureZero(u8, &inner);
            try zmt.crypto.ige.decrypt(&inner, message[24..], material.key, material.iv);
            try std.testing.expectEqual(expected_message_id, std.mem.readInt(u64, inner[16..24], .little));
            return;
        }
        var reader: zmt.tl.Reader = .{ .input = decoded.body };
        try std.testing.expectEqual(@as(u32, 0x12345678), try reader.readInt(u32));
        try std.testing.expectEqual(expected_message_id, try reader.readInt(u64));
        try reader.finish();
    }
};

const Reply = struct {
    fixture: *Fixture,
    observed: *u64,
    rpc_error: ?struct { code: i32, message: []const u8 } = null,
    updates: bool = false,
    silent: bool = false,
    result_tag: u32 = 0x997275b5,
    wrapped_join: bool = false,

    // This is the same specialized encoder contract used by PFS BindingQuery.
    pub fn encodeForMessage(self: @This(), writer: *zmt.tl.Writer, request_id: u64) !void {
        self.observed.* = request_id;
        try writer.writeInt(u32, 0x12345678);
        try writer.writeInt(u64, request_id);
        if (self.silent) return;
        var result_storage: [512]u8 = undefined;
        var result_writer: zmt.tl.Writer = .{ .output = &result_storage };
        if (self.rpc_error) |failure| {
            try result_writer.writeInt(u32, 0x2144ca19);
            try result_writer.writeInt(i32, failure.code);
            try result_writer.writeString(failure.message);
        } else {
            if (self.wrapped_join)
                try result_writer.writeInt(
                    u32,
                    zmt.api.constructor_ids.@"messages.chatInviteJoinResultOk",
                );
            try result_writer.writeInt(u32, self.result_tag);
        }
        var rpc_storage: [1024]u8 = undefined;
        const rpc_body = try zmt.mtproto.service.encode(.{ .rpc_result = .{
            .request_message_id = request_id,
            .result = try result_writer.written(),
        } }, &rpc_storage, .{});
        const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
        const base_id = (@as(u64, seconds) << 32) | 1;
        var container: [2048]u8 = undefined;
        var body: []const u8 = rpc_body;
        if (self.updates) {
            var container_writer: zmt.tl.Writer = .{ .output = &container };
            try container_writer.writeInt(u32, 0x73f1f8dc);
            try container_writer.writeInt(i32, 2);
            try container_writer.writeInt(u64, base_id);
            try container_writer.writeInt(i32, 1);
            try container_writer.writeInt(i32, @intCast(rpc_body.len));
            @memcpy(container[container_writer.position..][0..rpc_body.len], rpc_body);
            container_writer.position += rpc_body.len;
            try container_writer.writeInt(u64, base_id + 4);
            try container_writer.writeInt(i32, 3);
            try container_writer.writeInt(i32, 4);
            try container_writer.writeInt(u32, 0xe317af7e); // updatesTooLong
            body = try container_writer.written();
        }
        var encrypted_storage: [4096]u8 = undefined;
        const encrypted = try zmt.mtproto.encrypted.encode(.{
            .auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key),
            .header = .{
                .server_salt = salt,
                .session_id = session_id,
                .message_id = .{ .value = if (self.updates) base_id + 8 else base_id },
                .sequence_no = if (self.updates) 4 else 1,
            },
            .body = body,
        }, &auth_key, .server_to_client, &@as([32]u8, @splat(0x88)), &encrypted_storage);
        var framed: [4100]u8 = undefined;
        const frame = try zmt.transport.abridged.encodeFrame(encrypted, &framed, 4096);
        const deadline = self.fixture.server_loop.now() + 5 * std.time.ns_per_s;
        _ = try self.fixture.server_loop.sendAll(self.fixture.peer, frame, .{ .deadline = deadline });
        try std.testing.expectEqual(mox.types.Kind.send, (try completion(&self.fixture.server_loop, deadline)).kind);
    }
};

test "the client retains only three frame-sized areas plus the expansion area" {
    const larger = integration.ClientWithLimits(Loop, 8192, 8192);
    try std.testing.expect(@sizeOf(larger) - @sizeOf(Client) <= 3 * 4096);
}

test "an incomplete TL request clears the staging buffer without sending" {
    const Invalid = struct {
        pub fn encode(_: @This(), writer: *zmt.tl.Writer) !void {
            try writer.writeInt(u32, 0xfedcba98);
            return error.InvalidTestRequest;
        }
    };
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    try std.testing.expectError(error.InvalidTestRequest, client.request(Invalid{}, client.now() + std.time.ns_per_s));
    try std.testing.expect(std.mem.allEqual(u8, &client.tx, 0));
    try std.testing.expect(!client.broken and client.rpc.?.pendingCount() == 0);
    try expectNoClientBytes(&fixture);
}

test "cancellation after encoding retires the unsent RPC before close" {
    const Cancel = struct {
        stop: *std.atomic.Value(bool),

        pub fn encode(self: @This(), writer: *zmt.tl.Writer) !void {
            try writer.writeInt(u32, 0x12345678);
            self.stop.store(true, .release);
        }
    };
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    const query = Cancel{ .stop = &fixture.stop };

    const deadline = client.now() + std.time.ns_per_s;
    try std.testing.expectError(error.Canceled, client.request(query, deadline));
    try std.testing.expect(client.broken);
    try std.testing.expectEqual(0, client.rpc.?.pendingCount());
    try std.testing.expect(std.mem.allEqual(u8, &client.tx, 0));
    try expectNoClientBytes(&fixture);
}

test "failed raw request retires only its own RPC and preserves earlier waits" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    const deadline = client.now() + 5 * std.time.ns_per_s;
    var observed: u64 = 0;
    const query = Reply{ .fixture = &fixture, .observed = &observed, .silent = true };
    const first = try client.request(query, deadline);
    try fixture.readRequest(first, null);

    try std.testing.expectError(error.InvalidBodyLength, client.requestBody("bad", deadline));
    try std.testing.expect(client.broken);
    try std.testing.expectEqual(1, client.rpc.?.pendingCount());
    try client.rpc.?.cancel(first, client.now());
    try std.testing.expectEqual(0, client.rpc.?.pendingCount());
    try expectNoClientBytes(&fixture);
}

test "loopback call correlates actual allocated PFS-style ID copies response and exposes notifications" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var output: [64]u8 = undefined;
    var observed: u64 = 0;
    const result = try fixture.client.call(Reply{ .fixture = &fixture, .observed = &observed, .updates = true }, &output, fixture.client.now() + 5 * std.time.ns_per_s);
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, result);
    try fixture.readRequest(observed, null);
    try std.testing.expect(fixture.client.notifications_pending);
    try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
    try std.testing.expect(std.mem.allEqual(u8, &fixture.client.tx, 0));
    @memset(&fixture.client.plaintext, 0);
    @memset(&fixture.client.expanded, 0);
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, result);
    fixture.client.is_temporary = true;
    fixture.client.temporary_deadline = fixture.client.now() + 60 * std.time.ns_per_s;
    try std.testing.expect(fixture.client.savedAuthorization() == null);
}

test "loopback call exposes migration flood and authorization RPC errors without automatic resends" {
    const cases = [_]struct { code: i32, message: []const u8, expected: anyerror }{
        .{ .code = 303, .message = "FILE_MIGRATE_3", .expected = error.DcMigration },
        .{ .code = 420, .message = "FLOOD_WAIT_30", .expected = error.FloodWait },
        .{ .code = 401, .message = "AUTH_KEY_UNREGISTERED", .expected = error.AuthorizationExpired },
        .{ .code = 400, .message = "BAD_REQUEST", .expected = error.RpcError },
    };
    for (cases) |case| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        var output: [64]u8 = undefined;
        var observed: u64 = 0;
        try std.testing.expectError(case.expected, fixture.client.call(Reply{
            .fixture = &fixture,
            .observed = &observed,
            .rpc_error = .{ .code = case.code, .message = case.message },
        }, &output, fixture.client.now() + 5 * std.time.ns_per_s));
        try std.testing.expectEqual(@as(?i32, case.code), fixture.client.last_rpc_error);
        try std.testing.expectEqualStrings(case.message, fixture.client.rpc_error_text[0..fixture.client.rpc_error_text_len]);
        try fixture.readRequest(observed, null);
        try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
    }
}

test "loopback timeout retires local RPC and close drains active receive after cancellation" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var output: [64]u8 = undefined;
    var observed: u64 = 0;
    try std.testing.expectError(error.RpcTimeout, fixture.client.call(Reply{
        .fixture = &fixture,
        .observed = &observed,
        .silent = true,
    }, &output, fixture.client.now() + 20 * std.time.ns_per_ms));
    try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
    try std.testing.expect(fixture.client.read_id != null);
    fixture.stop.store(true, .release);
    try std.testing.expectError(error.Canceled, fixture.client.call(Reply{
        .fixture = &fixture,
        .observed = &observed,
        .silent = true,
    }, &output, fixture.client.now() + std.time.ns_per_s));
}

const BindReply = struct {
    binding: integration.key_rotation.BindingQuery,
    reply: Reply,
    pub fn encodeForMessage(self: @This(), writer: *zmt.tl.Writer, message_id: u64) !void {
        try self.binding.encodeForMessage(writer, message_id);
        var unused: [16]u8 = undefined;
        var response_writer: zmt.tl.Writer = .{ .output = &unused };
        try self.reply.encodeForMessage(&response_writer, message_id);
    }
};

test "actual PFS BindingQuery ciphertext embeds the real sent RPC message ID" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    fixture.client.is_temporary = true;
    fixture.client.temporary_deadline = fixture.client.now() + 60 * std.time.ns_per_s;
    var permanent = fixture.client.savedAuthorization();
    try std.testing.expect(permanent == null);
    const bytes: [256]u8 = @splat(0x73);
    permanent = .{ .key = .{
        .bytes = bytes,
        .id = zmt.crypto.kdf.authKeyId(&bytes),
        .dc = 2,
        .server_salt = salt,
        .server_time = fixture.client.key.?.server_time,
    }, .clock_offset_ns = 0 };
    defer permanent.?.clear();
    var observed: u64 = 0;
    var output: [4]u8 = undefined;
    const result = try fixture.client.call(BindReply{
        .binding = .{
            .permanent = &permanent.?,
            .inner = .{
                .nonce = 101,
                .temp_auth_key_id = @bitCast(fixture.client.key.?.id),
                .perm_auth_key_id = @bitCast(permanent.?.key.id),
                .temp_session_id = @bitCast(session_id),
                .expires_at = fixture.client.key.?.server_time + 3600,
            },
            .random16 = @splat(0x61),
            .padding = @splat(0x62),
        },
        .reply = .{ .fixture = &fixture, .observed = &observed },
    }, &output, fixture.client.now() + 5 * std.time.ns_per_s);
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, result);
    try fixture.readRequest(observed, &permanent.?);
}

test "production client guards every encrypted send after temporary expiry and clears role state" {
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("loop cleanup failed");
    const client = try std.testing.allocator.create(integration.Client);
    defer std.testing.allocator.destroy(client);
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("client cleanup failed");
    const time = try integration.wallTime(std.testing.io);
    client.key = .{
        .bytes = auth_key,
        .id = zmt.crypto.kdf.authKeyId(&auth_key),
        .dc = 2,
        .server_salt = salt,
        .server_time = @intCast(time.unix_seconds),
    };
    client.rpc = try integration.Client.Rpc.init(session_id, salt, time.unix_seconds, time);
    client.is_temporary = true;
    client.temporary_deadline = loop.now();
    const deadline = loop.now() + std.time.ns_per_s;
    const body = [_]u8{ 0xb5, 0x75, 0x72, 0x99 };
    var output: [16]u8 = undefined;
    try std.testing.expectError(error.TemporaryKeyExpired, client.call(zmt.api.full.HelpGetNearestDc{}, &output, deadline));
    try std.testing.expectError(error.TemporaryKeyExpired, client.requestBody(&body, deadline));
    try std.testing.expectError(error.TemporaryKeyExpired, client.sendService(.{
        .server_salt = salt,
        .session_id = session_id,
        .message_id = .{ .value = @as(u64, time.unix_seconds) << 32 },
        .sequence_no = 0,
    }, &body, deadline));
    try std.testing.expectError(error.TemporaryKeyExpired, client.heartbeat());
    try std.testing.expectError(error.TemporaryKeyExpired, client.acknowledge());
    try std.testing.expectError(error.TemporaryKeyExpired, client.next(deadline));
    try std.testing.expectEqual(@as(usize, 0), client.rpc.?.pendingCount());
    try std.testing.expectEqual(@as(usize, 0), loop.stats().active_operations);
    try std.testing.expect(client.savedAuthorization() == null);
    client.role = .cdn;
    client.media_only = true;
    try client.close();
    try std.testing.expect(!client.is_temporary and client.temporary_deadline == null);
    try std.testing.expect(!client.media_only);
    try std.testing.expectEqual(integration.Client.Role.control, client.role);
}

test "user login cancellation leaves a real control client without a pending RPC" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    fixture.stop.store(true, .release);
    const deadline = client.now() + std.time.ns_per_s;
    var scratch: [1024]u8 = @splat(0xaa);
    var login: zmt.auth.user.Login = .{};
    defer login.clear();
    const start: zmt.auth.user.Start = .{
        .init = .{
            .api_id = 42,
            .device_model = "test",
            .system_version = "test",
            .app_version = "test",
        },
        .api_hash = &@as([32]u8, @splat('0')),
        .phone = "+12025550123",
    };
    try std.testing.expectError(error.Canceled, login.sendCode(client, start, &scratch, deadline));
    try std.testing.expect(login.state == .closed and client.account_id == null);
    try std.testing.expect(std.mem.allEqual(u8, &scratch, 0));
    try std.testing.expectEqual(@as(usize, 0), client.rpc.?.pendingCount());
    try std.testing.expectError(
        error.InvalidLoginState,
        login.signIn(client, "00000", &scratch, deadline),
    );
    try std.testing.expectError(
        error.InvalidLoginState,
        login.checkPassword(client, "test-only", &scratch, deadline),
    );
    try std.testing.expectError(error.InvalidLoginState, login.snapshot(client));
    try std.testing.expectError(error.InvalidLoginState, login.logOut(client, &scratch, deadline));
    var saved: zmt.auth.user_store.Snapshot = .{
        .api_id = start.init.api_id,
        .user_id = 7,
        .authorization = client.savedAuthorization().?,
    };
    defer saved.clear();
    var restore: zmt.auth.user.Login = .{};
    try std.testing.expectError(
        error.InvalidLoginState,
        restore.restore(client, start.init, &saved, &scratch, deadline),
    );
    try expectNoClientBytes(&fixture);
}

test "concrete MoxBackend router calls and migration compile and cancel before network submission" {
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("loop cleanup failed");
    var stop = std.atomic.Value(bool).init(true);
    const client = try std.testing.allocator.create(integration.Client);
    defer std.testing.allocator.destroy(client);
    try client.init(std.testing.io, &loop, &stop);
    defer client.close() catch @panic("client cleanup failed");
    const time = try integration.wallTime(std.testing.io);
    client.key = .{
        .bytes = auth_key,
        .id = zmt.crypto.kdf.authKeyId(&auth_key),
        .dc = 2,
        .server_salt = salt,
        .server_time = @intCast(time.unix_seconds),
    };
    client.rpc = try integration.Client.Rpc.init(session_id, salt, time.unix_seconds, time);
    var router = try integration.Router.init(std.testing.allocator, client, .{
        .api_id = 123,
        .max_connections = 1,
        .stop = &stop,
    });
    defer router.close() catch @panic("router cleanup failed");
    var output: [64]u8 = undefined;
    const deadline = loop.now() + std.time.ns_per_s;
    try std.testing.expectError(error.Canceled, router.call(3, zmt.api.full.HelpGetNearestDc{}, &output, deadline));
    try std.testing.expectError(error.Canceled, router.call(3, zmt.api.full.UploadSaveFilePart{
        .file_id = 81,
        .file_part = 1,
        .bytes = "abcd",
    }, &output, deadline));
    try std.testing.expectError(error.Canceled, router.callControl(zmt.api.full.HelpGetNearestDc{}, &output, deadline));
    try std.testing.expectError(error.Canceled, router.refresh(deadline));
    try client.migrateAuthorization(2, 123, deadline);
    const backend = integration.router.MoxBackend;
    const owned = try backend.create(std.testing.allocator, client, &stop);
    defer backend.destroy(std.testing.allocator, owned) catch @panic("backend cleanup failed");
    try std.testing.expectError(error.Canceled, backend.open(owned, .{
        .dc = 3,
        .address = mox.types.Address.loopback(9),
    }, .control, null, deadline));
}

const LargeServer = struct {
    port: std.atomic.Value(u16) = .init(0),
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    payload: []const u8,
    cipher: []u8,
    plaintext: []u8,
    result: []u8,
    body: []u8,
    frame: []u8,
    responses: usize = 0,

    fn entry(self: *LargeServer) void {
        self.run() catch |err| {
            self.failure = err;
        };
        self.done.store(true, .release);
    }

    fn receive(self: *LargeServer, loop: *Loop, peer: mox.types.Handle, deadline: u64) !zmt.mtproto.encrypted.View {
        var prefix: [4]u8 = undefined;
        _ = try loop.recvExact(peer, prefix[0..1], .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        var words: usize = prefix[0];
        if (prefix[0] == 0x7f) {
            _ = try loop.recvExact(peer, prefix[1..4], .{ .deadline = deadline });
            _ = try completion(loop, deadline);
            words = @as(usize, prefix[1]) | (@as(usize, prefix[2]) << 8) | (@as(usize, prefix[3]) << 16);
        }
        const length = words * 4;
        if (length > self.cipher.len) return error.FrameTooLarge;
        _ = try loop.recvExact(peer, self.cipher[0..length], .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        return zmt.mtproto.encrypted.decode(self.cipher[0..length], &auth_key, zmt.crypto.kdf.authKeyId(&auth_key), self.plaintext, .{
            .direction = .client_to_server,
            .expected_salt = salt,
            .expected_session = session_id,
            .server_time = (try integration.wallTime(std.testing.io)).unix_seconds,
        });
    }

    fn run(self: *LargeServer) !void {
        var loop: Loop = undefined;
        try loop.init(mox.mem.PageAllocator.allocator(), .{
            .operations = 16,
            .resources = 4,
            .events = 16,
            .inbox = 16,
            .file_threads = 0,
        });
        defer finish(&loop) catch @panic("large server cleanup failed");
        const listener = try loop.listen(mox.types.Address.loopback(0), 1);
        self.port.store((try loop.localAddress(listener)).port, .release);
        const deadline = loop.now() + 15 * std.time.ns_per_s;
        _ = try loop.accept(listener, .{ .deadline = deadline });
        const accepted = try completion(&loop, deadline);
        const peer = accepted.accepted orelse return error.AcceptMissing;
        // ACKs interleave with the two concrete API requests.
        for (0..8) |_| {
            const request = try self.receive(&loop, peer, deadline);
            const id = std.mem.readInt(u32, request.body[0..4], .little);
            if (id == 0x62d6b459) {
                if (self.responses == 2) return;
                continue;
            }
            var result_writer: zmt.tl.Writer = .{ .output = self.result };
            if (id == zmt.api.full.UploadSaveFilePart.constructor_id) {
                const part = try zmt.api.full.UploadSaveFilePart.decode(request.body, .{ .max_blob_bytes = 1024 * 1024 });
                if (part.file_id != 81 or part.file_part != 2 or
                    !std.mem.eql(u8, part.bytes, self.payload[0 .. 512 * 1024])) return error.IncorrectUpload;
                try result_writer.writeInt(u32, 0x997275b5);
            } else if (id == zmt.api.full.UploadGetFile.constructor_id) {
                const query = try zmt.api.full.UploadGetFile.decode(request.body, .{});
                if (query.limit != 1024 * 1024) return error.IncorrectDownload;
                try (zmt.api.full.UploadFile{ .file = .{
                    .type = .{ .fileUnknown = .{} },
                    .mtime = 0,
                    .bytes = self.payload,
                } }).encodeWithLimits(&result_writer, .{ .max_blob_bytes = 1024 * 1024 });
            } else return error.UnexpectedRequest;
            const request_id = request.header.message_id.value;
            const rpc = try zmt.mtproto.service.encode(.{ .rpc_result = .{
                .request_message_id = request_id,
                .result = try result_writer.written(),
            } }, self.body, .{ .max_body_bytes = self.body.len });
            const time = try integration.wallTime(std.testing.io);
            const encrypted = try zmt.mtproto.encrypted.encode(.{
                .auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key),
                .header = .{
                    .server_salt = salt,
                    .session_id = session_id,
                    .message_id = .{ .value = (@as(u64, time.unix_seconds) << 32) | (1 + 4 * self.responses) },
                    .sequence_no = @intCast(1 + 2 * self.responses),
                },
                .body = rpc,
            }, &auth_key, .server_to_client, &@as([32]u8, @splat(0x88)), self.cipher);
            const frame = try zmt.transport.abridged.encodeFrame(encrypted, self.frame, self.cipher.len);
            _ = try loop.sendAll(peer, frame, .{ .deadline = deadline });
            _ = try completion(&loop, deadline);
            self.responses += 1;
        }
        return error.TooManyFrames;
    }
};

test "production Router uploads 512 KiB and receives a full 1 MiB file through actual loopback TCP" {
    const allocator = std.testing.allocator;
    const capacity = 1024 * 1024 + 16 * 1024;
    const payload = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(payload);
    @memset(payload, 0x73);
    const cipher = try allocator.alloc(u8, capacity);
    defer allocator.free(cipher);
    const plaintext = try allocator.alloc(u8, capacity);
    defer allocator.free(plaintext);
    const result_storage = try allocator.alloc(u8, capacity);
    defer allocator.free(result_storage);
    const body_storage = try allocator.alloc(u8, capacity);
    defer allocator.free(body_storage);
    const frame = try allocator.alloc(u8, capacity + 4);
    defer allocator.free(frame);
    var server: LargeServer = .{
        .payload = payload,
        .cipher = cipher,
        .plaintext = plaintext,
        .result = result_storage,
        .body = body_storage,
        .frame = frame,
    };
    const thread = try std.Thread.spawn(.{}, LargeServer.entry, .{&server});
    defer thread.join();
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("large client loop cleanup failed");
    const deadline = loop.now() + 15 * std.time.ns_per_s;
    while (server.port.load(.acquire) == 0) {
        if (server.done.load(.acquire)) return error.ServerStartupFailed;
        if (loop.now() >= deadline) return error.ServerStartupTimeout;
        try std.Thread.yield();
    }
    const client = try allocator.create(integration.Client);
    defer allocator.destroy(client);
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("large client cleanup failed");
    const handle = try loop.openTcp(.ipv4);
    _ = try loop.connect(handle, mox.types.Address.loopback(server.port.load(.acquire)), .{ .deadline = deadline });
    _ = try completion(&loop, deadline);
    client.handle = handle;
    const time = try integration.wallTime(std.testing.io);
    client.key = .{
        .bytes = auth_key,
        .id = zmt.crypto.kdf.authKeyId(&auth_key),
        .dc = 2,
        .server_salt = salt,
        .server_time = @intCast(time.unix_seconds),
    };
    client.rpc = try integration.Client.Rpc.init(session_id, salt, time.unix_seconds, time);
    var router = try integration.Router.init(allocator, client, .{ .api_id = 123 });
    defer router.close() catch @panic("large router cleanup failed");
    const output = try allocator.alloc(u8, capacity);
    defer allocator.free(output);
    const uploaded = try router.call(2, zmt.api.upload.SaveFilePart{
        .file_id = 81,
        .file_part = 2,
        .bytes = payload[0 .. 512 * 1024],
    }, output, deadline);
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, uploaded);
    const downloaded = try router.call(2, zmt.api.full.UploadGetFile{
        .flags = 0,
        .location = .{ .inputDocumentFileLocation = .{
            .id = 81,
            .access_hash = 1,
            .file_reference = "reference",
            .thumb_size = "",
        } },
        .offset = 0,
        .limit = 1024 * 1024,
    }, output, deadline);
    const file = try zmt.api.full.UploadFile.decode(downloaded, .{ .max_blob_bytes = 1024 * 1024 });
    try std.testing.expect(file == .file);
    try std.testing.expectEqualSlices(u8, payload, file.file.bytes);
    // Acquire synchronizes the thread's response count/error fields before reads.
    while (!server.done.load(.acquire)) {
        if (loop.now() >= deadline) return error.ServerFinishTimeout;
        try std.Thread.yield();
    }
    if (server.failure) |failure| return failure;
    try std.testing.expectEqual(@as(usize, 2), server.responses);
}

const ConcreteFileCalls = struct {
    fn upload(router: *integration.Router, io: std.Io, source: std.Io.File, lanes: []integration.files.Lane, options: integration.files.UploadOptions) anyerror!integration.files.Uploaded {
        return integration.files.uploadFile(router, io, source, lanes, options);
    }

    fn download(router: *integration.Router, io: std.Io, dir: std.Io.Dir, target: []const u8, partial: []const u8, buffers: integration.files.DownloadBuffers, options: integration.files.DownloadOptions) anyerror!integration.files.DownloadState {
        return integration.files.downloadFile(router, io, dir, target, partial, buffers, options);
    }
};

test "streaming files upload and download instantiate against the concrete production Router" {
    std.mem.doNotOptimizeAway(&ConcreteFileCalls.upload);
    std.mem.doNotOptimizeAway(&ConcreteFileCalls.download);
}

fn sendNotificationPacket(fixture: *Fixture, body: []const u8, id: u64, sequence: i32) !void {
    var storage: [4096]u8 = undefined;
    const packet = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key),
        .header = .{
            .server_salt = salt,
            .session_id = session_id,
            .message_id = .{ .value = id },
            .sequence_no = sequence,
        },
        .body = body,
    }, &auth_key, .server_to_client, &@as([32]u8, @splat(0x88)), &storage);
    var framed: [4100]u8 = undefined;
    const frame = try zmt.transport.abridged.encodeFrame(packet, &framed, 4096);
    _ = try fixture.server_loop.sendAll(fixture.peer, frame, .{
        .deadline = fixture.server_loop.now() + 5 * std.time.ns_per_s,
    });
    try std.testing.expectEqual(mox.types.Kind.send, (try completion(&fixture.server_loop, fixture.server_loop.now() + 5 * std.time.ns_per_s)).kind);
}

fn callbackNotification(output: []u8, seconds: u32) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, zmt.api.constructor_ids.updateShort);
    try writer.writeInt(u32, zmt.api.constructor_ids.updateBotCallbackQuery);
    try writer.writeInt(u32, 1); // data:flags.0
    try writer.writeInt(i64, 501);
    try writer.writeInt(i64, 100);
    try writer.writeInt(u32, zmt.api.constructor_ids.peerUser);
    try writer.writeInt(i64, 100);
    try writer.writeInt(i32, 42);
    try writer.writeInt(i64, 701);
    try writer.writeBytes("callback bytes");
    try writer.writeInt(i32, @intCast(seconds));
    return writer.written();
}

fn inlineNotification(output: []u8, seconds: u32) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, zmt.api.constructor_ids.updateShort);
    try writer.writeInt(u32, zmt.api.constructor_ids.updateBotInlineQuery);
    try writer.writeInt(u32, 0);
    try writer.writeInt(i64, 502);
    try writer.writeInt(i64, 100);
    try writer.writeString("inline bytes");
    try writer.writeString("offset");
    try writer.writeInt(i32, @intCast(seconds));
    return writer.written();
}

const NotificationFrames = struct {
    fixture: *Fixture,
    observed: *u64,

    pub fn encodeForMessage(self: @This(), writer: *zmt.tl.Writer, id: u64) !void {
        self.observed.* = id;
        try writer.writeInt(u32, 0x12345678);
        try writer.writeInt(u64, id);
        const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
        const server_id = (@as(u64, seconds) << 32) | 1;
        var body: [256]u8 = undefined;
        try sendNotificationPacket(self.fixture, try callbackNotification(&body, seconds), server_id, 1);
        try sendNotificationPacket(self.fixture, try inlineNotification(&body, seconds), server_id + 4, 3);
        const result = [_]u8{ 0xb5, 0x75, 0x72, 0x99 };
        const response = try zmt.mtproto.service.encode(.{ .rpc_result = .{
            .request_message_id = id,
            .result = &result,
        } }, &body, .{});
        try sendNotificationPacket(self.fixture, response, server_id + 8, 5);
    }
};

fn expectNoClientBytes(fixture: *Fixture) !void {
    const deadline = fixture.server_loop.now() + 20 * std.time.ns_per_ms;
    var byte: [1]u8 = undefined;
    _ = try fixture.server_loop.recv(fixture.peer, &byte, .{ .deadline = deadline });
    var completed: [1]mox.types.Completion = undefined;
    while (fixture.server_loop.now() < deadline + std.time.ns_per_s) {
        if (try fixture.server_loop.poll(&completed, .{ .until = deadline + std.time.ns_per_s }) == 0) continue;
        try std.testing.expectEqual(mox.types.Kind.recv, completed[0].kind);
        try std.testing.expectEqual(mox.types.Status.timed_out, completed[0].status);
        try std.testing.expectEqual(@as(usize, 0), completed[0].bytes);
        return;
    }
    return error.MissingReceiveTimeout;
}

const NotificationCapture = struct {
    fixture: *Fixture,
    observed: *u64,
    count: usize = 0,
    fail: bool = false,
    callback: [32]u8 = @splat(0),
    inline_query: [32]u8 = @splat(0),
    callback_len: usize = 0,
    inline_len: usize = 0,

    fn handle(raw: ?*anyopaque, value: zmt.api.updates.Updates) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(raw orelse return error.MissingContext));
        try std.testing.expect(self.fixture.client.notifications_pending);
        if (self.count == 0) {
            try self.fixture.readRequest(self.observed.*, null);
            // While the callback owns the notification, no ACK has crossed TCP.
            try expectNoClientBytes(self.fixture);
        }
        try std.testing.expectError(error.NotificationReentry, self.fixture.client.next(self.fixture.client.now() + std.time.ns_per_s));
        if (value == .too_long) {
            self.count += 1;
            return error.NotificationCheckpointFailed;
        }
        try std.testing.expect(value == .short and value.short.update == .other);
        const update = try value.short.update.other.value();
        const bytes = switch (update) {
            .updateBotCallbackQuery => |query| blk: {
                try std.testing.expectEqual(@as(i64, 501), query.query_id);
                const data = query.data orelse return error.MissingCallbackData;
                @memcpy(self.callback[0..data.len], data);
                self.callback_len = data.len;
                break :blk data;
            },
            .updateBotInlineQuery => |query| blk: {
                try std.testing.expectEqual(@as(i64, 502), query.query_id);
                @memcpy(self.inline_query[0..query.query.len], query.query);
                self.inline_len = query.query.len;
                break :blk query.query;
            },
            else => return error.UnexpectedNotification,
        };
        const start = @intFromPtr(&self.fixture.client.plaintext);
        try std.testing.expect(@intFromPtr(bytes.ptr) >= start and @intFromPtr(bytes.ptr) + bytes.len <= start + self.fixture.client.plaintext.len);
        self.count += 1;
        if (self.fail) return error.NotificationCheckpointFailed;
    }
};

test "loopback synchronous notifications copy callback and inline fields before ACK and actual receive reuse" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    var captured: NotificationCapture = .{ .fixture = &fixture, .observed = &observed };
    fixture.client.on_notification = NotificationCapture.handle;
    fixture.client.notification_context = &captured;
    var output: [4]u8 = undefined;
    const response = try fixture.client.call(NotificationFrames{ .fixture = &fixture, .observed = &observed }, &output, fixture.client.now() + 5 * std.time.ns_per_s);
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, response);
    try std.testing.expectEqual(@as(usize, 2), captured.count);
    try std.testing.expectEqualStrings("callback bytes", captured.callback[0..captured.callback_len]);
    try std.testing.expectEqualStrings("inline bytes", captured.inline_query[0..captured.inline_len]);
    try std.testing.expect(std.mem.indexOf(u8, &fixture.client.plaintext, "callback bytes") == null);
    try std.testing.expect(std.mem.indexOf(u8, &fixture.client.plaintext, "inline bytes") == null);
    try std.testing.expect(fixture.client.notifications_pending);
}

test "loopback notification failure propagates without ACK and retires synchronous RPC" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    var captured: NotificationCapture = .{ .fixture = &fixture, .observed = &observed, .fail = true };
    fixture.client.on_notification = NotificationCapture.handle;
    fixture.client.notification_context = &captured;
    var output: [4]u8 = undefined;
    try std.testing.expectError(error.NotificationCheckpointFailed, fixture.client.call(NotificationFrames{ .fixture = &fixture, .observed = &observed }, &output, fixture.client.now() + 5 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(usize, 1), captured.count);
    try std.testing.expect(fixture.client.notifications_pending and fixture.client.broken);
    try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
    try std.testing.expectError(error.ConnectionNotReady, fixture.client.acknowledge());
    try expectNoClientBytes(&fixture);
}

fn waitForDeadline(client: anytype, deadline: u64) !void {
    while (true) {
        const now = client.now();
        if (now >= deadline) return;
        try std.testing.io.sleep(.fromNanoseconds(deadline - now), .awake);
    }
}

test "an update callback crossing the heartbeat wakeup still sends its ACK" {
    const Delay = struct {
        wake_at: u64,
        client: *Client,

        fn handle(raw: ?*anyopaque, value: zmt.api.updates.Updates) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(value == .too_long);
            try waitForDeadline(self.client, self.wake_at);
        }
    };
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
    const id = (@as(u64, seconds) << 32) | 1;
    var body: [4]u8 = undefined;
    std.mem.writeInt(u32, &body, zmt.api.constructor_ids.updatesTooLong, .little);
    try sendNotificationPacket(&fixture, &body, id, 1);
    var delay: Delay = .{ .client = client, .wake_at = client.now() + 100 * std.time.ns_per_ms };
    client.on_notification = Delay.handle;
    client.notification_context = &delay;
    const end = client.now() + 5 * std.time.ns_per_s;
    try std.testing.expectEqual(@as(?usize, 1), try client.pollUpdatesUntil(delay.wake_at, end));
    try std.testing.expect(!client.broken and client.now() >= delay.wake_at);
    try std.testing.expectEqual(0, client.rpc.?.session.ackIds().len);
    var cipher: [256]u8 = undefined;
    var plaintext: [256]u8 = undefined;
    var reader: LargeServer = .{ .cipher = &cipher, .plaintext = &plaintext, .payload = &.{}, .result = &.{}, .body = &.{}, .frame = &.{} };
    const frame = try reader.receive(&fixture.server_loop, fixture.peer, end);
    const ack = try zmt.mtproto.service.decode(frame.body, .{});
    try std.testing.expect(ack == .msgs_ack and ack.msgs_ack.count() == 1);
    try std.testing.expectEqual(id, ack.msgs_ack.at(0));
}

test "future salts match only their request and leave polling usable without an ACK" {
    const service = zmt.mtproto.service;
    for ([_]bool{ true, false }) |correlated| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        const client = &fixture.client;
        const end = client.now() + 5 * std.time.ns_per_s;
        var cipher: [256]u8 = undefined;
        var plaintext: [256]u8 = undefined;
        var reader: LargeServer = .{
            .cipher = &cipher,
            .plaintext = &plaintext,
            .payload = &.{},
            .result = &.{},
            .body = &.{},
            .frame = &.{},
        };
        try std.testing.expect(try client.refreshSaltsUntil(end));
        try std.testing.expect(!try client.refreshSaltsUntil(end));
        try std.testing.expectError(error.SaltRequestPending, client.requestFutureSaltsUntil(end));
        const request = try reader.receive(&fixture.server_loop, fixture.peer, end);
        try std.testing.expectEqual(0, request.header.sequence_no);
        var query: zmt.tl.Reader = .{ .input = request.body };
        try std.testing.expectEqual(@as(u32, 0xb921bd04), try query.readInt(u32));
        try std.testing.expectEqual(@as(u32, 3), try query.readInt(u32));
        try query.finish();

        // A real, outstanding ping ID must not authorize a salt schedule.
        try client.heartbeatUntil(end);
        const heartbeat = try reader.receive(&fixture.server_loop, fixture.peer, end);
        const ping = (try service.decode(heartbeat.body, .{})).ping;
        const request_id = if (correlated)
            request.header.message_id.value
        else
            heartbeat.header.message_id.value;
        const now = (try integration.wallTime(std.testing.io)).unix_seconds;
        const id = (@as(u64, now) << 32) | 1;
        var body: [52]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &body };
        try writer.writeInt(u32, 0xae500895); // future_salts, outside rpc_result
        try writer.writeInt(u64, request_id);
        try writer.writeInt(u32, now);
        try writer.writeInt(u32, 2); // Bare vector of bare future_salt entries.
        try writer.writeInt(u32, now - 60);
        try writer.writeInt(u32, now + 1740);
        try writer.writeInt(u64, salt);
        try writer.writeInt(u32, now + 1740);
        try writer.writeInt(u32, now + 3540);
        try writer.writeInt(u64, salt + 1);
        try sendNotificationPacket(&fixture, try writer.written(), id, 0);
        if (!correlated) {
            try std.testing.expectError(error.UncorrelatedRepair, client.pollUpdates(end));
            try std.testing.expect(client.broken);
            try std.testing.expectEqual(salt, client.rpc.?.session.salt);
            try std.testing.expectEqual(0, client.rpc.?.session.replay_len);
            try std.testing.expectEqual(0, client.rpc.?.session.ackIds().len);
            try expectNoClientBytes(&fixture);
            continue;
        }

        try std.testing.expectEqual(@as(?usize, 0), try client.pollUpdates(end));
        try std.testing.expectEqual(1, client.salt_schedules);
        try std.testing.expectEqual(0, client.pongs);
        try std.testing.expect(client.salt_deadline == null);
        client.salt_refresh_after = 0;
        try std.testing.expect(!try client.refreshSaltsUntil(end));
        try std.testing.expectEqual(0, client.rpc.?.session.ackIds().len);

        const pong = try service.encode(.{ .pong = .{
            .msg_id = heartbeat.header.message_id.value,
            .ping_id = ping,
        } }, &body, .{});
        try sendNotificationPacket(&fixture, pong, id + 4, 0);
        try std.testing.expectEqual(@as(?usize, 0), try client.pollUpdates(end));
        try std.testing.expect(client.ping == null and !client.broken);
        try std.testing.expectEqual(1, client.pongs);
        try expectNoClientBytes(&fixture);
    }
}

test "future salts timeout closes polling without replaying the request" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    const end = client.now() + 5 * std.time.ns_per_s;
    try std.testing.expectError(error.RpcTimeout, client.requestFutureSaltsUntil(client.now()));
    try std.testing.expect(client.rpc.?.session.salt_request == null);
    try client.requestFutureSaltsUntil(end);
    try std.testing.expect(client.salt_deadline != null);
    client.salt_deadline = client.now();
    try std.testing.expectError(error.RpcTimeout, client.pollUpdates(end));
    try std.testing.expect(client.broken);
    try std.testing.expectEqual(1, client.rpc.?.session.sent_len);
    try std.testing.expectEqual(0, client.rpc.?.pendingCount());
}

test "future salts deadline also bounds receives outside polling" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    const client = &fixture.client;
    const end = client.now() + 5 * std.time.ns_per_s;
    try client.requestFutureSaltsUntil(end);
    client.salt_deadline = client.now();
    try std.testing.expectError(error.RpcTimeout, client.next(end));
    try std.testing.expect(client.broken);
    try std.testing.expectEqual(0, client.salt_schedules);
}

test "heartbeat counts only timely Pongs matching both pending IDs" {
    const PongCase = enum { wrong_message, wrong_ping, expired, valid };
    for ([_]PongCase{ .wrong_message, .wrong_ping, .expired, .valid }) |reply| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        const client = &fixture.client;
        const end = client.now() + 5 * std.time.ns_per_s;
        try client.heartbeatUntil(end);
        const pending = client.ping.?;
        const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
        const id = (@as(u64, seconds) << 32) | 1;
        var bytes: [32]u8 = undefined;
        const pong = try zmt.mtproto.service.encode(.{ .pong = .{
            .msg_id = if (reply == .wrong_message) pending.message_id ^ 4 else pending.message_id,
            .ping_id = if (reply == .wrong_ping) pending.ping_id ^ 1 else pending.ping_id,
        } }, &bytes, .{});
        try sendNotificationPacket(&fixture, pong, id, 0);
        if (reply == .expired) client.ping.?.deadline = client.now();
        switch (reply) {
            .wrong_message, .wrong_ping => {
                try std.testing.expectError(error.UnexpectedPong, client.pollUpdates(end));
            },
            .expired => try std.testing.expectError(error.PingTimeout, client.pollUpdates(end)),
            .valid => {
                try std.testing.expectEqual(@as(?usize, 0), try client.pollUpdates(end));
                try std.testing.expectEqual(1, client.pongs);
                try std.testing.expect(client.ping == null);
                try sendNotificationPacket(&fixture, pong, id + 4, 0);
                try std.testing.expectError(error.UnexpectedPong, client.pollUpdates(end));
            },
        }
        try std.testing.expectEqual(@as(u32, @intFromBool(reply == .valid)), client.pongs);
        try std.testing.expect(client.broken);
        try client.close();
        try std.testing.expectEqual(0, client.pongs);
    }
}

test "heartbeat distinguishes an unknown Pong salt from a correlated correction" {
    const service = zmt.mtproto.service;
    for ([_]bool{ false, true }) |corrected| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        const client = &fixture.client;
        const end = client.now() + 5 * std.time.ns_per_s;
        try client.heartbeatUntil(end);
        var cipher: [256]u8 = undefined;
        var plaintext: [256]u8 = undefined;
        var reader: LargeServer = .{
            .cipher = &cipher,
            .plaintext = &plaintext,
            .payload = &.{},
            .result = &.{},
            .body = &.{},
            .frame = &.{},
        };
        const frame = try reader.receive(&fixture.server_loop, fixture.peer, end);
        const ping = (try service.decode(frame.body, .{})).ping;
        const id = frame.header.message_id.value;
        var storage: [28]u8 = undefined;
        const response: service.Message = if (corrected)
            .{ .bad_server_salt = .{
                .bad_msg_id = id,
                .bad_msg_seqno = frame.header.sequence_no,
                .error_code = 48,
                .new_server_salt = salt + 1,
            } }
        else
            .{ .pong = .{ .msg_id = id, .ping_id = ping } };
        const body = try service.encode(response, &storage, .{});
        const now = try integration.wallTime(std.testing.io);
        try RestoredServer.sendReply(
            &fixture.server_loop,
            fixture.peer,
            end,
            session_id,
            now.unix_seconds,
            0,
            body,
            salt + 1,
        );
        if (corrected) {
            try std.testing.expectError(error.ServerSaltChanged, client.pollUpdates(end));
            try std.testing.expectEqual(salt + 1, client.rpc.?.session.salt);
            try std.testing.expect(client.salt_mismatch == null);
        } else {
            try std.testing.expectError(error.InvalidSalt, client.pollUpdates(end));
            try std.testing.expectEqual(salt, client.rpc.?.session.salt);
            try std.testing.expect(client.salt_mismatch == .pong);
            try std.testing.expectEqual(0, client.rpc.?.session.replay_len);
        }
        try std.testing.expectEqual(0, client.pongs);
        try std.testing.expect(client.broken);
        try expectNoClientBytes(&fixture);
    }
}

test "failed update callbacks leave both RPC result and push frames unacknowledged" {
    const Reject = struct {
        fn handle(_: ?*anyopaque, value: zmt.api.updates.Updates) !void {
            try std.testing.expect(value == .too_long);
            return error.CheckpointFailed;
        }
    };
    const Method = enum { typed, journaled, join, push };
    for ([_]Method{ .typed, .journaled, .join, .push }) |method| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        const client = &fixture.client;
        client.on_notification = Reject.handle;
        const deadline = client.now() + 5 * std.time.ns_per_s;
        const tag = zmt.api.constructor_ids.updatesTooLong;
        if (method != .push) {
            var observed: u64 = 0;
            const query: Reply = .{
                .fixture = &fixture,
                .observed = &observed,
                .result_tag = tag,
                .wrapped_join = method == .join,
            };
            if (method == .typed) {
                try std.testing.expectError(error.CheckpointFailed, client.callUpdates(query, deadline));
            } else if (method == .join) {
                try std.testing.expectError(
                    error.CheckpointFailed,
                    client.callJoin(query, deadline),
                );
            } else {
                var output: [128]u8 = undefined;
                try std.testing.expectError(
                    error.CheckpointFailed,
                    client.callUpdateBody(query, &output, deadline),
                );
            }
            try fixture.readRequest(observed, null);
        } else {
            var body: [4]u8 = undefined;
            std.mem.writeInt(u32, &body, tag, .little);
            const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
            try sendNotificationPacket(&fixture, &body, (@as(u64, seconds) << 32) | 1, 1);
            try std.testing.expectError(error.CheckpointFailed, client.pollUpdates(deadline));
        }
        try std.testing.expect(client.broken and client.notifications_pending);
        try std.testing.expectEqual(@as(usize, 0), client.rpc.?.pendingCount());
        try std.testing.expectError(error.ConnectionNotReady, client.acknowledge());
        try expectNoClientBytes(&fixture);
    }
}

test "a malformed nested join response breaks the connection without acknowledging it" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    const deadline = fixture.client.now() + 5 * std.time.ns_per_s;
    try std.testing.expectError(error.UnexpectedConstructor, fixture.client.callJoin(Reply{
        .fixture = &fixture,
        .observed = &observed,
        .wrapped_join = true,
    }, deadline));
    try fixture.readRequest(observed, null);
    try std.testing.expect(fixture.client.broken and !fixture.client.notifications_pending);
    try expectNoClientBytes(&fixture);
}

test "unrelated invitation failures are not pending or successful joins" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    const deadline = fixture.client.now() + 5 * std.time.ns_per_s;
    try std.testing.expectError(error.RpcError, fixture.client.callJoin(Reply{
        .fixture = &fixture,
        .observed = &observed,
        .rpc_error = .{ .code = 400, .message = "INVITE_HASH_EXPIRED" },
    }, deadline));
    try fixture.readRequest(observed, null);
    try std.testing.expect(!fixture.client.notifications_pending);
    try std.testing.expectEqual(@as(?i32, 400), fixture.client.last_rpc_error);
}

test "join and updates RPC timeouts retire a single request without a resend" {
    inline for (.{ Client.callJoin, Client.callUpdates }) |call| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.close() catch @panic("loopback cleanup failed");
        var observed: u64 = 0;
        const deadline = fixture.client.now() + 100 * std.time.ns_per_ms;
        try std.testing.expectError(error.RpcTimeout, call(&fixture.client, Reply{
            .fixture = &fixture,
            .observed = &observed,
            .silent = true,
        }, deadline));
        try fixture.readRequest(observed, null);
        try std.testing.expect(!fixture.client.notifications_pending);
        try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
        try expectNoClientBytes(&fixture);
    }
}

test "closed client reinitialize retains notification handler context and async next stays owner driven" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    var captured: NotificationCapture = .{ .fixture = &fixture, .observed = &observed };
    fixture.client.on_notification = NotificationCapture.handle;
    fixture.client.notification_context = &captured;
    try std.testing.expectError(error.ConnectionStillOpen, fixture.client.reinitialize());
    var bytes: [256]u8 = undefined;
    const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
    try sendNotificationPacket(&fixture, try callbackNotification(&bytes, seconds), (@as(u64, seconds) << 32) | 1, 1);
    const events = (try fixture.client.next(fixture.client.now() + 5 * std.time.ns_per_s)).?;
    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expect(events[0].message.message == .updates);
    try std.testing.expectEqual(@as(usize, 0), captured.count);
    try fixture.client.close();
    try fixture.client.reinitialize();
    try std.testing.expect(fixture.client.on_notification.? == NotificationCapture.handle);
    try std.testing.expect(fixture.client.notification_context.? == @as(*anyopaque, @ptrCast(&captured)));
    try std.testing.expect(fixture.client.loop == &fixture.client_loop);
    try std.testing.expect(fixture.client.stop.? == &fixture.stop);
    try std.testing.expect(fixture.client.key == null and fixture.client.rpc == null);
}

const ConcreteRotation = struct {
    fn rotate(manager: *integration.key_rotation.Manager(integration.Client), client: *integration.Client, deadline: u64) anyerror!void {
        try manager.rotate(client, deadline);
    }
};

test "loopback handler failure leaves a batch containing correlated success and notifications unacknowledged" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.close() catch @panic("loopback cleanup failed");
    var observed: u64 = 0;
    var captured: NotificationCapture = .{ .fixture = &fixture, .observed = &observed };
    fixture.client.on_notification = NotificationCapture.handle;
    fixture.client.notification_context = &captured;
    var output: [4]u8 = undefined;
    try std.testing.expectError(error.NotificationCheckpointFailed, fixture.client.call(Reply{
        .fixture = &fixture,
        .observed = &observed,
        .updates = true,
    }, &output, fixture.client.now() + 5 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(usize, 1), captured.count);
    try std.testing.expectEqual(@as(usize, 0), fixture.client.rpc.?.pendingCount());
    try std.testing.expectError(error.ConnectionNotReady, fixture.client.acknowledge());
    try expectNoClientBytes(&fixture);
}

test "production key rotation compiles the notification preserving reinitialize path" {
    std.mem.doNotOptimizeAway(&ConcreteRotation.rotate);
}

const RunMode = enum {
    business,
    recovery,
    channel,
    reject_channel,
    channel_media,
    reject_media,
    reject_service,
    reject_delete,
    global_media,
    reject_global_media,
    reject_global_service,
    reject_global_delete,
    membership,
    reject_member,
    reject_join_request,
    stress,
    stale_salt,
    repeated_salt,
    cancel,
    eof,
    reject_page,
    reject_middleware,
    transient_gap,
    pts_changed,
    reject_transient,
    reject_chat_action,
    first_queries,
    slow_first_queries,
    wrong_first_bot,
    reject_first_query,
    correction_before_identity,
    correction_after_identity,
    login_ack_first,
    login_ack_last,
    login_import_rejected,
    login_identity_rejected,
    restore_queries,
    reject_restored_query,
    wrong_restored_bot,
    final_frame,
    final_difference,
    final_channel_difference,

    fn liveGap(self: RunMode) bool {
        return self == .transient_gap or self == .pts_changed or
            self == .reject_transient or self == .reject_chat_action;
    }

    fn membershipPage(self: RunMode) bool {
        return self == .membership or self == .reject_member or self == .reject_join_request;
    }

    fn globalMedia(self: RunMode) bool {
        return switch (self) {
            .global_media,
            .reject_global_media,
            .reject_global_service,
            .reject_global_delete,
            => true,
            else => false,
        };
    }

    fn channelMedia(self: RunMode) bool {
        return switch (self) {
            .channel_media, .reject_media, .reject_service, .reject_delete => true,
            else => false,
        };
    }
};

fn freshBotLogin(mode: RunMode) bool {
    return switch (mode) {
        .login_ack_first, .login_ack_last, .login_import_rejected, .login_identity_rejected => true,
        else => false,
    };
}

fn initialBotRestore(mode: RunMode) bool {
    return switch (mode) {
        .first_queries,
        .slow_first_queries,
        .wrong_first_bot,
        .reject_first_query,
        .correction_before_identity,
        .correction_after_identity,
        => true,
        else => false,
    };
}

fn pushesDuringRestore(mode: RunMode) bool {
    return switch (mode) {
        .restore_queries, .reject_restored_query, .wrong_restored_bot => true,
        else => false,
    };
}

// The final live and recovered messages contain 1,500 characters but need 4,500 UTF-8 bytes.
const loopback_frame_bytes = 8192;
const long_characters: [1500][3]u8 = @splat("文".*);
const long_text = std.mem.asBytes(&long_characters);

const stress_count = 256;
const RecoveryFault = enum {
    disconnect,
    truncated_frame,
    unknown_salt,
    corrected_salt,
    ack_salt,
    restore_salt,
    exhausted,
};
const RestoredServer = struct {
    tunnel: ?integration.proxy.Kind = null,
    scenario: enum { migration, user, bot } = .migration,
    mode: RunMode = .business,
    fault: RecoveryFault = .disconnect,
    stop: std.atomic.Value(bool) = .init(false),
    port: std.atomic.Value(u16) = .init(0),
    failure: ?anyerror = null,

    fn entry(self: *@This()) void {
        self.run() catch |err| {
            self.failure = err;
        };
    }

    fn run(self: *@This()) !void {
        var loop: Loop = undefined;
        try loop.init(mox.mem.PageAllocator.allocator(), .{
            .operations = 16,
            .resources = 4,
            .events = 16,
            .inbox = 16,
            .file_threads = 0,
        });
        defer finish(&loop) catch @panic("restored server cleanup failed");
        const listener = try loop.listen(mox.types.Address.loopback(0), 1);
        self.port.store((try loop.localAddress(listener)).port, .release);
        const deadline = loop.now() + 30 * std.time.ns_per_s;
        var peer = try self.acceptClient(&loop, listener, deadline);
        var first_session: ?u64 = null;
        var reply_index: usize = 0;
        var restored_session: ?u64 = null;
        const query_index: usize = if (self.scenario == .bot) 4 else 6;
        const state_index = query_index + queries.count(self.scenario == .bot);
        const media_index = state_index + 2 + writes.count;
        const download_index = media_index + transfers.count;
        const social_index = download_index + 1;
        const dialog_index = social_index + social.count(self.scenario == .bot);
        const organization_index = dialog_index + dialog_state.count(self.scenario == .bot);
        const interaction_index = organization_index + organization.count(self.scenario == .bot);
        const rich_index = interaction_index + interactions.count(self.scenario == .bot);
        const bot = self.scenario == .bot;
        const account_index = rich_index + rich.count(bot);
        const community_index = account_index + accounts.count(bot);
        // Recovery: verify, lose a difference request, re-verify, then return
        // sliced history, a gap, authoritative catch-up and a final live frame.
        const restore_queries = pushesDuringRestore(self.mode);
        const initial = initialBotRestore(self.mode);
        const login = freshBotLogin(self.mode);
        const steps = if (self.scenario == .migration)
            2
        else switch (self.mode) {
            .business => community_index + community.count(bot),
            .recovery => 6,
            .restore_queries, .final_channel_difference => 4,
            .channel_media, .reject_media, .reject_service, .reject_delete => 4,
            .membership => 6,
            .reject_member, .reject_join_request => 3,
            .global_media,
            .reject_global_media,
            .reject_global_service,
            .reject_global_delete,
            => 3,
            .reject_restored_query, .wrong_restored_bot => 3,
            .channel => 5,
            .reject_channel, .reject_middleware, .final_difference => 3,
            .transient_gap, .pts_changed => 3,
            .reject_transient, .reject_chat_action => 2,
            .stress => stress_count + 1,
            .first_queries,
            .slow_first_queries,
            .wrong_first_bot,
            .reject_first_query,
            .correction_before_identity,
            .correction_after_identity,
            => 1,
            .stale_salt, .repeated_salt => 1,
            .login_import_rejected => 1,
            .login_ack_first, .login_ack_last, .login_identity_rejected => 2,
            .cancel, .eof, .reject_page, .final_frame => 2,
        };
        var expected_ack: ?u64 = null;
        var push_ack: ?u64 = null;
        var last_ack: ?zmt.mtproto.encrypted.Header = null;
        var stale = self.mode == .stale_salt or self.mode == .repeated_salt;
        var corrected_session: ?u64 = null;
        var index: usize = 0;
        while (index < steps or expected_ack != null) {
            var prefix: [1]u8 = undefined;
            _ = try loop.recvExact(peer, &prefix, .{ .deadline = deadline });
            _ = try completion(&loop, deadline);
            if (prefix[0] >= 0x7f) return error.UnexpectedFrame;
            var packet: [1024]u8 = undefined;
            const length = @as(usize, prefix[0]) * 4;
            _ = try loop.recvExact(peer, packet[0..length], .{ .deadline = deadline });
            _ = try completion(&loop, deadline);
            var plaintext: [1024]u8 = undefined;
            const now = try integration.wallTime(std.testing.io);
            const rotated = corrected_session != null or
                (login and index == 2) or
                ((self.fault == .corrected_salt or self.fault == .ack_salt) and index >= 2);
            const expected_salt: u64 = if (rotated) salt + 1 else if (stale) salt - 1 else salt;
            const request = try zmt.mtproto.encrypted.decode(packet[0..length], &auth_key, zmt.crypto.kdf.authKeyId(&auth_key), &plaintext, .{
                .direction = .client_to_server,
                .expected_salt = expected_salt,
                .expected_session = restored_session,
                .server_time = now.unix_seconds,
            });
            restored_session = request.header.session_id;
            if (expected_ack) |message_id| {
                const ack = try zmt.mtproto.service.decode(request.body, .{});
                try std.testing.expect(ack == .msgs_ack and ack.msgs_ack.count() > 0);
                try std.testing.expectEqual(message_id, ack.msgs_ack.at(0));
                if (login) last_ack = request.header;
                const verifying = initial or (self.mode == .restore_queries and index == 3);
                if (verifying and push_ack != null and ack.msgs_ack.count() == 2) {
                    try std.testing.expectEqual(push_ack.?, ack.msgs_ack.at(1));
                    expected_ack = null;
                } else {
                    try std.testing.expectEqual(1, ack.msgs_ack.count());
                    expected_ack = push_ack;
                }
                push_ack = null;
                continue;
            }
            // Content-related replies can produce a standalone transport ACK.
            if (self.scenario != .migration and request.body.len >= 4 and
                std.mem.readInt(u32, request.body[0..4], .little) == 0x62d6b459)
            {
                last_ack = request.header;
                continue;
            }
            var result: [loopback_frame_bytes]u8 = undefined;
            var writer: zmt.tl.Writer = .{ .output = &result };
            if (login) {
                try self.answerBotLogin(index, request.body, &writer);
            } else if (index == 0 or ((self.mode == .recovery or restore_queries) and index == 2)) {
                if (first_session) |old| try std.testing.expect(old != restored_session.?);
                var reader: zmt.tl.Reader = .{ .input = request.body };
                if (self.scenario != .user)
                    try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
                try expectInit(&reader, if (self.scenario == .user) "test" else zmt.version);
                const users = try zmt.api.full.UsersGetUsers.decodePrefix(&reader, .{});
                try reader.finish();
                try std.testing.expectEqual(@as(u32, 1), users.id.count);
                var iterator = users.id.iterator();
                try std.testing.expect((try iterator.next()).? == .inputUserSelf);
                if (corrected_session != null and corrected_session == restored_session) {
                    // The retry proves the correction was accepted before this session failed.
                    try loop.close(peer, .cancel, 0);
                    _ = try completion(&loop, deadline);
                    peer = try self.acceptClient(&loop, listener, deadline);
                    restored_session = null;
                    reply_index = 0;
                    continue;
                }
                const correct_restore = self.fault == .restore_salt and index == 2 and
                    corrected_session == null;
                if (stale or self.mode == .repeated_salt or correct_restore) {
                    const new_salt = if (correct_restore) salt + 1 else salt;
                    const correction = try zmt.mtproto.service.encode(.{ .bad_server_salt = .{
                        .bad_msg_id = request.header.message_id.value,
                        .bad_msg_seqno = request.header.sequence_no,
                        .error_code = 48,
                        .new_server_salt = new_salt,
                    } }, &result, .{});
                    try sendReply(
                        &loop,
                        peer,
                        deadline,
                        restored_session.?,
                        now.unix_seconds,
                        reply_index,
                        correction,
                        new_salt,
                    );
                    reply_index += 1;
                    if (self.mode == .repeated_salt and reply_index == 3) break;
                    stale = false;
                    if (correct_restore) corrected_session = restored_session;
                    continue;
                }
                if (self.scenario != .migration) {
                    if (initial or (restore_queries and index == 2)) {
                        // A separate frame must survive the next receive but wait for identity.
                        try botGap(&writer, .pts);
                        const push = try writer.written();
                        try sendReply(
                            &loop,
                            peer,
                            deadline,
                            restored_session.?,
                            now.unix_seconds,
                            reply_index,
                            push,
                            salt,
                        );
                        if (self.mode == .restore_queries or self.mode == .first_queries or
                            self.mode == .slow_first_queries)
                            expected_ack = (@as(u64, now.unix_seconds) << 32) |
                                (1 + 4 * reply_index);
                        reply_index += 1;
                        writer.position = 0;
                    }
                    const wrong_bot = self.mode == .wrong_first_bot or
                        (index == 2 and self.mode == .wrong_restored_bot);
                    try self.writeSelf(&writer, if (wrong_bot) 201 else 200);
                } else {
                    try writer.writeInt(u32, 0x2144ca19);
                    try writer.writeInt(i32, 303);
                    try writer.writeString("USER_MIGRATE_3");
                }
            } else if (self.mode.membershipPage()) {
                try Membership.answer(index, request.body, &writer);
            } else if (self.mode == .channel or self.mode == .reject_channel or
                self.mode == .final_channel_difference or self.mode.channelMedia())
            {
                try self.channelAnswer(index, request.body, &writer);
            } else if (self.mode.liveGap()) {
                if (index == 1) {
                    _ = try zmt.api.messages.GetState.decode(request.body, .{});
                    try writer.writeInt(u32, zmt.api.constructor_ids.@"updates.state");
                    for ([_]i32{ 11, 0, 1000, 2, 0 }) |v| try writer.writeInt(i32, v);
                } else {
                    const query = try zmt.api.full.UpdatesGetDifference.decode(request.body, .{});
                    try std.testing.expectEqual(11, query.pts);
                    try std.testing.expectEqual(1000, query.date);
                    try self.recoveryPage(&writer, 5);
                }
            } else if (self.mode == .reject_page or self.mode == .reject_middleware or
                self.mode == .final_difference or self.mode.globalMedia())
            {
                const query = try zmt.api.full.UpdatesGetDifference.decode(request.body, .{});
                try std.testing.expectEqual(if (index == 1) @as(i32, 10) else 11, query.pts);
                try std.testing.expectEqual(if (index == 1) @as(i32, 1000) else 1001, query.date);
                if (self.mode.globalMedia())
                    try globalMediaPage(&writer, index == 1)
                else
                    try self.recoveryPage(&writer, if (index == 1) 3 else 5);
            } else if (self.mode == .stress or self.mode == .cancel or
                self.mode == .eof or self.mode == .final_frame)
            {
                _ = try zmt.api.messages.GetState.decode(request.body, .{});
                if (self.mode == .cancel) {
                    self.stop.store(true, .release);
                    break;
                }
                if (self.mode == .eof) {
                    try loop.close(peer, .cancel, 0);
                    _ = try completion(&loop, deadline);
                    return;
                }
                try writer.writeInt(u32, 0xa56c2a3e);
                for ([_]i32{ @intCast(index), 0, 1000, 2, 0 }) |v| try writer.writeInt(i32, v);
            } else if (self.mode == .recovery or restore_queries) {
                const query = try zmt.api.full.UpdatesGetDifference.decode(request.body, .{});
                const expected_pts: i32 = if (restore_queries or index >= 4) 11 else 10;
                try std.testing.expectEqual(expected_pts, query.pts);
                if (index == 1) {
                    // No RPC response or cursor advance. Only the safe read may repeat.
                    if (self.fault == .truncated_frame) {
                        // Advertise 32 words on the abridged transport, then close mid-payload.
                        const partial = &[_]u8{ 0x20, 1, 2 };
                        _ = try loop.sendAll(peer, partial, .{ .deadline = deadline });
                        _ = try completion(&loop, deadline);
                    } else if (self.fault != .disconnect and self.fault != .restore_salt) {
                        const hint = zmt.api.constructor_ids.updatesTooLong;
                        const rejected = if (self.fault == .ack_salt)
                            last_ack orelse return error.MissingAck
                        else
                            request.header;
                        const correct = self.fault == .corrected_salt or self.fault == .ack_salt;
                        const notice: []const u8 = if (correct)
                            try zmt.mtproto.service.encode(.{ .bad_server_salt = .{
                                .bad_msg_id = rejected.message_id.value,
                                .bad_msg_seqno = rejected.sequence_no,
                                .error_code = 48,
                                .new_server_salt = salt + 1,
                            } }, &result, .{})
                        else
                            &std.mem.toBytes(std.mem.nativeToLittle(u32, hint));
                        try sendReply(
                            &loop,
                            peer,
                            deadline,
                            restored_session.?,
                            now.unix_seconds,
                            reply_index,
                            notice,
                            salt + 1,
                        );
                        // The rejected frame must never be acknowledged on this session.
                        var byte: [1]u8 = undefined;
                        _ = try loop.recv(peer, &byte, .{ .deadline = deadline });
                        var done: [1]mox.types.Completion = undefined;
                        try std.testing.expectEqual(1, try loop.poll(&done, .{ .until = deadline }));
                        try std.testing.expectEqual(mox.types.Status.eof, done[0].status);
                    }
                    try loop.close(peer, .cancel, 0);
                    _ = try completion(&loop, deadline);
                    peer = try self.acceptClient(&loop, listener, deadline);
                    first_session = restored_session;
                    restored_session = null;
                    reply_index = 0;
                    index += 1;
                    continue;
                }
                try self.recoveryPage(&writer, if (restore_queries) 5 else index);
            } else if (self.scenario != .migration) {
                if (index < query_index) {
                    try self.answerRead(index, request.body, &writer);
                } else if (index < state_index) {
                    try queries.answer(index - query_index, request.body, &writer);
                } else if (index == state_index) {
                    _ = try zmt.api.messages.GetState.decode(request.body, .{});
                    try writer.writeInt(u32, 0xa56c2a3e);
                    for ([_]i32{ 10, 0, 1000, 2, 0 }) |v| try writer.writeInt(i32, v);
                } else if (index == state_index + 1) {
                    const query = try zmt.api.full.MessagesSendMessage.decode(request.body, .{});
                    try std.testing.expectEqualStrings("hello", query.message);
                    try std.testing.expectEqual(@as(i64, 701), query.random_id);
                    try std.testing.expect(query.silent and query.peer == .inputPeerSelf);
                    try writer.writeInt(u32, 0x9015e101); // updateShortSentMessage
                    for ([_]i32{ 2, 51, 11, 1, 1001 }) |v| try writer.writeInt(i32, v);
                } else if (index < media_index) {
                    try writes.answer(index - state_index - 2, request.body, &writer);
                } else if (index < download_index) {
                    try transfers.answer(index - media_index, request.body, &writer);
                } else if (index == download_index) {
                    const query = try zmt.api.full.UploadGetFile.decode(request.body, .{});
                    try std.testing.expect(query.offset == 0 and query.cdn_supported);
                    const doc = query.location.inputDocumentFileLocation;
                    try std.testing.expect(doc.id == 71 and doc.access_hash == -2);
                    try std.testing.expectEqualStrings("ref", doc.file_reference);
                    try (zmt.api.full.UploadFile{ .file = .{
                        .type = .{ .fileUnknown = .{} },
                        .mtime = 0,
                        .bytes = "loopback document",
                    } }).encode(&writer);
                } else if (index < dialog_index) {
                    try social.answer(index - social_index, request.body, &writer);
                } else if (index < organization_index) {
                    try dialog_state.answer(index - dialog_index, request.body, &writer);
                } else if (index < interaction_index) {
                    try organization.answer(index - organization_index, request.body, &writer);
                } else if (index < rich_index) {
                    const step = index - interaction_index;
                    if (try interactions.answer(step, request.body, &writer) == .withhold) {
                        index += 1;
                        continue;
                    }
                } else if (index < account_index) {
                    try rich.answer(index - rich_index, request.body, &writer, bot);
                } else if (index < community_index) {
                    try accounts.answer(index - account_index, request.body, &writer, bot);
                } else {
                    try community.answer(index - community_index, request.body, &writer, bot);
                }
            } else {
                const query = try zmt.api.full.AuthExportAuthorization.decode(request.body, .{});
                try std.testing.expectEqual(@as(i32, 3), query.dc_id);
                try writer.writeInt(u32, 0xb434e2b8);
                try writer.writeInt(i64, 200);
                try writer.writeBytes("synthetic authorization");
            }
            var body: [loopback_frame_bytes]u8 = undefined;
            const rpc = try zmt.mtproto.service.encode(.{ .rpc_result = .{
                .request_message_id = request.header.message_id.value,
                .result = try writer.written(),
            } }, &body, .{});
            const id = restored_session.?;
            const seconds = now.unix_seconds;
            if (self.fault == .exhausted and index == 2) {
                // Fail the reconnect identity read with a second mismatched packet.
                try sendReply(&loop, peer, deadline, id, seconds, reply_index, rpc, salt + 1);
                break;
            }
            if (self.mode == .login_import_rejected or
                (self.mode == .login_identity_rejected and index == 1))
            {
                const rejection = try zmt.mtproto.service.encode(.{ .bad_server_salt = .{
                    .bad_msg_id = request.header.message_id.value,
                    .bad_msg_seqno = request.header.sequence_no,
                    .error_code = 48,
                    .new_server_salt = salt + 1,
                } }, &result, .{});
                try sendReply(&loop, peer, deadline, id, seconds, reply_index, rejection, salt);
                break; // Require EOF without any retry.
            }
            if (login and index == 1) {
                const first = self.mode == .login_ack_first;
                writer.position = 0;
                const mixed = try identityWithCorrection(
                    &writer,
                    last_ack orelse return error.MissingAck,
                    rpc,
                    seconds,
                    first,
                );
                try sendReply(&loop, peer, deadline, id, seconds, reply_index + 2, mixed, salt);
                expected_ack = (@as(u64, seconds) << 32) | @as(u64, if (first) 9 else 5);
                index += 1;
                continue;
            }
            if (self.mode == .correction_before_identity or
                self.mode == .correction_after_identity)
            {
                writer.position = 0;
                const conflict = try identityWithCorrection(
                    &writer,
                    request.header,
                    rpc,
                    seconds,
                    self.mode == .correction_before_identity,
                );
                try sendReply(
                    &loop,
                    peer,
                    deadline,
                    id,
                    seconds,
                    reply_index + 2,
                    conflict,
                    salt,
                );
                break;
            }
            try sendReply(&loop, peer, deadline, id, seconds, reply_index, rpc, expected_salt);
            if (initial and self.mode != .first_queries and self.mode != .slow_first_queries) break;
            if (self.mode == .stress or self.mode == .final_frame or
                self.mode == .final_difference or self.mode == .final_channel_difference or
                self.mode.liveGap() or
                (self.mode == .restore_queries and index == 3) or
                (self.mode == .reject_middleware and index == 1) or
                (self.mode.channelMedia() and (index < 3 or self.mode == .channel_media)) or
                self.mode == .membership or (self.mode.membershipPage() and index == 1) or
                (self.mode.globalMedia() and (index < 2 or self.mode == .global_media)) or
                (!initial and self.mode != .business and self.mode != .recovery and index == 0))
                expected_ack = (@as(u64, now.unix_seconds) << 32) | (1 + 4 * reply_index);
            if (initial or (self.mode == .restore_queries and index == 2))
                push_ack = (@as(u64, now.unix_seconds) << 32) | (1 + 4 * reply_index);
            reply_index += 1;
            if (self.mode.liveGap() and index == 1) {
                writer.position = 0;
                try botGap(&writer, switch (self.mode) {
                    .reject_transient => .seq,
                    .pts_changed => .marker,
                    else => .pts,
                });
                const push = try writer.written();
                try sendReply(&loop, peer, deadline, id, seconds, reply_index, push, salt);
                // For a rejected callback, drain only the baseline ACK and expect EOF.
                if (self.mode == .transient_gap or self.mode == .pts_changed)
                    push_ack = (@as(u64, seconds) << 32) | (1 + 4 * reply_index);
                reply_index += 1;
            }
            if ((self.mode == .channel_media and index == 3) or
                (self.mode == .membership and index == 5) or
                (self.mode == .global_media and index == 2))
            {
                // The replayed push must not repeat the callback after the page was committed.
                writer.position = 0;
                try writer.writeInt(u32, zmt.api.constructor_ids.updateShort);
                if (self.mode == .global_media)
                    try globalDeletion(&writer)
                else if (self.mode == .membership)
                    try Membership.channel.encode(&writer)
                else
                    try channelDeletion(&writer);
                try writer.writeInt(i32, 1004);
                const push = try writer.written();
                try sendReply(&loop, peer, deadline, id, seconds, reply_index, push, salt);
                push_ack = (@as(u64, seconds) << 32) | (1 + 4 * reply_index);
                reply_index += 1;
            }
            if (self.mode == .channel and index == 3) {
                // A replay and then a gap: neither text may be emitted from the hint.
                for ([_]i32{ 22, 24 }) |pts| {
                    writer.position = 0;
                    try writer.writeInt(u32, zmt.api.constructor_ids.updateShort);
                    try writer.writeInt(u32, zmt.api.constructor_ids.updateNewChannelMessage);
                    try channelMessage(&writer, pts, "hint");
                    for ([_]i32{ pts, 1, 1002 }) |v| try writer.writeInt(i32, v);
                    const frame = try writer.written();
                    try sendReply(&loop, peer, deadline, id, seconds, reply_index, frame, salt);
                    reply_index += 1;
                }
            }
            if (self.mode == .recovery and index >= 4) {
                const pushes: []const i32 = if (index == 4) &.{ 11, 13 } else &.{14};
                for (pushes) |pts| {
                    writer.position = 0;
                    try writer.writeInt(u32, 0x313bc7f8);
                    try writer.writeInt(u32, 0);
                    try writer.writeInt(i32, pts);
                    try writer.writeInt(i64, 201);
                    try writer.writeString("live");
                    for ([_]i32{ pts, 1, 1005 }) |v| try writer.writeInt(i32, v);
                    const frame = try writer.written();
                    try sendReply(
                        &loop,
                        peer,
                        deadline,
                        id,
                        seconds,
                        reply_index,
                        frame,
                        expected_salt,
                    );
                    reply_index += 1;
                }
            }
            index += 1;
            if (index == steps and self.scenario != .migration and
                (self.mode == .business or self.mode == .final_frame or
                    self.mode == .restore_queries))
            {
                const pts: i32 = switch (self.mode) {
                    .final_frame => 2,
                    .restore_queries => 13, // A duplicate live frame ends the one-frame poll.
                    else => 19,
                };
                writer.position = 0;
                try writer.writeInt(u32, 0x313bc7f8); // updateShortMessage
                try writer.writeInt(u32, 0);
                try writer.writeInt(i32, 52);
                try writer.writeInt(i64, 201);
                try writer.writeString(if (self.mode == .final_frame) long_text else "received");
                for ([_]i32{ pts, 1, 1006 }) |v| try writer.writeInt(i32, v);
                const push = try writer.written();
                try sendReply(&loop, peer, deadline, id, seconds, reply_index, push, salt);
                // The RPC result and the final live push need distinct ACKs, in order.
                if (self.mode == .final_frame or self.mode == .restore_queries)
                    push_ack = (@as(u64, now.unix_seconds) << 32) | (1 + 4 * reply_index);
            }
        }
        // Drain any final ACKs until the client closes the connection.
        var drain: [512]u8 = undefined;
        while (true) {
            _ = try loop.recv(peer, &drain, .{ .deadline = deadline });
            var done: [1]mox.types.Completion = undefined;
            if (try loop.poll(&done, .{ .until = deadline }) == 0) return error.IoTimeout;
            if (done[0].status == .eof) break;
            if (done[0].status != .ok) return error.UnexpectedIoFailure;
            if (done[0].bytes == 0) break;
            if (self.fault == .exhausted or
                (self.mode != .business and self.mode != .recovery and self.mode != .channel))
                return error.UnexpectedClientBytes;
        }
    }

    fn exchange(
        loop: *Loop,
        peer: mox.types.Handle,
        deadline: u64,
        expected: []const u8,
        reply: []const u8,
    ) !void {
        var buf: [160]u8 = undefined;
        const request = buf[0..expected.len];
        _ = try loop.recvExact(peer, request, .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        try std.testing.expectEqualSlices(u8, expected, request);
        _ = try loop.sendAll(peer, reply, .{ .deadline = deadline });
        _ = try completion(loop, deadline);
    }

    fn acceptClient(
        self: *RestoredServer,
        loop: *Loop,
        listener: mox.types.Handle,
        deadline: u64,
    ) !mox.types.Handle {
        _ = try loop.accept(listener, .{ .deadline = deadline });
        const peer = (try completion(loop, deadline)).accepted orelse return error.AcceptMissing;
        if (self.tunnel) |kind| switch (kind) {
            .socks5 => {
                try exchange(loop, peer, deadline, &.{ 5, 1, 0 }, &.{ 5, 0 });
                try exchange(
                    loop,
                    peer,
                    deadline,
                    &.{ 5, 1, 0, 1, 127, 0, 0, 1, 1, 187 },
                    &.{ 5, 0, 0, 1, 127, 0, 0, 1, 1, 188 },
                );
            },
            .http_connect => try exchange(
                loop,
                peer,
                deadline,
                "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
                "HTTP/1.1 200 Connection Established\r\n\r\n",
            ),
        };
        var marker: [1]u8 = undefined;
        _ = try loop.recvExact(peer, &marker, .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        try std.testing.expectEqual(@as(u8, 0xef), marker[0]);
        return peer;
    }

    fn globalDeletion(w: *zmt.tl.Writer) !void {
        try w.writeInt(u32, zmt.api.constructor_ids.updateDeleteMessages);
        try w.writeVectorHeader(2);
        for ([_]i32{ 8, 11, 15, 2 }) |v| try w.writeInt(i32, v);
    }

    fn documentMessage(file: zmt.api.full.Document, caption: []const u8) zmt.api.full.Message {
        return .{ .message = .{
            .flags = 1 << 9,
            .flags2 = 0,
            .id = 11,
            .peer_id = .{ .peerUser = .{ .user_id = 201 } },
            .date = 1001,
            .message = caption,
            .media = .{ .messageMediaDocument = .{ .flags = 1, .document = file } },
        } };
    }

    fn globalMediaPage(w: *zmt.tl.Writer, slice: bool) !void {
        const full = zmt.api.full;
        const tags = zmt.api.constructor_ids;
        const file: full.Document = .{ .document = .{
            .flags = 0,
            .id = 501,
            .access_hash = -42,
            .file_reference = if (slice) "first-ref" else "edited-ref",
            .date = 1001,
            .mime_type = "application/octet-stream",
            .size = 1024,
            .dc_id = 2,
            .attributes = try full.Vector(full.DocumentAttribute).fromSlice(&.{}, .{}),
        } };
        const message = documentMessage(file, if (slice) long_text else "edited caption");
        const ttl: full.Message = .{ .messageService = .{
            .flags = 0,
            .id = 12,
            .peer_id = message.message.peer_id,
            .date = 1002,
            .action = .{ .messageActionSetMessagesTTL = .{
                .flags = 1,
                .period = 86400,
                .auto_setting_from = 201,
            } },
        } };

        const tag = if (slice) tags.@"updates.differenceSlice" else tags.@"updates.difference";
        try w.writeInt(u32, tag);
        try w.writeInt(u32, 0);
        try w.writeVectorHeader(1);
        if (slice) try message.encode(w) else try ttl.encode(w);
        try w.writeVectorHeader(0); // new_encrypted_messages
        try w.writeVectorHeader(if (slice) 0 else 4);
        if (!slice) {
            // The previous slice already committed this deletion.
            try w.writeInt(u32, tags.updateDeleteMessages);
            try w.writeVectorHeader(1);
            for ([_]i32{ 7, 11, 1 }) |v| try w.writeInt(i32, v);
            try w.writeInt(u32, tags.updateEditMessage);
            try message.encode(w);
            try w.writeInt(i32, 13);
            try w.writeInt(i32, 1);
            try globalDeletion(w);
            try globalDeletion(w);
        }
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        try w.writeInt(u32, tags.@"updates.state");
        const state: [5]i32 = if (slice) .{ 11, 0, 1001, 0, 0 } else .{ 15, 0, 1003, 3, 0 };
        for (state) |v| try w.writeInt(i32, v);
    }

    fn channelDeletion(w: *zmt.tl.Writer) !void {
        try w.writeInt(u32, zmt.api.constructor_ids.updateDeleteChannelMessages);
        try w.writeInt(i64, 77);
        try w.writeVectorHeader(2);
        for ([_]i32{ 15, 17, 26, 2 }) |v| try w.writeInt(i32, v);
    }

    fn channelMediaPage(w: *zmt.tl.Writer) !void {
        const full = zmt.api.full;
        const tags = zmt.api.constructor_ids;
        try w.writeInt(u32, tags.@"updates.channelDifference");
        try w.writeInt(u32, 1); // final
        try w.writeInt(i32, 26);
        const photo: full.MessageMedia = .{ .messageMediaPhoto = .{
            .flags = 1,
            .photo = .{ .photo = .{
                .flags = 0,
                .id = 12345,
                .access_hash = 42,
                .file_reference = "photo-ref",
                .date = 1003,
                .sizes = try full.Vector(full.PhotoSize).fromSlice(&.{
                    .{ .photoSize = .{ .type = "x", .w = 100, .h = 100, .size = 300 } },
                }, .{}),
                .dc_id = 2,
            } },
        } };
        var message: full.Message = .{ .message = .{
            .flags = 1 << 9,
            .flags2 = 0,
            .id = 22,
            .peer_id = .{ .peerChannel = .{ .channel_id = 77 } },
            .date = 1003,
            .message = long_text,
            .media = photo,
        } };
        const pin: full.Message = .{ .messageService = .{
            .flags = (1 << 8) | (1 << 3),
            .id = 23,
            .from_id = .{ .peerUser = .{ .user_id = 201 } },
            .peer_id = message.message.peer_id,
            .reply_to = .{ .messageReplyHeader = .{ .flags = 1 << 4, .reply_to_msg_id = 22 } },
            .date = 1003,
            .action = .{ .messageActionPinMessage = .{} },
        } };
        try w.writeVectorHeader(2);
        try message.encode(w);
        try pin.encode(w);
        try w.writeVectorHeader(4);
        try w.writeInt(u32, tags.updateDeleteChannelMessages);
        try w.writeInt(i64, 77);
        try w.writeVectorHeader(1);
        for ([_]i32{ 7, 21, 1 }) |v| try w.writeInt(i32, v);
        try w.writeInt(u32, tags.updateEditChannelMessage);
        message.message.message = "edited caption";
        try message.encode(w);
        try w.writeInt(i32, 24);
        try w.writeInt(i32, 1);
        try channelDeletion(w);
        try channelDeletion(w);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
    }

    fn channelMessage(w: *zmt.tl.Writer, id: i32, body: []const u8) !void {
        const tags = zmt.api.constructor_ids;
        try w.writeInt(u32, tags.message);
        try w.writeInt(u32, 0);
        try w.writeInt(u32, 0);
        try w.writeInt(i32, id);
        try w.writeInt(u32, tags.peerChannel);
        try w.writeInt(i64, 77);
        try w.writeInt(i32, 1002);
        try w.writeString(body);
    }

    fn channelAnswer(
        self: *const RestoredServer,
        index: usize,
        body: []const u8,
        w: *zmt.tl.Writer,
    ) !void {
        if (index == 1) {
            const query = try zmt.api.full.UpdatesGetDifference.decode(body, .{});
            try std.testing.expectEqual(10, query.pts);
            return self.recoveryPage(w, 4);
        }
        const query = try zmt.api.full.UpdatesGetChannelDifference.decode(body, .{});
        const peer = query.channel.inputChannel;
        try std.testing.expect(peer.channel_id == 77 and peer.access_hash == -71);
        const start: i32 = @intCast(18 + index);
        try std.testing.expectEqual(start, query.pts);
        if (self.mode.channelMedia() and index == 3) return channelMediaPage(w);
        const end = if (index == 4) @as(i32, 24) else start + 1;
        try w.writeInt(u32, zmt.api.constructor_ids.@"updates.channelDifference");
        try w.writeInt(u32, @intFromBool(index != 2));
        try w.writeInt(i32, end);
        try w.writeVectorHeader(@intCast(end - start));
        var id = start;
        while (id < end) {
            id += 1;
            const is_final = self.mode == .final_channel_difference and id == 22;
            try channelMessage(w, id, if (is_final) long_text else "authoritative");
        }
        for (0..3) |_| try w.writeVectorHeader(0);
    }

    fn expectInit(reader: *zmt.tl.Reader, version: []const u8) !void {
        try std.testing.expectEqual(@as(u32, 0xda9b0d0d), try reader.readInt(u32));
        try std.testing.expectEqual(@as(i32, 238), try reader.readInt(i32));
        try std.testing.expectEqual(@as(u32, 0xc1cd5ea9), try reader.readInt(u32));
        try std.testing.expectEqual(@as(u32, 0), try reader.readInt(u32));
        try std.testing.expectEqual(@as(i32, 123), try reader.readInt(i32));
        for (0..2) |_| _ = try reader.readBytes(256);
        try std.testing.expectEqualStrings(version, try reader.readBytes(256));
        for (0..3) |_| _ = try reader.readBytes(256);
    }

    fn answerBotLogin(
        self: *const RestoredServer,
        index: usize,
        body: []const u8,
        writer: *zmt.tl.Writer,
    ) !void {
        var reader: zmt.tl.Reader = .{ .input = body };
        try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
        if (index == 1) return self.answerRead(index, body[reader.position..], writer);

        try expectInit(&reader, zmt.version);
        const login = try zmt.api.full.AuthImportBotAuthorization.decodePrefix(&reader, .{});
        try reader.finish();
        try std.testing.expectEqual(123, login.api_id);
        try std.testing.expectEqualStrings("200:fixture", login.bot_auth_token);
        try (zmt.api.full.AuthAuthorization{ .authorization = .{
            .flags = 0,
            .user = .{ .user = .{
                .flags = 1 << 14,
                .flags2 = 0,
                .id = 200,
                .bot = true,
                .bot_info_version = 1,
            } },
        } }).encode(writer);
    }

    fn identityWithCorrection(
        writer: *zmt.tl.Writer,
        request: zmt.mtproto.encrypted.Header,
        rpc: []const u8,
        seconds: u32,
        correction_first: bool,
    ) ![]const u8 {
        const service = zmt.mtproto.service;
        var storage: [28]u8 = undefined;
        const correction = try service.encode(.{ .bad_server_salt = .{
            .bad_msg_id = request.message_id.value,
            .bad_msg_seqno = request.sequence_no,
            .error_code = 48,
            .new_server_salt = salt + 1,
        } }, &storage, .{});
        try writer.writeInt(u32, @backingInt(service.Constructor.msg_container));
        try writer.writeInt(i32, 2);
        // The first reply or pending query already used message ID suffix 1 and sequence 1.
        for (0..2) |index| {
            const repair = (index == 0) == correction_first;
            const part = if (repair) correction else rpc;
            const correction_seq: i32 = if (correction_first) 2 else 4;
            try writer.writeInt(u64, (@as(u64, seconds) << 32) | (5 + 4 * index));
            try writer.writeInt(i32, if (repair) correction_seq else 3);
            try writer.writeInt(i32, @intCast(part.len));
            @memcpy(writer.output[writer.position..][0..part.len], part);
            writer.position += part.len;
        }
        return writer.written();
    }

    fn botGap(writer: *zmt.tl.Writer, gap: enum { pts, seq, marker }) !void {
        const full = zmt.api.full;
        // A marker must defer the preceding text even with contiguous counters.
        const items = [_]full.Update{
            .{ .updateBotCallbackQuery = .{
                .flags = 1,
                .query_id = 501,
                .user_id = 201,
                .peer = .{ .peerUser = .{ .user_id = 201 } },
                .msg_id = 11,
                .chat_instance = 701,
                .data = "button",
            } },
            .{ .updateNewMessage = .{
                .message = .{ .message = .{
                    .flags = 0,
                    .flags2 = 0,
                    .id = 13,
                    .peer_id = .{ .peerUser = .{ .user_id = 201 } },
                    .date = 1001,
                    .message = "hint",
                } },
                .pts = if (gap == .pts) 13 else 12,
                .pts_count = 1,
            } },
            .{ .updateChannelUserTyping = .{
                .flags = 1,
                .channel_id = 32,
                .from_id = .{ .peerUser = .{ .user_id = 201 } },
                .top_msg_id = 7,
                .action = .{ .sendMessageUploadPhotoAction = .{ .progress = 43 } },
            } },
            .{ .updateBotInlineQuery = .{
                .flags = 0,
                .query_id = 502,
                .user_id = 201,
                .query = "lookup",
                .offset = "",
            } },
            .{ .updatePtsChanged = .{} },
        };
        const count: usize = if (gap == .marker) items.len else items.len - 1;
        try (full.Updates{ .updates = .{
            .updates = try full.Vector(full.Update).fromSlice(items[0..count], .{}),
            .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
            .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
            .date = 1001,
            .seq = if (gap == .seq) 4 else 3,
        } }).encode(writer);
    }

    fn recoveryPage(self: *const RestoredServer, w: *zmt.tl.Writer, index: usize) !void {
        const tags = zmt.api.constructor_ids;
        if (index == 4) {
            try w.writeInt(u32, tags.@"updates.differenceEmpty");
            try w.writeInt(i32, 1002);
            return w.writeInt(i32, 3);
        }
        const slice = index == 3;
        const tag = if (slice) tags.@"updates.differenceSlice" else tags.@"updates.difference";
        try w.writeInt(u32, tag);
        try w.writeInt(u32, 0);
        const ids: []const i32 = if (slice) &.{11} else &.{ 12, 13 };
        try w.writeVectorHeader(@intCast(ids.len));
        for (ids) |message_id| {
            try w.writeInt(u32, tags.message);
            try w.writeInt(u32, 0);
            try w.writeInt(u32, 0);
            try w.writeInt(i32, message_id);
            try w.writeInt(u32, tags.peerUser);
            try w.writeInt(i64, 201);
            try w.writeInt(i32, 1001);
            const use_long_text = switch (self.mode) {
                .reject_page => message_id == 11,
                .reject_middleware => message_id == 12,
                .final_difference => message_id == 13,
                else => false,
            };
            try w.writeString(if (use_long_text) long_text else "recovered");
        }
        for (0..4) |_| try w.writeVectorHeader(0);
        try w.writeInt(u32, tags.@"updates.state");
        const state: [5]i32 = if (slice) .{ 11, 0, 1001, 0, 0 } else .{ 13, 0, 1004, 4, 0 };
        for (state) |v| try w.writeInt(i32, v);
    }
    fn writeSelf(self: *const RestoredServer, writer: *zmt.tl.Writer, id: i64) !void {
        try writer.writeVectorHeader(1);
        try writer.writeInt(u32, 0xb1b8cc83); // user
        const bot_flag: u32 = if (self.scenario == .bot) 1 << 14 else 0;
        try writer.writeInt(u32, (1 << 10) | (1 << 1) | bot_flag);
        try writer.writeInt(u32, 0);
        try writer.writeInt(i64, id);
        try writer.writeString("Fixture");
        if (self.scenario == .bot) try writer.writeInt(i32, 1); // bot_info_version
    }

    fn answerRead(
        self: *const RestoredServer,
        index: usize,
        body: []const u8,
        w: *zmt.tl.Writer,
    ) !void {
        const full = zmt.api.full;
        switch (index) {
            1 => {
                const query = try full.UsersGetUsers.decode(body, .{});
                try std.testing.expectEqual(@as(u32, 1), query.id.count);
                var it = query.id.iterator();
                try std.testing.expect((try it.next()).? == .inputUserSelf);
                try self.writeSelf(w, 200);
            },
            2 => {
                const query = try full.ContactsResolveUsername.decode(body, .{});
                try std.testing.expectEqualStrings("other_user", query.username);
                try std.testing.expect(query.referer == null);
                try w.writeInt(u32, 0x7f077ad9); // contacts.resolvedPeer
                try w.writeInt(u32, 0x59511722); // peerUser
                try w.writeInt(i64, 201);
                try w.writeVectorHeader(0);
                try w.writeVectorHeader(1);
                try w.writeInt(u32, 0xb1b8cc83); // user with access_hash
                try w.writeInt(u32, 1);
                try w.writeInt(u32, 0);
                try w.writeInt(i64, 201);
                try w.writeInt(i64, -78);
            },
            3 => if (self.scenario == .bot) {
                const query = try full.UsersGetUsers.decode(body, .{});
                try std.testing.expectEqual(@as(u32, 1), query.id.count);
                var it = query.id.iterator();
                const target = (try it.next()).?.inputUser;
                try std.testing.expect(target.user_id == 201 and target.access_hash == 0);
                try w.writeVectorHeader(1);
                try w.writeInt(u32, zmt.api.constructor_ids.user);
                try w.writeInt(u32, 1);
                try w.writeInt(u32, 0);
                try w.writeInt(i64, 201);
                try w.writeInt(i64, -78);
            } else {
                const query = try full.MessagesGetDialogs.decode(body, .{});
                try std.testing.expect(query.limit == 5 and query.folder_id == 1);
                try std.testing.expect(query.offset_peer == .inputPeerEmpty and query.hash == 0);
                try w.writeInt(u32, 0x2dfdd993); // messages.dialogs
                try w.writeInt(u32, 0);
                for (0..4) |_| try w.writeVectorHeader(0);
            },
            4, 5 => {
                const query = try full.MessagesGetHistory.decode(body, .{});
                try std.testing.expect(query.peer == .inputPeerUser);
                try std.testing.expectEqual(@as(i64, 201), query.peer.inputPeerUser.user_id);
                try std.testing.expectEqual(@as(i64, -78), query.peer.inputPeerUser.access_hash);
                try std.testing.expect(query.limit == 5 and query.hash == 0);
                try std.testing.expect(query.offset_id == @as(i32, if (index == 4) 0 else 19));
                if (index == 4) {
                    try w.writeInt(u32, 0x5f206716); // messages.messagesSlice
                    try w.writeInt(u32, 0);
                    try w.writeInt(i32, 2);
                    try w.writeVectorHeader(1);
                    try w.writeInt(u32, 0x7600b9d3); // message
                    try w.writeInt(u32, 0);
                    try w.writeInt(u32, 0);
                    try w.writeInt(i32, 19);
                    try w.writeInt(u32, 0x59511722);
                    try w.writeInt(i64, 201);
                    try w.writeInt(i32, 1000);
                    try w.writeString("older");
                } else {
                    try w.writeInt(u32, 0x1d73e7ea); // messages.messages
                    try w.writeVectorHeader(0);
                }
                for (0..3) |_| try w.writeVectorHeader(0);
            },
            else => return error.UnexpectedReadRequest,
        }
    }

    fn sendReply(
        loop: *Loop,
        peer: mox.types.Handle,
        deadline: u64,
        session: u64,
        seconds: u32,
        index: usize,
        body: []const u8,
        server_salt: u64,
    ) !void {
        var ciphertext: [loopback_frame_bytes]u8 = undefined;
        const constructor = zmt.mtproto.service.Constructor;
        const seq: i32 = switch (std.mem.readInt(u32, body[0..4], .little)) {
            @backingInt(constructor.bad_server_salt), @backingInt(constructor.pong) => 0,
            @backingInt(constructor.msg_container) => 4,
            else => @intCast(1 + 2 * index),
        };
        const encrypted = try zmt.mtproto.encrypted.encode(.{
            .auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key),
            .header = .{
                .server_salt = server_salt,
                .session_id = session,
                .message_id = .{ .value = (@as(u64, seconds) << 32) | (1 + 4 * index) },
                .sequence_no = seq,
            },
            .body = body,
        }, &auth_key, .server_to_client, &@as([32]u8, @splat(0x88)), &ciphertext);
        var frame: [loopback_frame_bytes + 4]u8 = undefined;
        const bytes = try zmt.transport.abridged.encodeFrame(encrypted, &frame, ciphertext.len);
        _ = try loop.sendAll(peer, bytes, .{ .deadline = deadline });
        _ = try completion(loop, deadline);
    }
};

const SessionClient = integration.ClientWithLimits(Loop, loopback_frame_bytes, 8192);
const TestSession = integration.SessionWithClient(SessionClient);

const LiveCapture = struct {
    session: *TestSession,
    envelopes: usize = 0,
    texts: usize = 0,
    batch_updates: ?usize = null,
    expect_topic_short: bool = false,
    reactions: usize = 0,
    drafts: usize = 0,

    fn update(raw: ?*anyopaque, value: zmt.api.updates.Updates) !void {
        const self: *LiveCapture = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(@as(i64, 200), self.session.identity().?.id());
        try std.testing.expectError(error.NotificationReentry, self.session.close());
        try std.testing.expectError(error.NotificationReentry, self.session.poll(0));
        try std.testing.expectError(error.NotificationReentry, self.session.deleteMessages(.{
            .scope = .{ .account = .{} },
            .ids = &.{53},
        }, 0));
        if (self.batch_updates) |*count| {
            if (self.expect_topic_short) {
                try std.testing.expect(value == .short_sent_message);
                try std.testing.expectEqual(124, value.short_sent_message.id);
                self.expect_topic_short = false;
                return;
            }
            try std.testing.expect(value == .updates);
            try std.testing.expectError(
                error.NotificationReentry,
                self.session.leaveChat(.self, 0),
            );
            count.* += 1;
            return;
        }
        switch (self.envelopes) {
            0, 1, 4, 5 => try std.testing.expect(value == .short_sent_message),
            2 => try std.testing.expect(value == .short and value.short.update == .edit_message),
            3, 6 => try std.testing.expect(value == .updates),
            7 => try std.testing.expect(value == .short_message),
            else => return error.UnexpectedNotification,
        }
        self.envelopes += 1;
    }

    fn reaction(raw: ?*anyopaque, value: integration.events.Reaction) !void {
        const self: *LiveCapture = @ptrCast(@alignCast(raw.?));
        try std.testing.expect(value == .snapshot);
        const snapshot = value.snapshot;
        try std.testing.expect(snapshot.peer.user == 201 and snapshot.msg_id == 19);
        const reactions = try snapshot.reactions.value();
        const expected: u32 = if (self.reactions == 0) 1 else 0;
        try std.testing.expectEqual(expected, reactions.results.count);
        try std.testing.expectError(
            error.NotificationReentry,
            self.session.unpinMessage(.self, 19, 0),
        );
        self.reactions += 1;
    }

    fn draft(raw: ?*anyopaque, value: integration.events.Draft) !void {
        const self: *LiveCapture = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(3, self.batch_updates.?);
        try std.testing.expectEqual(301, value.peer.channel);
        try std.testing.expectEqual(33, value.top_msg_id.?);
        try std.testing.expect(value.saved_peer_id == null);
        try std.testing.expectEqualStrings("hello", value.draft.draftMessage.message);
        try std.testing.expectError(error.NotificationReentry, self.session.getAllDrafts(0));
        self.drafts += 1;
    }

    fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
        const self: *LiveCapture = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(@as(i64, 201), value.peer.user);
        if (self.texts == 0) {
            try std.testing.expectEqual(@as(usize, 3), self.envelopes);
            try std.testing.expect(value.edited and value.outgoing and value.id == 53);
            try std.testing.expectEqualStrings("edited", value.text);
        } else {
            try std.testing.expectEqual(@as(usize, 8), self.envelopes);
            try std.testing.expect(!value.edited and !value.outgoing);
            try std.testing.expectEqualStrings("received", value.text);
        }
        self.texts += 1;
    }
};

test "session blocks account operations before login and supports reuse after canceled open" {
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("session loop cleanup failed");
    var stop = std.atomic.Value(bool).init(true);
    const session = try std.testing.allocator.create(integration.Session);
    defer std.testing.allocator.destroy(session);
    try session.init(std.testing.io, &loop, &stop, .{});
    defer session.close() catch @panic("session cleanup failed");
    const network = integration.Network{
        .tunnel = .{ .kind = .socks5, .address = .loopback(1080) },
        .prefer_ipv6 = true,
    };
    try session.setNetwork(network);
    try std.testing.expectError(error.InvalidProxyAddress, session.setNetwork(.{
        .tunnel = .{ .kind = .socks5, .address = .loopback(0) },
    }));
    try std.testing.expectEqualDeep(network, session.client.network);
    const backend = integration.router.MoxBackend;
    const aux = try backend.create(std.testing.allocator, &session.client, &stop);
    defer backend.destroy(std.testing.allocator, aux) catch @panic("media cleanup failed");
    try std.testing.expectEqualDeep(network, aux.client.network);
    const deadline = session.now() + 10 * std.time.ns_per_s;
    try std.testing.expectError(error.ConnectionNotReady, session.heartbeat());
    var stats: integration.FollowStats = .{ .salt_rotations = 1 };
    try std.testing.expectError(error.ConnectionNotReady, session.follow(.{
        .dir = std.Io.Dir.cwd(),
        .stats = &stats,
    }, deadline));
    try expectFollowStats(.{}, stats);
    try std.testing.expectError(error.ConnectionNotReady, session.getContacts(&.{}, deadline));
    try std.testing.expectError(error.ConnectionNotReady, session.joinInvite("", deadline));
    try std.testing.expectError(error.ConnectionNotReady, session.editAdmin(.{
        .channel = .self,
        .user = .self,
        .rights = .remove,
    }, deadline));
    const media_options: integration.media.Options = .{ .peer = .self, .state_dir = .cwd() };
    try std.testing.expectError(
        error.ConnectionNotReady,
        session.sendAlbum(media_options, &.{}, deadline),
    );
    try std.testing.expect(session.media_router == null);
    try std.testing.expectError(error.ConnectionNotReady, session.logOutUser(deadline));
    try std.testing.expectError(error.InvalidLoginState, session.signIn("", deadline));
    try std.testing.expectError(error.InvalidLoginState, session.checkPassword("", deadline));
    try std.testing.expectError(error.Canceled, session.connectBot(2, .{
        .api_id = 123,
        .api_hash = "test",
        .bot_token = "test",
    }, deadline));
    try std.testing.expect(session.identity() == null);
    try session.close();
    try std.testing.expectEqualDeep(network, session.client.network);
    try session.setNetwork(.{});
    try std.testing.expect(session.client.network.tunnel == null);
    try std.testing.expectError(error.Canceled, session.connectUser(2, .{
        .init = .{
            .api_id = 123,
            .device_model = "loopback",
            .app_version = "test",
            .system_version = "test",
        },
        .api_hash = "test",
        .phone = "+12025550123",
    }, deadline));
    try session.close();
    var invalid: zmt.auth.saved.Authorization = std.mem.zeroes(zmt.auth.saved.Authorization);
    defer invalid.clear();
    try std.testing.expectError(
        error.InvalidSavedAuthorization,
        session.restoreBot(&invalid, 123, 200, deadline),
    );
    try std.testing.expect(session.client.handle == null and session.identity() == null);
}

test "restored user exchanges text, media, contacts and membership RPCs on one connection" {
    try runSession(false, .business);
}

test "restored Bot shares group operations but blocks user-only RPCs before transmission" {
    try runSession(true, .business);
}

test "follow restores account identity and repairs gaps without duplicate global texts" {
    try runSession(false, .recovery);
    try runSession(true, .recovery);
}

test "follow resumes from its committed cursor after EOF mid-frame" {
    try runScenario(false, .recovery, .truncated_frame);
}

test "follow negotiates the configured proxy before each encrypted connection" {
    try runVia(false, .recovery, .disconnect, .socks5);
    try runVia(true, .recovery, .disconnect, .http_connect);
}

test "follow rejects unknown salts and resumes only from verified salt corrections" {
    try runScenario(false, .recovery, .unknown_salt);
    try runScenario(false, .recovery, .corrected_salt);
    try runScenario(true, .recovery, .ack_salt);
}

test "follow carries a verified salt into the next reconnect after identity retry disconnects" {
    try runScenario(false, .recovery, .restore_salt);
}

test "follow stops on a second mismatch during the last allowed identity restore" {
    try runScenario(false, .recovery, .exhausted);
}

test "follow acknowledges a live frame after its text callback crosses the listening deadline" {
    try runSession(false, .final_frame);
}

test "follow ACKs global difference after its text callback crosses the listening deadline" {
    try runSession(false, .final_difference);
}

test "follow ACKs channel difference after its text callback crosses the listening deadline" {
    try runSession(false, .final_channel_difference);
}

fn exerciseFinalFrame(
    session: *TestSession,
    metadata: zmt.api.connection.Init,
    mode: RunMode,
) !void {
    const Delay = struct {
        client: *SessionClient,
        until: u64,
        remaining: []const i32,

        fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(self.remaining.len != 0 and self.client.now() < self.until);
            try std.testing.expectEqual(self.remaining[0], value.id);
            self.remaining = self.remaining[1..];
            if (self.remaining.len != 0) return;
            try std.testing.expectEqualStrings(long_text, value.text);
            try waitForDeadline(self.client, self.until);
            // The slow handler still owns the frame when the receive window closes.
            try std.testing.expectEqual(1, self.client.rpc.?.session.ackIds().len);
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const previous = session.handlers;
    defer session.handlers = previous;
    const account: integration.cursor_store.Binding = .{
        .api_id = 123,
        .account_id = 200,
        .bot = false,
    };
    const store: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    if (mode != .final_frame)
        try store.save(account, .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 });
    var delay: Delay = .{
        .client = &session.client,
        .until = session.now() + std.time.ns_per_s,
        .remaining = switch (mode) {
            .final_frame => &.{52},
            .final_difference => &.{ 11, 12, 13 },
            .final_channel_difference => &.{ 21, 22 },
            else => unreachable,
        },
    };
    session.handlers = .{ .context = &delay, .on_text = Delay.text };
    var reports: usize = 0;
    const current = try session.follow(.{
        .dir = tmp.dir,
        .user_init = metadata,
        .progress_context = &reports,
        .progress = struct {
            fn collect(ctx: ?*anyopaque, _: integration.FollowStats) void {
                const count: *usize = @ptrCast(@alignCast(ctx.?));
                count.* += 1;
            }
        }.collect,
        .channels = if (mode == .final_channel_difference) &.{.{
            .peer = .{ .channel = .{ .id = 77, .access_hash = -71 } },
            .initial_pts = 20,
        }} else &.{},
    }, delay.until);
    try std.testing.expectEqual(1, reports);
    try std.testing.expect(delay.remaining.len == 0 and session.now() >= delay.until);
    try std.testing.expect(session.now() < delay.until + std.time.ns_per_s);
    try std.testing.expect(!session.client.broken);
    try std.testing.expectEqual(0, session.client.rpc.?.session.ackIds().len);
    try std.testing.expectEqual(0, session.client.rpc.?.pendingCount());
    try std.testing.expectEqualDeep(current, (try store.load(account)).?);
    switch (mode) {
        .final_frame => try std.testing.expectEqual(2, current.pts),
        .final_difference => try std.testing.expectEqual(13, current.pts),
        .final_channel_difference => {
            try std.testing.expect(current.pts == 10 and current.seq == 3);
            const channels: integration.channel_store.Store = .{
                .io = std.testing.io,
                .dir = tmp.dir,
            };
            try std.testing.expectEqual(22, (try channels.load(.{
                .account = account,
                .channel_id = 77,
            })).?);
        },
        else => unreachable,
    }
}

test "follow recovers a channel gap from saved pts without duplicate texts or global pts changes" {
    try runSession(false, .channel);
    try runSession(true, .channel);
}

test "channel callback failure leaves the previous cursor and sends no page ACK" {
    try runSession(true, .reject_channel);
}

test "follow restores channel media, service, edit and deletion without replaying the hint" {
    try runSession(false, .channel_media);
    try runSession(true, .channel_media);
}

test "channel media or deletion handler failure keeps the committed slice and sends no page ACK" {
    try runSession(true, .reject_media);
    try runSession(false, .reject_delete);
}

test "global media recovery delivers the document, service, edit and deletion once in order" {
    try runSession(false, .global_media);
    try runSession(true, .global_media);
}

test "global media and deletion failures keep the prior slice and withhold the final ACK" {
    try runSession(true, .reject_global_media);
    try runSession(false, .reject_global_delete);
}

test "service callback failure in a mixed media page skips ACK, cursor commit and reconnect" {
    try runSession(true, .reject_global_service);
    try runSession(false, .reject_service);
}

test "Bot membership and join requests use account qts even for a watched channel" {
    try runSession(true, .membership);
}

test "Bot membership callback failures withhold the page ACK and preserve the last slice" {
    try runSession(true, .reject_member);
    try runSession(true, .reject_join_request);
}

const Membership = struct {
    session: *TestSession,
    mode: RunMode,
    last_qts: i32 = 30,
    channel_pages: usize = 0,

    const channel: zmt.api.full.Update = .{ .updateChannelParticipant = .{
        .flags = 2,
        .channel_id = 77,
        .date = 1002,
        .actor_id = 202,
        .user_id = 203,
        .new_participant = .{ .channelParticipant = .{ .flags = 0, .user_id = 203, .date = 1002 } },
        .qts = 32,
    } };

    fn answer(index: usize, body: []const u8, w: *zmt.tl.Writer) !void {
        const full = zmt.api.full;
        const tags = zmt.api.constructor_ids;
        if (index == 3) {
            const query = try full.UpdatesGetChannelDifference.decode(body, .{});
            try std.testing.expectEqual(77, query.channel.inputChannel.channel_id);
            try std.testing.expectEqual(20, query.pts);
            try w.writeInt(u32, tags.@"updates.channelDifference");
            try w.writeInt(u32, 1); // final
            try w.writeInt(i32, 21);
            try w.writeVectorHeader(0);
            try w.writeVectorHeader(2);
            try newer().encode(w); // Must prompt an account difference.
            try channel.encode(w); // An older hint cannot lower the target.
            try w.writeVectorHeader(0);
            return w.writeVectorHeader(0);
        }
        if (index == 5) {
            const query = try full.UpdatesGetChannelDifference.decode(body, .{});
            try std.testing.expectEqual(77, query.channel.inputChannel.channel_id);
            try std.testing.expectEqual(21, query.pts);
            try w.writeInt(u32, tags.@"updates.channelDifference");
            try w.writeInt(u32, 1);
            try w.writeInt(i32, 22);
            try w.writeVectorHeader(0);
            try w.writeVectorHeader(1);
            try newer().encode(w); // Already covered, no further account RPC.
            try w.writeVectorHeader(0);
            return w.writeVectorHeader(0);
        }

        const query = try full.UpdatesGetDifference.decode(body, .{});
        const slice = index == 1;
        try std.testing.expectEqual(10, query.pts);
        const expected: i32 = switch (index) {
            1 => 30,
            2 => 31,
            4 => 33,
            else => return error.UnexpectedRequest,
        };
        try std.testing.expectEqual(expected, query.qts);
        const tag = if (slice) tags.@"updates.differenceSlice" else tags.@"updates.difference";
        try w.writeInt(u32, tag);
        try w.writeInt(u32, 0);
        try w.writeVectorHeader(0); // new_messages
        try w.writeVectorHeader(0); // new_encrypted_messages
        try w.writeVectorHeader(if (slice) 1 else 3);
        if (index == 4) {
            try channel.encode(w); // Already committed on the preceding account page.
            try newer().encode(w);
            try newer().encode(w);
        } else if (slice) {
            const chat: full.Update = .{ .updateChatParticipant = .{
                .flags = 2,
                .chat_id = 76,
                .date = 1001,
                .actor_id = 202,
                .user_id = 203,
                .new_participant = .{ .chatParticipant = .{
                    .flags = 0,
                    .user_id = 203,
                    .inviter_id = 202,
                    .date = 1001,
                } },
                .qts = 31,
            } };
            try chat.encode(w);
        } else {
            const request: full.Update = .{ .updateBotChatInviteRequester = .{
                .flags = 1,
                .peer = .{ .peerChannel = .{ .channel_id = 77 } },
                .date = 1003,
                .user_id = 204,
                .about = "applicant",
                .invite = .{ .chatInvitePublicJoinRequests = .{} },
                .qts = 33,
                .query_id = 99,
            } };
            try channel.encode(w);
            try request.encode(w);
            try request.encode(w); // A repeated application must not reach the handler twice.
        }
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        try w.writeInt(u32, tags.@"updates.state");
        const state: [5]i32 = switch (index) {
            1 => .{ 10, 31, 1001, 0, 0 },
            2 => .{ 10, 33, 1003, 3, 0 },
            else => .{ 10, 34, 1004, 4, 0 },
        };
        for (state) |v| try w.writeInt(i32, v);
    }

    fn newer() zmt.api.full.Update {
        var item = channel;
        item.updateChannelParticipant.qts = 34;
        item.updateChannelParticipant.date = 1004;
        return item;
    }

    fn page(raw: ?*anyopaque, id: i64, value: zmt.api.channel_sync.Difference.Page) !void {
        const self: *Membership = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(77, id);
        if (self.channel_pages == 0) {
            try std.testing.expectEqual(2, value.other_updates.count);
            try std.testing.expectEqual(33, self.last_qts);
        } else {
            try std.testing.expectEqual(1, value.other_updates.count);
            try std.testing.expectEqual(34, self.last_qts);
        }
        self.channel_pages += 1;
    }

    fn member(raw: ?*anyopaque, value: integration.events.Member) !void {
        const self: *Membership = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
        try std.testing.expectEqual(self.last_qts + 1, value.qts);
        try std.testing.expect(value.actor_id == 202 and value.user_id == 203);
        switch (value.change) {
            .chat => try std.testing.expect(value.qts == 31 and value.peer.chat == 76),
            .channel => try std.testing.expect(
                (value.qts == 32 or value.qts == 34) and value.peer.channel == 77,
            ),
        }
        self.last_qts = value.qts;
        if (self.mode == .reject_member and value.qts == 32) return error.ConnectionClosed;
    }

    fn joinRequest(raw: ?*anyopaque, value: integration.events.JoinRequest) !void {
        const self: *Membership = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
        try std.testing.expectEqual(32, self.last_qts);
        const request = value.request;
        try std.testing.expect(request.qts == 33 and request.peer.peerChannel.channel_id == 77);
        try std.testing.expect(request.user_id == 204 and request.query_id.? == 99);
        try std.testing.expectEqualStrings("applicant", request.about);
        self.last_qts = request.qts;
        if (self.mode == .reject_join_request) return error.ConnectionClosed;
    }

    fn exercise(session: *TestSession, mode: RunMode, deadline: u64) !void {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const account: integration.cursor_store.Binding = .{
            .api_id = 123,
            .account_id = 200,
            .bot = true,
        };
        const binding: integration.channel_store.Binding = .{
            .account = account,
            .channel_id = 77,
        };
        const global: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
        const channels: integration.channel_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
        try global.save(account, .{
            .pts = 10,
            .qts = 30,
            .date = 1000,
            .seq = 2,
            .unread_count = 0,
        });
        try channels.save(binding, 20);
        var capture: Membership = .{ .session = session, .mode = mode };
        const previous = session.handlers;
        defer session.handlers = previous;
        session.handlers = .{
            .context = &capture,
            .on_member = member,
            .on_join_request = joinRequest,
            .on_channel_difference = page,
        };
        var stats: integration.FollowStats = .{};
        const result = session.follow(.{
            .dir = tmp.dir,
            .channels = &.{.{
                .peer = .{ .channel = .{ .id = 77, .access_hash = -71 } },
                .initial_pts = 19,
            }},
            .max_frames = 1,
            .stats = &stats,
        }, deadline);
        try std.testing.expectEqual(0, stats.reconnect_attempts);
        const expected_qts: i32 = switch (mode) {
            .reject_member => 32,
            .reject_join_request => 33,
            else => 34,
        };
        try std.testing.expectEqual(expected_qts, capture.last_qts);
        const success = mode == .membership;
        try std.testing.expectEqual(if (success) @as(usize, 2) else 0, capture.channel_pages);
        const expected_pts: i32 = if (success) 22 else 20;
        try std.testing.expectEqual(expected_pts, (try channels.load(binding)).?);
        const current = (try global.load(account)).?;
        try std.testing.expectEqual(10, current.pts);
        if (mode == .membership) {
            try std.testing.expectEqualDeep(current, try result);
            try std.testing.expect(current.qts == 34 and current.seq == 4);
            try std.testing.expectEqual(0, session.client.rpc.?.session.ackIds().len);
        } else {
            try std.testing.expectError(error.ConnectionClosed, result);
            try std.testing.expect(current.qts == 31 and current.date == 1001 and current.seq == 2);
        }
    }
};

fn exerciseGlobalMedia(
    session: *TestSession,
    metadata: zmt.api.connection.Init,
    mode: RunMode,
    deadline: u64,
) !void {
    const Capture = struct {
        session: *TestSession,
        mode: RunMode,
        storage: [32]u8 = undefined,
        original: ?integration.download.Source = null,
        ttl_changed: bool = false,
        edited: bool = false,
        deleted: bool = false,

        fn media(raw: ?*anyopaque, value: integration.events.Media) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expect(!self.edited and !self.deleted and !value.outgoing);
            try std.testing.expectEqual(self.original != null, value.edited);
            try std.testing.expectEqual(self.ttl_changed, value.edited);
            try std.testing.expectEqual(11, value.id);
            try std.testing.expectEqual(201, value.peer.user);
            try std.testing.expectEqual(201, value.sender.?.user);
            const source = try value.source();
            const file = source.location.inputDocumentFileLocation;
            try std.testing.expectEqual(501, file.id);
            if (!value.edited) {
                try std.testing.expectEqualStrings(long_text, value.caption);
                self.original = try source.copy(&self.storage);
                return;
            }
            try std.testing.expectEqualStrings("edited caption", value.caption);
            try std.testing.expectEqualStrings("edited-ref", file.file_reference);
            self.edited = true;
            if (self.mode == .reject_global_media) return error.ConnectionClosed;
        }

        fn service(raw: ?*anyopaque, value: integration.events.Service) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(self.original != null and !self.ttl_changed and !self.edited);
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expectEqual(12, value.id);
            try std.testing.expectEqual(201, value.peer.user);
            try std.testing.expectEqual(1002, value.date);
            try std.testing.expect(value.sender == null and value.reply_to == null);
            try std.testing.expect(!value.outgoing and !value.edited);
            const ttl = value.action.messageActionSetMessagesTTL;
            try std.testing.expectEqual(86400, ttl.period);
            try std.testing.expectEqual(201, ttl.auto_setting_from.?);
            self.ttl_changed = true;
            if (self.mode == .reject_global_service) return error.ConnectionClosed;
        }

        fn deletion(raw: ?*anyopaque, value: integration.events.Delete) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expect(self.edited and !self.deleted);
            try std.testing.expect(value.channel_id == null);
            var ids = value.ids.iterator();
            try std.testing.expectEqual(8, (try ids.next()).?);
            try std.testing.expectEqual(11, (try ids.next()).?);
            try std.testing.expect(try ids.next() == null);
            self.deleted = true;
            if (self.mode == .reject_global_delete) return error.ConnectionClosed;
        }

        fn text(_: ?*anyopaque, _: integration.events.Text) !void {
            return error.UnexpectedText;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    const binding: integration.cursor_store.Binding = .{
        .api_id = 123,
        .account_id = 200,
        .bot = session.identity().? == .bot,
    };
    try store.save(binding, .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 });
    var capture: Capture = .{ .session = session, .mode = mode };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{
        .context = &capture,
        .on_media = Capture.media,
        .on_service = Capture.service,
        .on_delete = Capture.deletion,
        .on_text = Capture.text,
    };
    var stats: integration.FollowStats = .{};
    const result = session.follow(.{
        .dir = tmp.dir,
        .user_init = metadata,
        .max_frames = 1,
        .stats = &stats,
    }, deadline);
    try std.testing.expectEqual(0, stats.reconnect_attempts);
    try std.testing.expect(capture.ttl_changed);
    try std.testing.expectEqual(mode != .reject_global_service, capture.edited);
    try std.testing.expectEqual(capture.edited and mode != .reject_global_media, capture.deleted);
    const original = capture.original.?.location.inputDocumentFileLocation;
    try std.testing.expect(original.file_reference.ptr == capture.storage[0..].ptr);
    try std.testing.expectEqualStrings("first-ref", original.file_reference);
    const current = (try store.load(binding)).?;
    if (mode == .global_media) {
        try std.testing.expectEqualDeep(current, try result);
        try std.testing.expect(current.pts == 15 and current.date == 1003 and current.seq == 3);
        try std.testing.expectEqual(0, session.client.rpc.?.session.ackIds().len);
    } else {
        try std.testing.expectError(error.ConnectionClosed, result);
        try std.testing.expect(session.client.broken and !session.client.notification_active);
        try std.testing.expect(current.pts == 11 and current.date == 1001 and current.seq == 2);
    }
}

fn exerciseChannels(
    session: *TestSession,
    metadata: zmt.api.connection.Init,
    mode: RunMode,
    deadline: u64,
) !void {
    const Capture = struct {
        session: *TestSession,
        mode: RunMode,
        media_count: usize = 0,
        pinned: bool = false,
        deleted: bool = false,
        next: i32 = 21,
        pages: u32 = 0,

        fn page(raw: ?*anyopaque, id: i64, value: zmt.api.channel_sync.Difference.Page) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(77, id);
            try std.testing.expectError(error.NotificationReentry, self.session.close());
            try std.testing.expectEqual(self.pages != 0, value.final);
            if (value.final and self.mode.channelMedia())
                try std.testing.expectEqual(4, value.other_updates.count);
            self.pages += 1;
            if (self.mode == .reject_channel) return error.ConnectionClosed;
        }

        fn media(raw: ?*anyopaque, value: integration.events.Media) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(self.pages == 2 and self.media_count < 2 and !self.deleted);
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expectEqual(77, value.peer.channel);
            try std.testing.expectEqual(22, value.id);
            try std.testing.expectEqual(self.media_count == 1, value.edited);
            try std.testing.expectEqual(self.pinned, value.edited);
            const expected: []const u8 = if (value.edited) "edited caption" else long_text;
            try std.testing.expectEqualStrings(expected, value.caption);
            const media_value = try value.media.value();
            const photo = media_value.messageMediaPhoto.photo.?.photo;
            try std.testing.expectEqual(12345, photo.id);
            try std.testing.expectEqualStrings("photo-ref", photo.file_reference);
            const source = try value.source();
            try std.testing.expectEqual(300, source.size);
            const file = source.location.inputPhotoFileLocation;
            try std.testing.expectEqualStrings("x", file.thumb_size);
            self.media_count += 1;
            if (self.mode == .reject_media) return error.ConnectionClosed;
        }

        fn service(raw: ?*anyopaque, value: integration.events.Service) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(self.pages == 2 and self.media_count == 1 and !self.pinned);
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expectEqual(23, value.id);
            try std.testing.expectEqual(77, value.peer.channel);
            try std.testing.expectEqual(201, value.sender.?.user);
            try std.testing.expectEqual(1003, value.date);
            try std.testing.expect(!value.outgoing and !value.edited);
            try std.testing.expect(value.action == .messageActionPinMessage);
            try std.testing.expectEqual(22, value.reply_to.?.message.message_id.?);
            self.pinned = true;
            if (self.mode == .reject_service) return error.ConnectionClosed;
        }

        fn deletion(raw: ?*anyopaque, value: integration.events.Delete) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(self.pages == 2 and self.media_count == 2 and !self.deleted);
            try std.testing.expectEqual(1, self.session.client.rpc.?.session.ackIds().len);
            try std.testing.expectEqual(77, value.channel_id.?);
            var ids = value.ids.iterator();
            try std.testing.expectEqual(15, (try ids.next()).?);
            try std.testing.expectEqual(17, (try ids.next()).?);
            try std.testing.expect(try ids.next() == null);
            self.deleted = true;
            if (self.mode == .reject_delete) return error.ConnectionClosed;
        }

        fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(self.next, value.id);
            try std.testing.expectEqual(77, value.peer.channel);
            try std.testing.expectEqualStrings("authoritative", value.text);
            self.next += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const account: integration.cursor_store.Binding = .{
        .api_id = 123,
        .account_id = 200,
        .bot = session.identity().? == .bot,
    };
    const binding: integration.channel_store.Binding = .{ .account = account, .channel_id = 77 };
    const global: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    const store: integration.channel_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    try global.save(account, .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 });
    const reject = mode == .reject_channel;
    if (!reject) try store.save(binding, 20);
    var capture: Capture = .{ .session = session, .mode = mode };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{
        .context = &capture,
        .on_channel_difference = Capture.page,
        .on_text = Capture.text,
        .on_media = Capture.media,
        .on_service = Capture.service,
        .on_delete = Capture.deletion,
    };
    try std.testing.expectError(error.InvalidChannel, session.follow(.{
        .dir = tmp.dir,
        .user_init = metadata,
        .channels = &.{.{ .peer = .self, .initial_pts = 20 }},
    }, deadline));
    var stats: integration.FollowStats = .{};
    const result = session.follow(.{
        .dir = tmp.dir,
        .user_init = metadata,
        .channels = &.{.{
            .peer = .{ .channel = .{ .id = 77, .access_hash = -71 } },
            .initial_pts = if (reject) 20 else 19,
        }},
        .max_frames = if (mode.channelMedia()) 1 else 2,
        .stats = &stats,
    }, deadline);
    try std.testing.expectEqual(0, stats.reconnect_attempts);
    if (mode.channelMedia()) {
        try std.testing.expect(capture.pages == 2 and capture.next == 22);
        const edited = mode != .reject_media and mode != .reject_service;
        try std.testing.expectEqual(if (edited) @as(usize, 2) else 1, capture.media_count);
        try std.testing.expectEqual(mode != .reject_media, capture.pinned);
        try std.testing.expectEqual(edited, capture.deleted);
        const current = (try global.load(account)).?;
        try std.testing.expect(current.pts == 10 and current.seq == 3);
        if (mode == .channel_media) {
            try std.testing.expectEqualDeep(current, try result);
            try std.testing.expectEqual(26, (try store.load(binding)).?);
        } else {
            try std.testing.expectError(error.ConnectionClosed, result);
            try std.testing.expect(session.client.broken);
            try std.testing.expectEqual(21, (try store.load(binding)).?);
        }
    } else if (reject) {
        try std.testing.expectError(error.ConnectionClosed, result);
        try std.testing.expect(session.client.broken);
        try std.testing.expect(capture.pages == 1 and capture.next == 21);
        try std.testing.expectEqual(20, (try store.load(binding)).?);
    } else {
        const current = try result;
        try std.testing.expect(current.pts == 10 and current.seq == 3);
        try std.testing.expectEqualDeep(current, (try global.load(account)).?);
        try std.testing.expect(capture.pages == 3 and capture.next == 25);
        try std.testing.expectEqual(24, (try store.load(binding)).?);
    }
}

fn expectFollowStats(expected: integration.FollowStats, actual: integration.FollowStats) !void {
    try std.testing.expectEqual(expected.heartbeats, actual.heartbeats);
    try std.testing.expectEqual(expected.pongs, actual.pongs);
    try std.testing.expectEqual(expected.salt_requests, actual.salt_requests);
    try std.testing.expectEqual(expected.salt_schedules, actual.salt_schedules);
    try std.testing.expectEqual(expected.salt_rotations, actual.salt_rotations);
    try std.testing.expectEqual(expected.reconnect_attempts, actual.reconnect_attempts);
    try std.testing.expectEqual(expected.recoveries, actual.recoveries);
    try std.testing.expectEqual(expected.timeouts, actual.timeouts);
    try std.testing.expectEqual(expected.last_timeout, actual.last_timeout);
    try std.testing.expectEqual(expected.last_failure, actual.last_failure);
    try std.testing.expectEqual(expected.salt_mismatches, actual.salt_mismatches);
    try std.testing.expectEqual(expected.salt_corrections, actual.salt_corrections);
    try std.testing.expectEqual(expected.last_mismatch, actual.last_mismatch);
}

fn exerciseFollow(
    session: *TestSession,
    bot: bool,
    metadata: zmt.api.connection.Init,
    fault: RecoveryFault,
    deadline: u64,
) !void {
    const Capture = struct {
        session: *TestSession,
        store: integration.cursor_store.Store,
        next_id: i32 = 11,
        pages: usize = 0,
        reports: usize = 0,
        snapshot: integration.FollowStats = .{},
        active: ?*integration.FollowStats = null,
        reentry_blocked: bool = false,

        fn progress(raw: ?*anyopaque, stats: integration.FollowStats) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.reports += 1;
            self.snapshot = stats;
            _ = self.session.follow(.{
                .dir = self.store.dir,
                .stats = self.active,
            }, self.session.now()) catch |err| {
                self.reentry_blocked = err == error.NotificationReentry;
                return;
            };
        }

        fn page(raw: ?*anyopaque, value: zmt.api.update_sync.Difference.Page) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectError(error.NotificationReentry, self.session.close());
            try std.testing.expectError(error.CursorInUse, self.store.lockWriter());
            try std.testing.expectEqual(self.pages + 1, value.new_messages.count);
            self.pages += 1;
        }

        fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(self.next_id, value.id);
            const expected = if (value.id == 14) "live" else "recovered";
            try std.testing.expectEqualStrings(expected, value.text);
            try std.testing.expectEqual(@as(i64, 201), value.sender.?.user);
            self.next_id += 1;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    const binding: integration.cursor_store.Binding = .{
        .api_id = 123,
        .account_id = 200,
        .bot = bot,
    };
    try store.save(binding, .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 });
    var capture: Capture = .{ .session = session, .store = store };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{
        .context = &capture,
        .on_difference = Capture.page,
        .on_text = Capture.text,
    };
    if (!bot) {
        try std.testing.expectError(error.MissingUserInit, session.follow(.{
            .dir = tmp.dir,
        }, deadline));
    }
    var stats: integration.FollowStats = .{ .heartbeats = 99 };
    try std.testing.expectError(error.InvalidPageLimit, session.follow(.{
        .dir = tmp.dir,
        .stats = &stats,
        .max_pages = 0,
    }, deadline));
    try expectFollowStats(.{}, stats);
    stats.heartbeats = 99;
    capture.active = &stats;
    const options: integration.FollowOptions = .{
        .dir = tmp.dir,
        .user_init = if (bot) null else metadata,
        .stats = &stats,
        .progress = Capture.progress,
        .progress_context = &capture,
        .max_frames = 3,
        .retry = .{
            .max_attempts = if (fault == .restore_salt) 2 else 1,
            .initial_delay_ns = std.time.ns_per_ms,
        },
    };
    {
        const writer = try store.lockWriter();
        defer writer.close(store.io);
        try std.testing.expectError(error.CursorInUse, session.follow(options, deadline));
        try std.testing.expectEqual(0, capture.reports);
        try expectFollowStats(.{}, stats);
        try std.testing.expectEqual(10, (try store.load(binding)).?.pts);
        try std.testing.expect(capture.pages == 0 and capture.next_id == 11);
        try std.testing.expectEqual(@as(i64, 200), session.identity().?.id());
    }
    if (fault == .exhausted) {
        try std.testing.expectError(error.InvalidSalt, session.follow(options, deadline));
        (try store.lockWriter()).close(store.io);
        try std.testing.expectEqual(0, capture.reports);
        try std.testing.expectEqual(1, stats.reconnect_attempts);
        try std.testing.expectEqual(0, stats.recoveries);
        try std.testing.expect(stats.last_failure == .identity);
        try std.testing.expectEqual(2, stats.salt_mismatches);
        try std.testing.expect(stats.last_mismatch == .rpc_result);
        try std.testing.expect(session.identity() == null);
        try std.testing.expectEqual(10, (try store.load(binding)).?.pts);
        try std.testing.expect(capture.pages == 0 and capture.next_id == 11);
        return;
    }
    const current = try session.follow(options, deadline);
    (try store.lockWriter()).close(store.io);
    try std.testing.expectEqual(1, capture.reports);
    try std.testing.expect(capture.reentry_blocked);
    try expectFollowStats(stats, capture.snapshot);
    try std.testing.expect(current.pts == 14 and current.seq == 4 and current.date == 1005);
    try expectFollowStats(.{
        .reconnect_attempts = options.retry.max_attempts,
        .recoveries = 1,
        .last_failure = if (fault == .restore_salt) .identity else .difference,
        .salt_mismatches = @intFromBool(fault == .unknown_salt),
        .salt_corrections = @intFromBool(fault == .corrected_salt or fault == .ack_salt),
        .last_mismatch = if (fault == .unknown_salt) .updates else null,
    }, stats);
    try std.testing.expectEqualDeep(current, (try store.load(binding)).?);
    try std.testing.expect(capture.pages == 2 and capture.next_id == 15);
    try std.testing.expectEqual(@as(i64, 200), session.identity().?.id());
    const context: *anyopaque = @ptrCast(session);
    try std.testing.expect(session.client.notification_context == context);
}

fn checkSessionReads(session: *TestSession, bot: bool, deadline: u64) !void {
    var profile_buffer: [256]u8 = undefined;
    var output: [256]u8 = undefined;
    const me = try session.getMe(&profile_buffer, deadline);
    try std.testing.expect(me.id == 200 and me.bot == bot);
    try std.testing.expectError(
        error.InvalidUsername,
        session.resolveUsername("@@bad", &output, deadline),
    );
    const peer = try session.resolveUsername("@other_user", &output, deadline);
    try std.testing.expect(peer.user.id == 201 and peer.user.access_hash == -78);
    const options: integration.history.Options = .{ .peer = peer, .limit = 5 };
    if (bot) {
        try std.testing.expectError(error.InvalidUser, session.resolveBotSender(200, deadline));
        try std.testing.expectEqualDeep(peer, try session.resolveBotSender(201, deadline));
        try std.testing.expectError(
            error.UserAccountRequired,
            session.getDialogs(.{}, &output, deadline),
        );
        try std.testing.expectError(
            error.UserAccountRequired,
            session.getHistory(options, &output, deadline),
        );
    } else {
        try std.testing.expectError(error.BotAccountRequired, session.resolveBotSender(201, deadline));
        try std.testing.expectError(
            error.InvalidHistoryBounds,
            session.getHistory(.{ .peer = peer, .limit = 101 }, &output, deadline),
        );
        const dialogs = try session.getDialogs(.{ .limit = 5, .folder_id = 1 }, &output, deadline);
        try std.testing.expect(dialogs.dialogs.count == 0 and try dialogs.nextOffset() == null);
        const page = try session.getHistory(options, &output, deadline);
        var it = page.messages.iterator();
        const first = (try it.next()).?;
        try std.testing.expectEqualStrings("older", first.message.message);
        const last = try session.getHistory(page.next.?, &output, deadline);
        try std.testing.expect(last.messages.count == 0 and last.next == null);
    }
    try queries.exercise(session, bot, peer, deadline);
    // A subsequent receive must not invalidate the caller's separate profile data.
    try std.testing.expectEqualStrings("Fixture", me.first_name.?);
    try std.testing.expectError(error.UpdatesNotStarted, session.poll(deadline));
}

fn captureDocument(storage: []u8, size: i64) !integration.download.Source {
    const Capture = struct {
        storage: []u8,
        source: ?integration.download.Source = null,

        fn receive(raw: ?*anyopaque, value: integration.events.Media) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.source = try (try value.source()).copy(self.storage);
        }
    };
    const full = zmt.api.full;
    const file: full.Document = .{ .document = .{
        .flags = 0,
        .id = 71,
        .access_hash = -2,
        .file_reference = "ref",
        .date = 1001,
        .mime_type = "application/octet-stream",
        .size = size,
        .dc_id = 2,
        .attributes = try full.Vector(full.DocumentAttribute).fromSlice(&.{}, .{}),
    } };
    const envelope: full.Updates = .{ .updateShort = .{
        .date = 1001,
        .update = .{ .updateNewMessage = .{
            .message = RestoredServer.documentMessage(file, "document"),
            .pts = 11,
            .pts_count = 1,
        } },
    } };
    var bytes: [512]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try envelope.encode(&writer);
    var capture: Capture = .{ .storage = storage };
    const handlers: integration.events.Handlers = .{
        .context = &capture,
        .on_media = Capture.receive,
    };
    try handlers.dispatch(try zmt.api.updates.Updates.decode(try writer.written(), .{}));
    @memset(&bytes, 0);
    return capture.source orelse error.MissingDocument;
}

fn checkSessionDownload(
    session: *TestSession,
    stop: *std.atomic.Value(bool),
    deadline: u64,
) !void {
    var state = std.testing.tmpDir(.{ .iterate = true });
    defer state.cleanup();
    var target = std.testing.tmpDir(.{ .iterate = true });
    defer target.cleanup();
    const expected = "loopback document";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(expected, &digest, .{});
    var storage: [integration.download.Source.max_copy_bytes]u8 = undefined;
    const options: integration.download.Options = .{
        .source = try captureDocument(&storage, expected.len),
        .state_dir = state.dir,
        .dir = target.dir,
        .name = "saved.bin",
        .expected_sha256 = digest,
    };
    try std.testing.expectError(
        error.DeadlineExceeded,
        session.downloadMedia(options, session.now()),
    );
    stop.store(true, .release);
    try std.testing.expectError(error.Canceled, session.downloadMedia(options, deadline));
    stop.store(false, .release);
    const result = try session.downloadMedia(options, deadline);
    try std.testing.expectEqual(expected.len, result.done);
    try std.testing.expectEqualSlices(u8, &digest, &result.digest);
    const file = try target.dir.openFile(std.testing.io, options.name, .{});
    defer file.close(std.testing.io);
    var bytes: [32]u8 = undefined;
    const length = try file.readPositionalAll(std.testing.io, &bytes, 0);
    try std.testing.expectEqualStrings(expected, bytes[0..length]);
}

fn runSession(bot: bool, mode: RunMode) !void {
    try runScenario(bot, mode, .disconnect);
}

fn runScenario(bot: bool, mode: RunMode, fault: RecoveryFault) !void {
    return runVia(bot, mode, fault, null);
}

fn runVia(bot: bool, mode: RunMode, fault: RecoveryFault, tunnel: ?integration.proxy.Kind) !void {
    var server: RestoredServer = .{
        .tunnel = tunnel,
        .scenario = if (bot) .bot else .user,
        .mode = mode,
        .fault = fault,
    };
    const thread = try std.Thread.spawn(.{}, RestoredServer.entry, .{&server});
    var joined = false;
    defer if (!joined) thread.join();
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("session loop cleanup failed");
    const deadline = loop.now() + 30 * std.time.ns_per_s;
    while (server.port.load(.acquire) == 0) {
        if (loop.now() >= deadline) return error.ServerStartupTimeout;
        try std.Thread.yield();
    }
    var session: TestSession = undefined;
    var capture: LiveCapture = .{ .session = &session };
    const stop = &server.stop;
    try session.init(std.testing.io, &loop, stop, .{
        .context = &capture,
        .on_updates = LiveCapture.update,
        .on_text = LiveCapture.text,
        .on_reaction = LiveCapture.reaction,
        .on_draft = LiveCapture.draft,
    });
    defer session.close() catch @panic("session cleanup failed");
    const address = mox.types.Address.loopback(server.port.load(.acquire));
    if (tunnel) |kind| {
        try session.setNetwork(.{
            .tunnel = .{ .kind = kind, .address = address },
            .prefer_ipv6 = kind == .http_connect,
        });
        session.client.endpoint = switch (kind) {
            .socks5 => .loopback(443),
            .http_connect => .ipv6(@bitCast(std.mem.nativeToBig(u128, 1)), 443, 0),
        };
    } else {
        session.client.endpoint = address;
    }
    const time = try integration.wallTime(std.testing.io);
    var saved: zmt.auth.user_store.Snapshot = .{
        .api_id = 123,
        .user_id = 200,
        .authorization = .{ .key = .{
            .bytes = auth_key,
            .id = zmt.crypto.kdf.authKeyId(&auth_key),
            .dc = 2,
            .server_salt = if (mode == .stale_salt or mode == .repeated_salt) salt - 1 else salt,
            .server_time = @intCast(time.unix_seconds),
        }, .clock_offset_ns = 0 },
    };
    defer saved.clear();
    const metadata: zmt.api.connection.Init = .{
        .api_id = 123,
        .device_model = "loopback",
        .app_version = "test",
        .system_version = "test",
    };
    try std.testing.expect(session.identity() == null);
    if (initialBotRestore(mode) or freshBotLogin(mode)) {
        if (freshBotLogin(mode)) {
            try session.client.openSaved(&saved.authorization);
            try exerciseBotLogin(&session.client, mode, deadline);
        } else {
            try exerciseFirstRestore(&session, &saved.authorization, mode, deadline);
        }
        try session.close();
        thread.join();
        joined = true;
        if (server.failure) |failure| return failure;
        return;
    }
    if (bot) {
        try session.restoreBot(&saved.authorization, 123, 200, deadline);
        try std.testing.expectEqual(@as(i64, 200), session.identity().?.bot);
        var copy = try session.botSnapshot();
        defer copy.clear();
        try std.testing.expectEqual(saved.authorization.key.id, copy.key.id);
        try std.testing.expectError(error.UnexpectedAccountIdentity, session.userSnapshot());
        try std.testing.expectError(error.UnexpectedAccountIdentity, session.logOutUser(deadline));
    } else if (mode == .repeated_salt) {
        try std.testing.expectError(error.ServerRejectedRequest, session.restoreUser(metadata, &saved, deadline));
        try std.testing.expect(session.identity() == null);
    } else {
        try session.restoreUser(metadata, &saved, deadline);
        var copy = try session.userSnapshot();
        defer copy.clear();
        try std.testing.expectEqual(saved.user_id, copy.user_id);
        try std.testing.expectError(error.UnexpectedAccountIdentity, session.botSnapshot());
    }
    try std.testing.expectError(error.InvalidSessionState, session.setNetwork(.{}));
    if (mode != .business) {
        if (mode == .recovery) {
            try exerciseFollow(&session, bot, metadata, fault, deadline);
        } else if (mode.liveGap() or pushesDuringRestore(mode)) {
            try exerciseBotGap(&session, mode, deadline);
        } else if (mode == .final_frame or mode == .final_difference or
            mode == .final_channel_difference)
        {
            try exerciseFinalFrame(&session, metadata, mode);
        } else if (mode == .channel or mode == .reject_channel or mode.channelMedia()) {
            try exerciseChannels(&session, metadata, mode, deadline);
        } else if (mode.membershipPage()) {
            try Membership.exercise(&session, mode, deadline);
        } else if (mode.globalMedia()) {
            try exerciseGlobalMedia(&session, metadata, mode, deadline);
        } else {
            try exerciseFault(&session, mode, deadline);
        }
        try session.close();
        thread.join();
        joined = true;
        if (server.failure) |failure| return failure;
        return;
    }
    try checkSessionReads(&session, bot, deadline);
    try std.testing.expectEqual(@as(i32, 10), (try session.startUpdates(deadline)).pts);
    try std.testing.expectError(error.InvalidPeer, session.sendText(.{
        .peer = .{ .chat = -1 },
        .message = "invalid",
        .random_id = 701,
    }, deadline));
    const sent = try session.sendText(.{
        .peer = .self,
        .message = "hello",
        .random_id = 701,
        .silent = true,
    }, deadline);
    try std.testing.expectEqual(@as(i32, 51), sent);
    try writes.exercise(&session, deadline);
    try std.testing.expectEqual(@as(usize, 4), capture.envelopes);
    try std.testing.expect(session.media_router == null);
    try std.testing.expectError(error.InvalidAlbumSize, session.sendAlbum(.{
        .peer = .self,
        .state_dir = .cwd(),
    }, &.{}, deadline));
    try std.testing.expect(session.media_router == null);
    try std.testing.expectEqual(@as(i32, 123), session.api_id);
    try transfers.exercise(&session, deadline);
    try checkSessionDownload(&session, stop, deadline);
    try std.testing.expectEqual(@as(usize, 7), capture.envelopes);
    capture.batch_updates = 0;
    try social.exercise(&session, bot, deadline);
    try std.testing.expectEqual(@as(usize, if (bot) 4 else 7), capture.batch_updates.?);

    capture.batch_updates = 0;
    try dialog_state.exercise(&session, bot, deadline);
    try std.testing.expectEqual(0, capture.batch_updates.?);
    try std.testing.expectEqual(0, session.client.rpc.?.pendingCount());
    try organization.exercise(&session, bot, deadline);
    try std.testing.expectEqual(@as(usize, if (bot) 0 else 3), capture.batch_updates.?);
    try std.testing.expectEqual(@as(usize, if (bot) 0 else 1), capture.drafts);
    try std.testing.expectEqual(0, session.client.rpc.?.pendingCount());
    capture.batch_updates = 0;
    try interactions.exercise(&session, bot, deadline);
    try std.testing.expectEqual(@as(usize, if (bot) 4 else 5), capture.batch_updates.?);
    try std.testing.expectEqual(@as(usize, if (bot) 2 else 3), capture.reactions);
    try rich.exercise(&session, bot, deadline);
    capture.batch_updates = 0;
    try accounts.exercise(&session, bot, deadline);
    try std.testing.expectEqual(0, capture.batch_updates.?);
    capture.expect_topic_short = true;
    try community.exercise(&session, bot, deadline);
    try std.testing.expect(!capture.expect_topic_short);
    try std.testing.expectEqual(5, capture.batch_updates.?);
    try std.testing.expectEqual(0, session.client.rpc.?.pendingCount());
    capture.batch_updates = null;
    try std.testing.expectEqual(@as(?usize, 1), try session.poll(deadline));
    try std.testing.expectEqual(@as(usize, 2), capture.texts);
    try std.testing.expectEqual(@as(usize, 8), capture.envelopes);
    try std.testing.expect(try session.poll(session.now() + 5 * std.time.ns_per_ms) == null);
    try session.close();
    try std.testing.expect(session.media_router == null);
    try std.testing.expect(session.identity() == null);
    try std.testing.expectError(error.ConnectionNotReady, session.poll(deadline));
    thread.join();
    joined = true;
    if (server.failure) |failure| return failure;
}

test "restored verifyBot classifies USER_MIGRATE retains diagnostics and permits source export" {
    var server: RestoredServer = .{};
    const thread = try std.Thread.spawn(.{}, RestoredServer.entry, .{&server});
    var joined = false;
    defer if (!joined) thread.join();
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 4,
        .events = 16,
        .inbox = 16,
        .file_threads = 0,
    });
    defer finish(&loop) catch @panic("migration client loop cleanup failed");
    const deadline = loop.now() + 10 * std.time.ns_per_s;
    while (server.port.load(.acquire) == 0) {
        if (loop.now() >= deadline) return error.ServerStartupTimeout;
        try std.Thread.yield();
    }
    var client: Client = undefined;
    try client.init(std.testing.io, &loop, null);
    defer client.close() catch @panic("migration client cleanup failed");
    client.endpoint = mox.types.Address.loopback(server.port.load(.acquire));
    const time = try integration.wallTime(std.testing.io);
    var saved: zmt.auth.saved.Authorization = .{ .key = .{
        .bytes = auth_key,
        .id = zmt.crypto.kdf.authKeyId(&auth_key),
        .dc = 2,
        .server_salt = salt,
        .server_time = @intCast(time.unix_seconds),
    }, .clock_offset_ns = 0 };
    defer saved.clear();
    try client.openSaved(&saved);
    try std.testing.expect(client.account_id == null);
    try std.testing.expectError(error.IdentityRpcError, client.verifyBot(123, 200));
    const redirect = client.migration orelse return error.MissingMigrationClassification;
    try std.testing.expectEqual(zmt.api.dc_migration.Redirect.user, redirect.reason);
    try std.testing.expectEqual(@as(i32, 3), redirect.dc);
    try std.testing.expectEqual(@as(?i32, 3), client.migration_dc);
    try std.testing.expectEqual(@as(?i32, 303), client.last_rpc_error);
    try std.testing.expect(client.retry_after_seconds == null);
    try std.testing.expect(client.account_id == null);
    try std.testing.expect(!client.broken and !client.closing);
    try std.testing.expectEqual(@as(usize, 0), client.rpc.?.pendingCount());
    try std.testing.expectEqualDeep(saved.key, client.key.?);
    @memset(&client.plaintext, 0);
    @memset(&client.expanded, 0);
    try std.testing.expectEqualStrings("USER_MIGRATE_3", client.rpc_error_text[0..client.rpc_error_text_len]);
    var output: [128]u8 = undefined;
    const exported = try zmt.api.dc_migration.ExportedAuthorization.decode(try client.call(
        zmt.api.dc_migration.ExportAuthorization{ .dc_id = redirect.dc },
        &output,
        deadline,
    ), .{});
    try std.testing.expectEqual(@as(i64, 200), exported.id);
    try std.testing.expectEqualStrings("synthetic authorization", exported.bytes);
    try std.testing.expectEqualDeep(saved.key, client.key.?);
    try client.close();
    thread.join();
    joined = true;
    if (server.failure) |failure| return failure;
}

test "loopback sustains 256 sequential RPCs with one ACK each and no pending leaks" {
    try runSession(true, .stress);
}

test "loopback cancellation and EOF after request arrival retire the pending RPC" {
    try runSession(true, .cancel);
    try runSession(true, .eof);
}

test "rejected difference page breaks the connection before ACK or automatic reconnect" {
    try runSession(true, .reject_page);
}

test "follow routes the first page and stops before ACK or reconnect on middleware failure" {
    try runSession(true, .reject_middleware);
}

test "authorizeBotWithQueries accepts identity alongside a correction for the import ACK" {
    try runSession(true, .login_ack_first);
    try runSession(true, .login_ack_last);
}

test "authorizeBotWithQueries does not resend a rejected import or identity request" {
    try runSession(true, .login_import_rejected);
    try runSession(true, .login_identity_rejected);
}

fn exerciseBotLogin(client: *SessionClient, mode: RunMode, deadline: u64) !void {
    var storage: [256]u8 = undefined;
    var pending: integration.events.RestoreQueries = .{
        .handlers = .{},
        .writer = .{ .output = &storage },
    };
    const result = client.authorizeBotWithQueries(.{
        .api_id = 123,
        .api_hash = &@as([32]u8, @splat('0')),
        .bot_token = "200:fixture",
    }, deadline, &pending);
    if (mode == .login_import_rejected or mode == .login_identity_rejected) {
        try std.testing.expectError(error.ServerRejectedRequest, result);
        try std.testing.expect(client.account_id == null);
    } else {
        try std.testing.expectEqual(200, try result);
        try std.testing.expectEqual(200, client.account_id.?);
    }
    try std.testing.expectEqual(salt + 1, client.rpc.?.session.salt);
    try std.testing.expectEqual(0, client.rpc.?.pendingCount());
    try std.testing.expectEqual(0, client.rpc.?.session.ackIds().len);
}

test "restoreBot delivers pending queries in order after the first identity check" {
    try runSession(true, .first_queries);
}

test "restoreBot flushes held ACKs after a query callback crosses the verification deadline" {
    try runSession(true, .slow_first_queries);
}

test "restoreBot rejects a different bot without delivering or acknowledging pending queries" {
    try runSession(true, .wrong_first_bot);
}

test "restoreBot does not acknowledge pending queries when a handler fails" {
    try runSession(true, .reject_first_query);
}

test "restoreBot rejects conflicting salt and identity replies without delivery or ACK" {
    try runSession(true, .correction_before_identity);
    try runSession(true, .correction_after_identity);
}

fn exerciseFirstRestore(
    session: *TestSession,
    saved: *const zmt.auth.saved.Authorization,
    mode: RunMode,
    deadline: u64,
) !void {
    const Capture = struct {
        session: *TestSession,
        reject: bool,
        wait_until: ?u64 = null,
        count: usize = 0,

        fn check(self: *@This(), expected: usize) !void {
            try std.testing.expectEqual(expected, self.count);
            const identity = self.session.identity() orelse return error.MissingBotIdentity;
            try std.testing.expectEqual(200, identity.bot);
            try std.testing.expectError(error.NotificationReentry, self.session.close());
            try std.testing.expectError(error.NotificationReentry, self.session.poll(0));
            try std.testing.expectEqual(2, self.session.client.rpc.?.session.ackIds().len);
            self.count += 1;
        }

        fn button(raw: ?*anyopaque, value: integration.events.Callback) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try self.check(0);
            try std.testing.expectEqual(501, value.query_id);
            try std.testing.expectEqualStrings("button", value.data.?);
        }

        fn lookup(raw: ?*anyopaque, value: integration.events.InlineQuery) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try self.check(1);
            try std.testing.expectEqual(502, value.query_id);
            try std.testing.expectEqualStrings("lookup", value.query);
            if (self.reject) return error.HandlerRejected;
            if (self.wait_until) |until| {
                try std.testing.expect(self.session.now() < until);
                try waitForDeadline(&self.session.client, until);
                try std.testing.expectEqual(2, self.session.client.rpc.?.session.ackIds().len);
            }
        }
    };
    var capture: Capture = .{ .session = session, .reject = mode == .reject_first_query };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{
        .context = &capture,
        .on_callback = Capture.button,
        .on_inline_query = Capture.lookup,
    };

    if (mode == .slow_first_queries) capture.wait_until = session.now() + std.time.ns_per_s;
    const result = session.restoreBot(saved, 123, 200, capture.wait_until orelse deadline);
    if (mode == .first_queries or mode == .slow_first_queries) {
        try result;
        if (capture.wait_until) |until| try std.testing.expect(session.now() < until + std.time.ns_per_s);
        try std.testing.expectEqual(200, session.identity().?.bot);
        try std.testing.expectEqual(2, capture.count);
        try std.testing.expectEqual(0, session.client.rpc.?.session.ackIds().len);
    } else {
        const expected = switch (mode) {
            .wrong_first_bot => error.UnexpectedBotIdentity,
            .reject_first_query => error.HandlerRejected,
            .correction_before_identity,
            .correction_after_identity,
            => error.ConflictingBotVerification,
            else => unreachable,
        };
        try std.testing.expectError(expected, result);
        try std.testing.expect(session.identity() == null);
        try std.testing.expectEqual(@as(usize, if (capture.reject) 2 else 0), capture.count);
    }
    try std.testing.expectEqual(0, session.client.rpc.?.pendingCount());
}

test "follow restores bot queries in order before fetching the missed messages" {
    try runSession(true, .restore_queries);
}

test "follow restores bot queries without ACK or another reconnect after handler failure" {
    try runSession(true, .reject_restored_query);
}

test "follow restores bot queries only after the expected bot identity is verified" {
    try runSession(true, .wrong_restored_bot);
}

test "follow delivers transient bot queries across a pts gap and recovers texts by difference" {
    try runSession(true, .transient_gap);
}

test "follow keeps transient queries and recovers contiguous messages after a pts change" {
    try runSession(true, .pts_changed);
}

test "follow stops on transient bot query failure across a seq gap without ACK or reconnect" {
    try runSession(true, .reject_transient);
}

test "follow stops on chat action failure across a pts gap without ACK or reconnect" {
    try runSession(true, .reject_chat_action);
}

fn exerciseBotGap(session: *TestSession, mode: RunMode, deadline: u64) !void {
    const Capture = struct {
        session: *TestSession,
        reject: bool,
        reject_action: bool,
        activities: usize = 0,
        queries: usize = 0,
        next_text: i32 = 12,

        fn activity(raw: ?*anyopaque, value: integration.events.ChatAction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(1, self.queries);
            try std.testing.expectEqual(32, value.peer.channel);
            try std.testing.expectEqual(201, value.sender.user);
            try std.testing.expectEqual(7, value.top_msg_id.?);
            try std.testing.expectEqual(43, value.action.sendMessageUploadPhotoAction.progress);
            self.activities += 1;
            if (self.reject_action) return error.ConnectionClosed;
        }

        fn button(raw: ?*anyopaque, value: integration.events.Callback) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            const account = self.session.identity() orelse return error.MissingVerifiedIdentity;
            try std.testing.expectEqual(200, account.bot);
            try std.testing.expectError(error.NotificationReentry, self.session.close());
            try std.testing.expectEqual(0, self.queries);
            try std.testing.expectEqual(501, value.query_id);
            try std.testing.expectEqualStrings("button", value.data.?);
            self.queries += 1;
        }

        fn lookup(raw: ?*anyopaque, value: integration.events.InlineQuery) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(1, self.queries);
            try std.testing.expectEqual(502, value.query_id);
            try std.testing.expectEqualStrings("lookup", value.query);
            self.queries += 1;
            if (self.reject) return error.ConnectionClosed;
        }

        fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(2, self.queries);
            try std.testing.expectEqual(self.next_text, value.id);
            try std.testing.expectEqualStrings("recovered", value.text);
            self.next_text += 1;
        }
    };

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    const previous = session.handlers;
    defer session.handlers = previous;
    const restoring = pushesDuringRestore(mode);
    const reject = mode == .reject_transient or mode == .reject_restored_query;
    var capture: Capture = .{
        .session = session,
        .reject = reject,
        .reject_action = mode == .reject_chat_action,
    };
    session.handlers = .{
        .context = &capture,
        .on_callback = Capture.button,
        .on_inline_query = Capture.lookup,
        .on_chat_action = Capture.activity,
        .on_text = Capture.text,
    };

    const binding: integration.cursor_store.Binding = .{
        .api_id = 123,
        .account_id = 200,
        .bot = true,
    };
    const baseline: zmt.api.messages.State = .{
        .pts = 11,
        .qts = 0,
        .date = 1000,
        .seq = 2,
        .unread_count = 0,
    };
    if (restoring) try store.save(binding, baseline);

    var stats: integration.FollowStats = .{};
    const result = session.follow(.{
        .dir = tmp.dir,
        .stats = &stats,
        .max_frames = 1,
        .retry = .{ .max_attempts = 2, .initial_delay_ns = std.time.ns_per_ms },
    }, deadline);
    const saved = (try store.load(binding)).?;
    try std.testing.expectEqual(@intFromBool(restoring), stats.reconnect_attempts);
    // Reverification only stages Bot queries. A typing indicator may already be stale.
    try std.testing.expectEqual(@intFromBool(!restoring), capture.activities);
    if (mode == .wrong_restored_bot) {
        try std.testing.expectError(error.UnexpectedBotIdentity, result);
        try std.testing.expect(session.identity() == null);
        try std.testing.expectEqualDeep(baseline, saved);
        try std.testing.expectEqual(0, capture.queries);
        try std.testing.expectEqual(12, capture.next_text);
        return;
    }
    if (reject or capture.reject_action) {
        try std.testing.expectError(error.ConnectionClosed, result);
        try std.testing.expect(session.client.broken);
        try std.testing.expectEqual(12, capture.next_text);
        try std.testing.expectEqualDeep(baseline, saved);
    } else {
        try std.testing.expectEqualDeep(try result, saved);
        try std.testing.expectEqual(13, saved.pts);
        try std.testing.expectEqual(4, saved.seq);
        try std.testing.expectEqual(14, capture.next_text);
    }
    try std.testing.expectEqual(@as(usize, if (capture.reject_action) 1 else 2), capture.queries);
}

const RoutedTexts = struct {
    checked: usize = 0,
    delivered: usize = 0,

    fn check(
        raw: ?*anyopaque,
        event: *const integration.dispatch.Event,
    ) !integration.dispatch.Decision {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        try std.testing.expect(event.* == .text);
        self.checked += 1;
        if (event.text.id == 11) return .next;
        try std.testing.expectEqual(12, event.text.id);
        try std.testing.expectEqualStrings(long_text, event.text.text);
        try std.testing.expectEqual(1, self.delivered);
        // An application error can have the same name as a retryable network error.
        return error.ConnectionClosed;
    }

    fn text(raw: ?*anyopaque, value: integration.events.Text) !void {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        try std.testing.expectEqual(1, self.checked);
        try std.testing.expectEqual(11, value.id);
        try std.testing.expectEqualStrings("recovered", value.text);
        self.delivered += 1;
    }
};

test "restored user verifies self with the corrected server salt and retires the rejected request" {
    try runSession(false, .stale_salt);
}

test "restored user stops after two salt retries without publishing an identity" {
    try runSession(false, .repeated_salt);
}

fn exerciseFault(session: *TestSession, mode: RunMode, deadline: u64) !void {
    const client = &session.client;
    switch (mode) {
        .repeated_salt => {},
        .stale_salt => try std.testing.expectEqual(salt, client.rpc.?.session.salt),
        .stress => {
            for (1..stress_count + 1) |i| {
                const state = try session.startUpdates(deadline);
                try std.testing.expectEqual(@as(i32, @intCast(i)), state.pts);
                try std.testing.expectEqual(0, client.rpc.?.pendingCount());
                try std.testing.expectEqual(0, client.loop.stats().active_operations);
            }
        },
        .cancel => try std.testing.expectError(error.Canceled, session.startUpdates(deadline)),
        .eof => {
            if (session.startUpdates(deadline)) |_| return error.UnexpectedSuccess else |err| {
                if (err != error.ConnectionClosed and err != error.ReceiveFailed) return err;
            }
        },
        .reject_page, .reject_middleware => {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            const store: integration.cursor_store.Store = .{ .io = std.testing.io, .dir = tmp.dir };
            const binding: integration.cursor_store.Binding = .{
                .api_id = 123,
                .account_id = 200,
                .bot = true,
            };
            var expected: zmt.api.messages.State = .{
                .pts = 10,
                .qts = 0,
                .date = 1000,
                .seq = 2,
                .unread_count = 0,
            };
            try store.save(binding, expected);

            const previous = session.handlers;
            defer session.handlers = previous;
            var capture: RoutedTexts = .{};
            var dispatcher = try integration.dispatch.Dispatcher.init(&.{.{
                .filter = .{ .sender = .{ .user = 201 }, .direction = .incoming },
                .middleware = &.{.{ .context = &capture, .run = RoutedTexts.check }},
                .handlers = .{ .context = &capture, .on_text = RoutedTexts.text },
            }});
            if (mode == .reject_middleware) {
                session.handlers = dispatcher.handlers();
            } else {
                session.handlers.on_difference = struct {
                    fn reject(_: ?*anyopaque, page: zmt.api.update_sync.Difference.Page) !void {
                        var messages = page.new_messages.iterator();
                        const message = try messages.next() orelse return error.MissingMessage;
                        try std.testing.expect(message == .text);
                        try std.testing.expectEqual(11, message.text.id);
                        try std.testing.expectEqualStrings(long_text, message.text.message);
                        return error.ConnectionClosed;
                    }
                }.reject;
            }

            var stats: integration.FollowStats = .{};
            const result = session.follow(.{ .dir = tmp.dir, .stats = &stats }, deadline);
            try std.testing.expectError(error.ConnectionClosed, result);
            try std.testing.expect(client.broken and !client.notification_active);
            try std.testing.expectEqual(0, stats.reconnect_attempts);
            if (mode == .reject_middleware) {
                try std.testing.expectEqual(2, capture.checked);
                try std.testing.expectEqual(1, capture.delivered);
                expected.pts = 11;
                expected.date = 1001;
            }
            try std.testing.expectEqualDeep(expected, (try store.load(binding)).?);
        },
        else => unreachable,
    }
    try std.testing.expectEqual(0, client.rpc.?.pendingCount());
}

test "opt-in loopback soak repeats RPC stress and both account recoveries" {
    const key = "ZMTPROTO_SOAK_ROUNDS";
    const value = if (@import("builtin").os.tag == .windows)
        std.testing.environ.getWindows(std.unicode.wtf8ToWtf16LeStringLiteral(key)) orelse return
    else
        std.testing.environ.getPosix(key) orelse return;

    // Parse ASCII digits directly from either native environment encoding.
    var rounds: usize = 0;
    for (value) |digit| {
        if (digit < '0' or digit > '9') return error.InvalidSoakRounds;
        rounds = rounds * 10 + (digit - '0');
        if (rounds > 100) return error.InvalidSoakRounds;
    }
    if (rounds == 0) return error.InvalidSoakRounds;

    for (0..rounds) |index| {
        errdefer std.testing.failPrint("Soak failed at round {d}/{d}\n", .{ index + 1, rounds });
        try runSession(true, .stress);
        try runSession(true, .recovery);
        try runSession(false, .recovery);
        try runSession(true, .channel);
        const bot = index % 2 == 0;
        try runSession(bot, .global_media);
        try runSession(!bot, .channel_media);
    }
    std.debug.print(
        "Loopback soak completed: {d} rounds, {d} stress RPCs, {d} account recoveries, " ++
            "{d} channel recoveries, {d} mixed pages\n",
        .{ rounds, rounds * stress_count, rounds * 2, rounds, rounds * 2 },
    );
}

const MixedRejection = struct {
    const Outcome = error{ FloodWait, AuthorizationExpired, NotificationCheckpointFailed, Canceled };

    fixture: *Fixture,
    ack: zmt.mtproto.encrypted.Header,
    base_id: u64,
    correction_first: bool,
    expected: Outcome,
    request_id: u64 = 0,
    callbacks: usize = 0,

    pub fn encodeForMessage(self: *@This(), writer: *zmt.tl.Writer, id: u64) !void {
        self.request_id = id;
        try writer.writeInt(u32, 0x12345678);
        try writer.writeInt(u64, id);

        const service = zmt.mtproto.service;
        var salt_bytes: [28]u8 = undefined;
        const expired = self.expected == error.AuthorizationExpired;
        const correction = if (expired)
            try service.encode(.{ .bad_msg_notification = .{
                .bad_msg_id = self.ack.message_id.value,
                .bad_msg_seqno = self.ack.sequence_no,
                .error_code = 32,
            } }, &salt_bytes, .{})
        else
            try service.encode(.{ .bad_server_salt = .{
                .bad_msg_id = self.ack.message_id.value,
                .bad_msg_seqno = self.ack.sequence_no,
                .error_code = 48,
                .new_server_salt = salt + 1,
            } }, &salt_bytes, .{});
        var error_bytes: [64]u8 = undefined;
        var failure: zmt.tl.Writer = .{ .output = &error_bytes };
        try failure.writeInt(u32, 0x2144ca19);
        try failure.writeInt(i32, if (expired) 401 else 420);
        try failure.writeString(if (expired) "AUTH_KEY_UNREGISTERED" else "FLOOD_WAIT_30");
        var result_bytes: [96]u8 = undefined;
        const result = try service.encode(.{ .rpc_result = .{
            .request_message_id = id,
            .result = try failure.written(),
        } }, &result_bytes, .{});

        var storage: [256]u8 = undefined;
        var container: zmt.tl.Writer = .{ .output = &storage };
        try container.writeInt(u32, @backingInt(service.Constructor.msg_container));
        try container.writeInt(i32, 3);
        for (0..2) |index| {
            const repair = (index == 0) == self.correction_first;
            const body = if (repair) correction else result;
            try container.writeInt(u64, self.base_id + 4 + 4 * index);
            const correction_seq: i32 = if (self.correction_first) 2 else 4;
            try container.writeInt(i32, if (repair) correction_seq else 3);
            try container.writeInt(i32, @intCast(body.len));
            @memcpy(storage[container.position..][0..body.len], body);
            container.position += body.len;
        }
        try container.writeInt(u64, self.base_id + 12);
        try container.writeInt(i32, 5);
        try container.writeInt(i32, 4);
        try container.writeInt(u32, zmt.api.constructor_ids.updatesTooLong);
        try sendNotificationPacket(self.fixture, try container.written(), self.base_id + 16, 6);
    }

    fn handle(raw: ?*anyopaque, value: zmt.api.updates.Updates) !void {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        self.callbacks += 1;
        try std.testing.expect(value == .too_long);
        try std.testing.expect(self.fixture.client.lastRpcFailure() == null);
        try self.fixture.readRequest(self.request_id, null);
        try expectNoClientBytes(self.fixture);
        switch (self.expected) {
            error.FloodWait, error.AuthorizationExpired => {},
            error.NotificationCheckpointFailed => return error.NotificationCheckpointFailed,
            error.Canceled => self.fixture.stop.store(true, .release),
        }
    }

    fn readAck(
        fixture: *Fixture,
        expected_salt: u64,
        ids: []const u64,
    ) !zmt.mtproto.encrypted.Header {
        const loop = &fixture.server_loop;
        const deadline = loop.now() + 5 * std.time.ns_per_s;
        var prefix: [1]u8 = undefined;
        _ = try loop.recvExact(fixture.peer, &prefix, .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        var packet: [512]u8 = undefined;
        const length = @as(usize, prefix[0]) * 4;
        if (prefix[0] >= 0x7f) return error.UnexpectedFrame;
        _ = try loop.recvExact(fixture.peer, packet[0..length], .{ .deadline = deadline });
        _ = try completion(loop, deadline);
        var plaintext: [512]u8 = undefined;
        const frame = try zmt.mtproto.encrypted.decode(
            packet[0..length],
            &auth_key,
            zmt.crypto.kdf.authKeyId(&auth_key),
            &plaintext,
            .{
                .direction = .client_to_server,
                .expected_session = session_id,
                .expected_salt = expected_salt,
                .server_time = (try integration.wallTime(std.testing.io)).unix_seconds,
            },
        );
        const ack = try zmt.mtproto.service.decode(frame.body, .{});
        try std.testing.expect(ack == .msgs_ack);
        try std.testing.expectEqual(ids.len, ack.msgs_ack.count());
        for (ids, 0..) |id, i| try std.testing.expectEqual(id, ack.msgs_ack.at(i));
        return frame.header;
    }
};

test "mixed RPC rejection and earlier ACK rejection preserve diagnostics in either order" {
    for ([_]bool{ true, false }) |correction_first| {
        const outcomes = [_]MixedRejection.Outcome{
            error.FloodWait,
            error.AuthorizationExpired,
            error.NotificationCheckpointFailed,
            error.Canceled,
        };
        for (outcomes) |expected| {
            var fixture: Fixture = undefined;
            try fixture.init();
            defer fixture.close() catch @panic("loopback cleanup failed");
            const client = &fixture.client;
            const deadline = client.now() + 5 * std.time.ns_per_s;
            const seconds = (try integration.wallTime(std.testing.io)).unix_seconds;
            const base_id = (@as(u64, seconds) << 32) | 1;
            var update: [4]u8 = undefined;
            std.mem.writeInt(u32, &update, zmt.api.constructor_ids.updatesTooLong, .little);
            try sendNotificationPacket(&fixture, &update, base_id, 1);
            try std.testing.expectEqual(@as(?usize, 1), try client.pollUpdates(deadline));

            var query: MixedRejection = .{
                .fixture = &fixture,
                .ack = try MixedRejection.readAck(&fixture, salt, &.{base_id}),
                .base_id = base_id,
                .correction_first = correction_first,
                .expected = expected,
            };
            client.on_notification = MixedRejection.handle;
            client.notification_context = &query;
            try std.testing.expectError(expected, client.call(&query, &.{}, deadline));
            try std.testing.expectEqual(1, query.callbacks);
            try std.testing.expectEqual(0, client.rpc.?.pendingCount());
            const expired = expected == error.AuthorizationExpired;
            const current_salt = if (expired) salt else salt + 1;
            try std.testing.expectEqual(current_salt, client.rpc.?.session.salt);
            if (expired or expected == error.FloodWait) {
                const result_id = base_id + @as(u64, if (correction_first) 8 else 4);
                _ = try MixedRejection.readAck(&fixture, current_salt, &.{ result_id, base_id + 12 });
                const failure = client.lastRpcFailure().?;
                if (expired) {
                    try std.testing.expectEqual(401, failure.code);
                    try std.testing.expectEqual(.authorization, failure.kind);
                    try std.testing.expect(failure.retry_after_seconds == null);
                } else {
                    try std.testing.expectEqual(420, failure.code);
                    try std.testing.expectEqual(30, failure.retry_after_seconds.?);
                }
                const next = client.call(&query, &.{}, client.now());
                try std.testing.expectError(error.RpcTimeout, next);
            } else {
                try std.testing.expect(client.broken);
                try std.testing.expectEqual(2, client.rpc.?.session.ackIds().len);
            }
            try std.testing.expect(client.lastRpcFailure() == null);
            try expectNoClientBytes(&fixture);
        }
    }
}
