//! Offline encrypted RPC over actual loopback TCP; no Telegram traffic.
const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const integration = @import("zmtproto_mox");
const Loop = mox.DefaultLoop;
const Client = integration.ClientWithLimits(Loop, 4096, 8192);
const auth_key: [256]u8 = @splat(0x5a);
const salt: u64 = 7;
const session_id: u64 = 9;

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
            try result_writer.writeInt(u32, 0x997275b5);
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

const RestoredMigrationServer = struct {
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
        defer finish(&loop) catch @panic("migration server cleanup failed");
        const listener = try loop.listen(mox.types.Address.loopback(0), 1);
        self.port.store((try loop.localAddress(listener)).port, .release);
        const deadline = loop.now() + 10 * std.time.ns_per_s;
        _ = try loop.accept(listener, .{ .deadline = deadline });
        const peer = (try completion(&loop, deadline)).accepted orelse return error.AcceptMissing;
        var marker: [1]u8 = undefined;
        _ = try loop.recvExact(peer, &marker, .{ .deadline = deadline });
        _ = try completion(&loop, deadline);
        try std.testing.expectEqual(@as(u8, 0xef), marker[0]);
        var restored_session: ?u64 = null;
        for (0..2) |index| {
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
            const request = try zmt.mtproto.encrypted.decode(packet[0..length], &auth_key, zmt.crypto.kdf.authKeyId(&auth_key), &plaintext, .{
                .direction = .client_to_server,
                .expected_salt = salt,
                .expected_session = restored_session,
                .server_time = now.unix_seconds,
            });
            restored_session = request.header.session_id;
            var result: [128]u8 = undefined;
            var writer: zmt.tl.Writer = .{ .output = &result };
            if (index == 0) {
                var reader: zmt.tl.Reader = .{ .input = request.body };
                try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
                try std.testing.expectEqual(@as(u32, 0xda9b0d0d), try reader.readInt(u32));
                try std.testing.expectEqual(zmt.api.connection.layer, try reader.readInt(i32));
                try std.testing.expectEqual(@as(u32, 0xc1cd5ea9), try reader.readInt(u32));
                try std.testing.expectEqual(@as(u32, 0), try reader.readInt(u32));
                try std.testing.expectEqual(@as(i32, 123), try reader.readInt(i32));
                for (0..6) |_| _ = try reader.readBytes(256);
                const users = try zmt.api.full.UsersGetUsers.decodePrefix(&reader, .{});
                try reader.finish();
                try std.testing.expectEqual(@as(u32, 1), users.id.count);
                var iterator = users.id.iterator();
                try std.testing.expect((try iterator.next()).? == .inputUserSelf);
                try writer.writeInt(u32, 0x2144ca19);
                try writer.writeInt(i32, 303);
                try writer.writeString("USER_MIGRATE_3");
            } else {
                const query = try zmt.api.full.AuthExportAuthorization.decode(request.body, .{});
                try std.testing.expectEqual(@as(i32, 3), query.dc_id);
                try writer.writeInt(u32, 0xb434e2b8);
                try writer.writeInt(i64, 200);
                try writer.writeBytes("synthetic authorization");
            }
            var body: [256]u8 = undefined;
            const rpc = try zmt.mtproto.service.encode(.{ .rpc_result = .{
                .request_message_id = request.header.message_id.value,
                .result = try writer.written(),
            } }, &body, .{});
            var ciphertext: [512]u8 = undefined;
            const encrypted = try zmt.mtproto.encrypted.encode(.{
                .auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key),
                .header = .{
                    .server_salt = salt,
                    .session_id = restored_session.?,
                    .message_id = .{ .value = (@as(u64, now.unix_seconds) << 32) | (1 + 4 * index) },
                    .sequence_no = @intCast(1 + 2 * index),
                },
                .body = rpc,
            }, &auth_key, .server_to_client, &@as([32]u8, @splat(0x88)), &ciphertext);
            var frame: [516]u8 = undefined;
            const bytes = try zmt.transport.abridged.encodeFrame(encrypted, &frame, 4096);
            _ = try loop.sendAll(peer, bytes, .{ .deadline = deadline });
            _ = try completion(&loop, deadline);
        }
        // Wait for the client to consume its export result and close the session.
        _ = try loop.recv(peer, &marker, .{ .deadline = deadline });
        _ = try completion(&loop, deadline);
    }
};

test "restored verifyBot classifies USER_MIGRATE retains diagnostics and permits source export" {
    var server: RestoredMigrationServer = .{};
    const thread = try std.Thread.spawn(.{}, RestoredMigrationServer.entry, .{&server});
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
