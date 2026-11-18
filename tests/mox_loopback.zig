const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const zmt_mox = @import("zmtproto_mox");

const Loop = mox.DefaultLoop;
const Address = mox.types.Address;
const Completion = mox.types.Completion;

fn finishLoop(loop: *Loop) !void {
    try loop.shutdown();
    var completions: [16]Completion = undefined;
    const deadline = loop.now() + 5_000_000_000;
    while (true) {
        const stats = loop.stats();
        if (stats.active_operations == 0 and stats.active_resources == 0 and stats.inbox.queued == 0 and stats.inbox.active_producers == 0) break;
        if (loop.now() >= deadline) return error.ShutdownTimeout;
        _ = try loop.poll(&completions, .{ .until = deadline });
    }
    try loop.deinit();
}

test "mox_io loopback exchanges an Intermediate-framed TL request and response" {
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 16, .resources = 4, .file_threads = 0 });
    defer finishLoop(&loop) catch @panic("mox_io loop cleanup failed");

    const listener = try loop.listen(Address.loopback(0), 1);
    const client = try loop.openTcp(.ipv4);
    _ = try loop.accept(listener, .{});
    _ = try loop.connect(client, try loop.localAddress(listener), .{});

    var connected: [2]Completion = undefined;
    var count: usize = 0;
    const connect_deadline = loop.now() + 5_000_000_000;
    while (count < connected.len) {
        if (loop.now() >= connect_deadline) return error.ConnectTimeout;
        count += try loop.poll(connected[count..], .{ .until = connect_deadline });
    }

    var peer: ?mox.types.Handle = null;
    for (connected) |result| {
        try std.testing.expectEqual(mox.types.Status.ok, result.status);
        if (result.kind == .accept) peer = result.accepted;
    }
    const server = peer orelse return error.AcceptMissing;
    var client_tcp = zmt_mox.Connection(Loop).init(&loop, client, .intermediate);
    const server_tcp: mox.net.Tcp(Loop) = .{ .loop = &loop, .handle = server };

    // First MTProto auth-key exchange request: req_pq_multi#be7e8ef1 nonce:int128.
    var request_body: [20]u8 = undefined;
    const tl_request = try zmt.auth.tl.encode(.{ .req_pq_multi = .{ .nonce = 0x080706050403020100ffeeddccbbaa99 } }, &request_body);

    var request_envelope_storage: [64]u8 = undefined;
    const request_envelope = try zmt.mtproto.plain_envelope.encode(.{
        .message_id = .{ .value = 0x0000000100000004 },
        .body = tl_request,
    }, &request_envelope_storage);
    var request_frame_storage: [96]u8 = undefined;
    const request_frame = try zmt.transport.intermediate.encodeFrame(request_envelope, &request_frame_storage, 1024);
    var response_body: [64]u8 = undefined;
    const tl_response = try zmt.auth.tl.encode(.{
        .res_pq = .{
            .nonce = 0x080706050403020100ffeeddccbbaa99,
            .server_nonce = 0x102030405060708090a0b0c0d0e0f001,
            .pq = &.{15}, // pq = 3 * 5
            .server_public_key_fingerprints = &.{0x8877665544332211},
        },
    }, &response_body);
    var response_envelope_storage: [96]u8 = undefined;
    const response_envelope = try zmt.mtproto.plain_envelope.encode(.{
        .message_id = .{ .value = 0x0000000100000005 },
        .body = tl_response,
    }, &response_envelope_storage);
    var response_frame_storage: [128]u8 = undefined;
    const response_frame = try zmt.transport.intermediate.encodeFrame(response_envelope, &response_frame_storage, 1024);

    var received: [4 + 96]u8 = undefined;
    var sent: [128]u8 = undefined;
    _ = try server_tcp.recvExact(received[0 .. 4 + request_frame.len], .{ .deadline = loop.now() + 5_000_000_000 });
    var framed_storage: [160]u8 = undefined;
    const request_send = try client_tcp.sendPayload(request_envelope, &framed_storage, .{ .deadline = loop.now() + 5_000_000_000 });

    var request_ops: [2]Completion = undefined;
    count = 0;
    const io_deadline = loop.now() + 5_000_000_000;
    while (count < request_ops.len) {
        if (loop.now() >= io_deadline) return error.IoTimeout;
        count += try loop.poll(request_ops[count..], .{ .until = io_deadline });
    }
    var received_request = false;
    var sent_request = false;
    for (request_ops) |result| {
        try std.testing.expectEqual(mox.types.Status.ok, result.status);
        if (result.kind == .recv) received_request = true;
        if (result.kind == .send) {
            sent_request = true;
            try std.testing.expectEqual(request_send.index, result.id.?.index);
            try std.testing.expectEqual(request_send.generation, result.id.?.generation);
        }
    }
    try std.testing.expect(received_request and sent_request);

    _ = try client_tcp.recvExact(sent[0..response_frame.len], .{ .deadline = loop.now() + 5_000_000_000 });
    _ = try server_tcp.sendAll(response_frame, .{ .deadline = loop.now() + 5_000_000_000 });
    var response_ops: [2]Completion = undefined;
    count = 0;
    while (count < response_ops.len) {
        if (loop.now() >= io_deadline) return error.IoTimeout;
        count += try loop.poll(response_ops[count..], .{ .until = io_deadline });
    }
    for (response_ops) |result| try std.testing.expectEqual(mox.types.Status.ok, result.status);

    try std.testing.expect(client_tcp.marker_sent);
    try std.testing.expectEqualSlices(u8, &.{ 0xee, 0xee, 0xee, 0xee }, received[0..4]);
    const parsed_request_frame = try zmt.transport.intermediate.parseFrame(received[4..][0..request_frame.len], 1024);
    const parsed_request_envelope = try zmt.mtproto.plain_envelope.parse(parsed_request_frame.frame.payload, 1024);
    try std.testing.expectEqual(@as(u64, 0x0000000100000004), parsed_request_envelope.message_id.value);
    try std.testing.expectEqualSlices(u8, tl_request, parsed_request_envelope.body);
    const decoded_request = try zmt.auth.tl.decode(parsed_request_envelope.body, &.{}, .{});
    try std.testing.expectEqual(zmt.auth.tl.Tag.req_pq_multi, std.meta.activeTag(decoded_request));
    try std.testing.expectEqual(@as(u128, 0x080706050403020100ffeeddccbbaa99), decoded_request.req_pq_multi.nonce);

    const parsed_response_frame = try zmt.transport.intermediate.parseFrame(sent[0..response_frame.len], 1024);
    const parsed_response_envelope = try zmt.mtproto.plain_envelope.parse(parsed_response_frame.frame.payload, 1024);
    try std.testing.expectEqual(@as(u64, 0x0000000100000005), parsed_response_envelope.message_id.value);
    try std.testing.expectEqualSlices(u8, tl_response, parsed_response_envelope.body);
    var fingerprints: [4]u64 = undefined;
    const decoded_response = try zmt.auth.tl.decode(parsed_response_envelope.body, &fingerprints, .{});
    try std.testing.expectEqual(zmt.auth.tl.Tag.res_pq, std.meta.activeTag(decoded_response));
    const res_pq = decoded_response.res_pq;
    try std.testing.expectEqual(@as(u128, 0x080706050403020100ffeeddccbbaa99), res_pq.nonce);
    try std.testing.expectEqual(@as(u128, 0x102030405060708090a0b0c0d0e0f001), res_pq.server_nonce);
    try std.testing.expectEqualSlices(u8, &.{15}, res_pq.pq);
    try std.testing.expectEqualSlices(u64, &.{0x8877665544332211}, res_pq.server_public_key_fingerprints);
    const factors = try zmt.crypto.factor.factorPq(res_pq.pq);
    try std.testing.expectEqual(@as(u64, 3), factors.p);
    try std.testing.expectEqual(@as(u64, 5), factors.q);

    // Exercise the encrypted payload codec through the same TCP connection.
    const auth_key: [256]u8 = @splat(0x5a);
    const auth_key_id = zmt.crypto.kdf.authKeyId(&auth_key);
    var rpc_body_storage: [8]u8 = undefined;
    var rpc_writer: zmt.tl.Writer = .{ .output = &rpc_body_storage };
    try rpc_writer.writeInt(u32, 0x12345678);
    try rpc_writer.writeInt(u32, 7);
    const rpc_body = try rpc_writer.written();
    const client_header: zmt.mtproto.encrypted.Header = .{
        .server_salt = 0x1020304050607080,
        .session_id = 0x8877665544332211,
        .message_id = .{ .value = 0x6553f10000000004 },
        .sequence_no = 1,
    };
    const client_padding: [24]u8 = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23 };
    var client_cipher_storage: [128]u8 = undefined;
    const client_cipher = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = auth_key_id,
        .header = client_header,
        .body = rpc_body,
    }, &auth_key, .client_to_server, &client_padding, &client_cipher_storage);
    var client_frame_storage: [160]u8 = undefined;
    const client_frame = try zmt.transport.intermediate.encodeFrame(client_cipher, &client_frame_storage, 1024);
    var server_received: [160]u8 = undefined;
    _ = try server_tcp.recvExact(server_received[0..client_frame.len], .{ .deadline = loop.now() + 5_000_000_000 });
    const client_send = try client_tcp.sendPayload(client_cipher, &framed_storage, .{ .deadline = loop.now() + 5_000_000_000 });
    var client_send_ops: [2]Completion = undefined;
    count = 0;
    const encrypted_send_deadline = loop.now() + 5_000_000_000;
    while (count < client_send_ops.len) {
        if (loop.now() >= encrypted_send_deadline) return error.IoTimeout;
        count += try loop.poll(client_send_ops[count..], .{ .until = encrypted_send_deadline });
    }
    var saw_encrypted_send = false;
    var saw_encrypted_receive = false;
    for (client_send_ops) |result| {
        try std.testing.expectEqual(mox.types.Status.ok, result.status);
        if (result.kind == .send) {
            saw_encrypted_send = true;
            try std.testing.expectEqual(client_send.index, result.id.?.index);
            try std.testing.expectEqual(client_send.generation, result.id.?.generation);
        }
        if (result.kind == .recv) saw_encrypted_receive = true;
    }
    try std.testing.expect(saw_encrypted_send and saw_encrypted_receive);

    const parsed_client_frame = try zmt.transport.intermediate.parseFrame(server_received[0..client_frame.len], 1024);
    var decrypted_client: [128]u8 = undefined;
    const parsed_client = try zmt.mtproto.encrypted.decode(parsed_client_frame.frame.payload, &auth_key, auth_key_id, &decrypted_client, .{
        .expected_salt = client_header.server_salt,
        .expected_session = client_header.session_id,
        .server_time = 0x6553f100,
        .direction = .client_to_server,
    });
    try std.testing.expectEqualSlices(u8, rpc_body, parsed_client.body);

    const server_header: zmt.mtproto.encrypted.Header = .{
        .server_salt = client_header.server_salt,
        .session_id = client_header.session_id,
        .message_id = .{ .value = 0x6553f10000000005 },
        .sequence_no = 0,
    };
    var server_cipher_storage: [128]u8 = undefined;
    const server_cipher = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = auth_key_id,
        .header = server_header,
        .body = rpc_body,
    }, &auth_key, .server_to_client, &client_padding, &server_cipher_storage);
    var server_frame_storage: [160]u8 = undefined;
    const server_frame = try zmt.transport.intermediate.encodeFrame(server_cipher, &server_frame_storage, 1024);
    _ = try client_tcp.recvExact(sent[0..server_frame.len], .{ .deadline = loop.now() + 5_000_000_000 });
    const server_send = try server_tcp.sendAll(server_frame, .{ .deadline = loop.now() + 5_000_000_000 });
    var encrypted_response_ops: [2]Completion = undefined;
    count = 0;
    const encrypted_deadline = loop.now() + 5_000_000_000;
    while (count < encrypted_response_ops.len) {
        if (loop.now() >= encrypted_deadline) return error.IoTimeout;
        count += try loop.poll(encrypted_response_ops[count..], .{ .until = encrypted_deadline });
    }
    var received_response_bytes: usize = 0;
    var saw_server_send = false;
    for (encrypted_response_ops) |result| {
        try std.testing.expectEqual(mox.types.Status.ok, result.status);
        if (result.kind == .send) {
            saw_server_send = true;
            try std.testing.expectEqual(server_send.index, result.id.?.index);
            try std.testing.expectEqual(server_send.generation, result.id.?.generation);
        }
        if (result.kind == .recv) received_response_bytes = result.bytes;
    }
    try std.testing.expect(saw_server_send);
    try std.testing.expectEqual(server_frame.len, received_response_bytes);
    var decrypted_server: [128]u8 = undefined;
    const encrypted_response_frame = try zmt.transport.intermediate.parseFrame(sent[0..server_frame.len], 1024);
    try std.testing.expectEqual(server_cipher.len, encrypted_response_frame.frame.payload.len);
    const parsed_server = try zmt.mtproto.encrypted.decode(encrypted_response_frame.frame.payload, &auth_key, auth_key_id, &decrypted_server, .{
        .expected_salt = server_header.server_salt,
        .expected_session = server_header.session_id,
        .server_time = 0x6553f100,
        .direction = .server_to_client,
    });
    try std.testing.expectEqualSlices(u8, rpc_body, parsed_server.body);
}

const RecordingSendLoop = struct {
    calls: u32 = 0,
    reject_submission: bool = false,
    submitted: []const u8 = &.{},

    pub fn sendAll(self: *RecordingSendLoop, _: mox.types.Handle, bytes: []const u8, _: mox.types.SubmitOptions) mox.Error!mox.types.OpId {
        self.calls += 1;
        if (self.reject_submission) return error.QueueFull;
        self.submitted = bytes;
        return .{ .index = self.calls, .generation = 1 };
    }
};

fn expectSendPayloadFrames(kind: zmt_mox.Kind, selector: []const u8, frame_header: []const u8) !void {
    var tl_storage: [20]u8 = undefined;
    const body = try zmt.auth.tl.encode(.{ .req_pq_multi = .{ .nonce = 1 } }, &tl_storage);
    var packet_storage: [40]u8 = undefined;
    const packet = try zmt.mtproto.plain_envelope.encode(.{
        .message_id = .{ .value = 0x0000000100000004 },
        .body = body,
    }, &packet_storage);

    const Connection = zmt_mox.Connection(RecordingSendLoop);
    var loop: RecordingSendLoop = .{};
    var connection = Connection.init(&loop, .{ .index = 0, .generation = 1 }, kind);
    var scratch: [64]u8 = undefined;

    try std.testing.expectError(error.FrameTooLarge, connection.sendPayload(packet, scratch[0..0], .{}));
    try std.testing.expect(!connection.marker_sent);
    try std.testing.expectError(error.NoSpace, connection.sendPayload(packet, scratch[0..selector.len], .{}));
    try std.testing.expect(!connection.marker_sent);
    try std.testing.expectError(error.InvalidLength, connection.sendPayload(&.{}, &scratch, .{}));
    try std.testing.expect(!connection.marker_sent);
    try std.testing.expectEqual(@as(u32, 0), loop.calls);

    loop.reject_submission = true;
    try std.testing.expectError(error.QueueFull, connection.sendPayload(packet, &scratch, .{}));
    try std.testing.expect(!connection.marker_sent);
    try std.testing.expectEqual(@as(u32, 1), loop.calls);
    loop.reject_submission = false;

    _ = try connection.sendPayload(packet, &scratch, .{});
    try std.testing.expect(connection.marker_sent);
    try std.testing.expectEqualSlices(u8, selector, loop.submitted[0..selector.len]);
    try std.testing.expectEqualSlices(u8, frame_header, loop.submitted[selector.len..][0..frame_header.len]);
    try std.testing.expectEqualSlices(u8, packet, loop.submitted[selector.len + frame_header.len ..]);

    _ = try connection.sendPayload(packet, &scratch, .{});
    try std.testing.expectEqualSlices(u8, frame_header, loop.submitted[0..frame_header.len]);
    try std.testing.expectEqualSlices(u8, packet, loop.submitted[frame_header.len..]);

    var fresh = Connection.init(&loop, .{ .index = 1, .generation = 1 }, kind);
    _ = try fresh.sendPayload(packet, &scratch, .{});
    try std.testing.expectEqualSlices(u8, selector, loop.submitted[0..selector.len]);
    try std.testing.expectEqualSlices(u8, frame_header, loop.submitted[selector.len..][0..frame_header.len]);
    try std.testing.expectEqualSlices(u8, packet, loop.submitted[selector.len + frame_header.len ..]);
    try std.testing.expectEqual(@as(u32, 4), loop.calls);
}

test "Connection.sendPayload sends the Intermediate selector only on the first accepted submission" {
    try expectSendPayloadFrames(.intermediate, &.{ 0xee, 0xee, 0xee, 0xee }, &.{ 40, 0, 0, 0 });
}

test "Connection.sendPayload sends the Abridged selector only on the first accepted submission" {
    try expectSendPayloadFrames(.abridged, &.{0xef}, &.{10});
}
