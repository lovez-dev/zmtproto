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
    var request_writer: zmt.tl.Writer = .{ .output = &request_body };
    try request_writer.writeInt(u32, 0xbe7e8ef1);
    try request_writer.writeInt(u128, 0x080706050403020100ffeeddccbbaa99);
    const tl_request = try request_writer.written();

    var request_envelope_storage: [64]u8 = undefined;
    const request_envelope = try zmt.mtproto.plain_envelope.encode(.{
        .message_id = .{ .value = 0x0000000100000004 },
        .body = tl_request,
    }, &request_envelope_storage);
    var request_frame_storage: [96]u8 = undefined;
    const request_frame = try zmt.transport.intermediate.encodeFrame(request_envelope, &request_frame_storage, 1024);
    var response_body: [64]u8 = undefined;
    var response_writer: zmt.tl.Writer = .{ .output = &response_body };
    try response_writer.writeInt(u32, 0x05162463); // resPQ#05162463
    try response_writer.writeInt(u128, 0x080706050403020100ffeeddccbbaa99);
    try response_writer.writeInt(u128, 0x102030405060708090a0b0c0d0e0f001);
    try response_writer.writeBytes(&.{15}); // pq = 3 * 5
    try response_writer.writeVectorHeader(0);
    const tl_response = try response_writer.written();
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
    var framed_storage: [64]u8 = undefined;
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
    var request_reader: zmt.tl.Reader = .{ .input = parsed_request_envelope.body };
    try std.testing.expectEqual(@as(u32, 0xbe7e8ef1), try request_reader.readInt(u32));
    try std.testing.expectEqual(@as(u128, 0x080706050403020100ffeeddccbbaa99), try request_reader.readInt(u128));
    try request_reader.finish();

    const parsed_response_frame = try zmt.transport.intermediate.parseFrame(sent[0..response_frame.len], 1024);
    const parsed_response_envelope = try zmt.mtproto.plain_envelope.parse(parsed_response_frame.frame.payload, 1024);
    try std.testing.expectEqual(@as(u64, 0x0000000100000005), parsed_response_envelope.message_id.value);
    try std.testing.expectEqualSlices(u8, tl_response, parsed_response_envelope.body);
    var response_reader: zmt.tl.Reader = .{ .input = parsed_response_envelope.body };
    try std.testing.expectEqual(@as(u32, 0x05162463), try response_reader.readInt(u32));
    try std.testing.expectEqual(@as(u128, 0x080706050403020100ffeeddccbbaa99), try response_reader.readInt(u128));
    try std.testing.expectEqual(@as(u128, 0x102030405060708090a0b0c0d0e0f001), try response_reader.readInt(u128));
    try std.testing.expectEqualSlices(u8, &.{15}, try response_reader.readBytes(4));
    try std.testing.expectEqual(@as(u32, 0), try response_reader.readVectorHeader(4));
    try response_reader.finish();
}
