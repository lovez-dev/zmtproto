const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const lifecycle = @import("probe_lifecycle.zig");

const Loop = mox.DefaultLoop;
const Address = mox.types.Address;
const Completion = mox.types.Completion;
const Kind = mox.types.Kind;
const Status = mox.types.Status;
const OpId = mox.types.OpId;
const max_frame_bytes = 4096;
const max_envelope_bytes = max_frame_bytes + 4;
const timeout_ns: u64 = 15 * std.time.ns_per_s;
const max_handshake_messages = 8;

const IoBuffers = struct {
    send: [max_envelope_bytes + 4]u8 = undefined,
    recv: [max_frame_bytes + 4]u8 = undefined,
    envelope: [max_frame_bytes]u8 = undefined,
    body: [max_frame_bytes]u8 = undefined,
};

const ProbeState = struct {
    buffers: IoBuffers = .{},
    handshake: zmt.auth.handshake.Handshake = .{},
    packet: zmt.auth.handshake.Packet = .{ .storage = @splat(0), .len = 0 },
    packet_wire_len: usize = 0,
    auth_key: ?zmt.auth.handshake.AuthKey = null,
    tracker: lifecycle.Tracker = .{},
    handle: ?mox.types.Handle = null,

    fn clear(self: *ProbeState) void {
        self.handshake.clear();
        std.crypto.secureZero(u8, &self.packet.storage);
        if (self.auth_key) |*key| key.clear();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.buffers));
        self.auth_key = null;
    }
};

pub fn main(init: std.process.Init) !void {
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    var state: ProbeState = .{};

    const outcome = runProbe(init.io, &loop, &state) catch |err| {
        cleanupOrExit(&loop, &state);
        std.debug.print("Anonymous auth-key probe failed: {s}\n", .{@errorName(err)});
        return err;
    };
    cleanupOrExit(&loop, &state);
    std.debug.print("Anonymous auth-key probe authorized: DC {d}, server time {d}\n", .{ outcome.dc, outcome.server_time });
}

const Outcome = struct { dc: i32, server_time: i32 };

fn runProbe(io: std.Io, loop: *Loop, state: *ProbeState) !Outcome {
    const address = Address.ipv4(.{ 149, 154, 167, 51 }, 443);
    state.handle = try loop.openTcp(.ipv4);
    const handle = state.handle.?;
    const deadline = loop.now() + timeout_ns;

    const connect_id = try loop.connect(handle, address, .{ .deadline = deadline });
    state.tracker.expectOperation(asLifecycleId(connect_id), .connect, null);
    try waitOperation(loop, &state.tracker, connect_id, .connect, deadline, null);

    const tcp: mox.net.Tcp(Loop) = .{ .loop = loop, .handle = handle };
    const selector_id = try tcp.sendAll(&zmt.transport.abridged.marker, .{ .deadline = deadline });
    state.tracker.expectOperation(asLifecycleId(selector_id), .send, zmt.transport.abridged.marker.len);
    try waitOperation(loop, &state.tracker, selector_id, .send, deadline, 1);
    std.crypto.secureZero(u8, &state.buffers.send);

    var ids: zmt.mtproto.message_id.Generator = .{};
    state.packet = try state.handshake.start(io, 2);
    for (0..max_handshake_messages) |_| {
        if (loop.now() >= deadline) return error.ProbeTimeout;
        const send_id = try sendPacket(io, tcp, &state.packet, state, deadline, &ids);
        state.tracker.expectOperation(asLifecycleId(send_id), .send, state.packet_wire_len);
        // Framing copied the packet into main-owned send storage. Erase the source copy now.
        std.crypto.secureZero(u8, &state.packet.storage);
        state.packet.len = 0;
        std.crypto.secureZero(u8, &state.buffers.envelope);
        try waitOperation(loop, &state.tracker, send_id, .send, deadline, state.packet_wire_len);
        std.crypto.secureZero(u8, &state.buffers.send);

        const body = try readEnvelope(loop, tcp, state, deadline);
        defer std.crypto.secureZero(u8, @constCast(body));
        var step = try state.handshake.receive(io, body, &.{zmt.auth.production_key.key});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&step));
        switch (std.meta.activeTag(step)) {
            .send => state.packet = step.send,
            .authorized => {
                if (step.authorized.dc != 2) return error.UnexpectedDc;
                state.auth_key = step.authorized;
                return .{ .dc = step.authorized.dc, .server_time = step.authorized.server_time };
            },
        }
    }
    return error.HandshakeMessageLimit;
}

fn sendPacket(
    io: std.Io,
    tcp: mox.net.Tcp(Loop),
    packet: *const zmt.auth.handshake.Packet,
    state: *ProbeState,
    deadline: u64,
    ids: *zmt.mtproto.message_id.Generator,
) !OpId {
    const seconds = std.Io.Clock.real.now(io).toSeconds();
    if (seconds < 0 or seconds > std.math.maxInt(u32)) return error.ClockOutOfRange;
    const message_id = try ids.next(.{ .unix_seconds = @intCast(seconds), .nanoseconds = 0 });
    const envelope = try zmt.mtproto.plain_envelope.encode(.{ .message_id = message_id, .body = packet.bytes() }, &state.buffers.envelope);
    const frame = try zmt.transport.abridged.encodeFrame(envelope, &state.buffers.send, max_envelope_bytes);
    state.packet_wire_len = frame.len;
    return tcp.sendAll(frame, .{ .deadline = deadline });
}

fn readEnvelope(loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, deadline: u64) ![]const u8 {
    const recv = &state.buffers.recv;
    try recvExact(loop, tcp, &state.tracker, recv[0..1], deadline);
    const header_len: usize = if (recv[0] == 0x7f) 4 else 1;
    if (header_len == 4) try recvExact(loop, tcp, &state.tracker, recv[1..4], deadline);
    const words: usize = if (header_len == 1) recv[0] else @as(usize, recv[1]) | (@as(usize, recv[2]) << 8) | (@as(usize, recv[3]) << 16);
    const payload_len = std.math.mul(usize, words, 4) catch return error.ResponseTooLarge;
    if (payload_len > max_frame_bytes) return error.ResponseTooLarge;
    const frame_len = header_len + payload_len;
    if (frame_len > recv.len) return error.ResponseTooLarge;
    try recvExact(loop, tcp, &state.tracker, recv[header_len..frame_len], deadline);

    const parsed = try zmt.transport.abridged.parseFrame(recv[0..frame_len], max_frame_bytes);
    switch (parsed) {
        .need_more => return error.TruncatedFrame,
        .transport_error => return error.RemoteTransportError,
        .frame => |frame| {
            if (frame.consumed != frame_len) return error.TrailingFrameData;
            const parsed_envelope = try zmt.mtproto.plain_envelope.parse(frame.payload, max_frame_bytes);
            try zmt.mtproto.message_id.validateParity(parsed_envelope.message_id, .server);
            if (parsed_envelope.body.len > state.buffers.body.len) return error.ResponseTooLarge;
            @memcpy(state.buffers.body[0..parsed_envelope.body.len], parsed_envelope.body);
            std.crypto.secureZero(u8, recv[0..frame_len]);
            return state.buffers.body[0..parsed_envelope.body.len];
        },
    }
}

fn recvExact(loop: *Loop, tcp: mox.net.Tcp(Loop), tracker: *lifecycle.Tracker, output: []u8, deadline: u64) !void {
    if (output.len == 0) return;
    const id = try tcp.recvExact(output, .{ .deadline = deadline });
    tracker.expectOperation(asLifecycleId(id), .recv, output.len);
    try waitOperation(loop, tracker, id, .recv, deadline, output.len);
}

fn waitOperation(loop: *Loop, tracker: *lifecycle.Tracker, expected: OpId, kind: Kind, deadline: u64, expected_bytes: ?usize) !void {
    var completions: [8]Completion = undefined;
    while (true) {
        if (loop.now() >= deadline) return error.ProbeTimeout;
        const count = try loop.poll(&completions, .{ .until = deadline });
        for (completions[0..count]) |completion| {
            if (completion.id) |id| {
                if (id.index != expected.index or id.generation != expected.generation or completion.kind != kind) return error.UnexpectedCompletion;
                const lifecycle_kind: lifecycle.Kind = switch (kind) {
                    .connect => .connect,
                    .send => .send,
                    .recv => .recv,
                    else => return error.UnexpectedCompletion,
                };
                const consumed = tracker.consume(.{ .operation = .{
                    .id = asLifecycleId(id),
                    .kind = lifecycle_kind,
                    .status = asLifecycleStatus(completion.status),
                    .bytes = completion.bytes,
                } });
                if (consumed) |_| {} else |err| switch (err) {
                    error.OperationFailed => return error.OperationFailed,
                    else => return err,
                }
                if (completion.status != .ok) return error.OperationFailed;
                if (expected_bytes) |length| if (completion.bytes != length) return error.ByteCountMismatch;
                if (completion.status == .eof) return error.ConnectionClosed;
                return;
            }
            return error.UnexpectedCompletion;
        }
    }
}

fn closeSocket(loop: *Loop, state: *ProbeState, handle: mox.types.Handle) void {
    if (loop.close(handle, .cancel, 0)) |_| {} else |err| cleanupFatal("socket close submission", err);
    state.tracker.expectClose(asLifecycleHandle(handle));
    const deadline = loop.now() + timeout_ns;
    var completions: [8]Completion = undefined;
    while (true) {
        if (loop.now() >= deadline) cleanupFatal("socket close deadline", error.CloseTimeout);
        const count = loop.poll(&completions, .{ .until = deadline }) catch |err| cleanupFatal("socket close poll", err);
        for (completions[0..count]) |completion| {
            if (completion.id) |id| {
                const kind: lifecycle.Kind = switch (completion.kind) {
                    .connect => .connect,
                    .send => .send,
                    .recv => .recv,
                    else => cleanupFatal("unexpected cleanup completion", error.UnexpectedCompletion),
                };
                const consumed = state.tracker.consume(.{ .operation = .{
                    .id = asLifecycleId(id),
                    .kind = kind,
                    .status = asLifecycleStatus(completion.status),
                    .bytes = completion.bytes,
                } });
                if (consumed) |_| {} else |err| switch (err) {
                    // A canceled/timed-out accepted request is terminal; close continues to drain.
                    error.OperationFailed => {},
                    else => cleanupFatal("operation retirement", err),
                }
            } else if (completion.kind == .close) {
                const consumed = state.tracker.consume(.{ .close = .{
                    .handle = asLifecycleHandle(completion.handle),
                    .status = asLifecycleStatus(completion.status),
                } });
                if (consumed) |_| {} else |err| cleanupFatal("socket close completion", err);
            } else {
                cleanupFatal("unexpected cleanup completion", error.UnexpectedCompletion);
            }
        }
        if (state.tracker.ready()) return;
    }
}

fn cleanupOrExit(loop: *Loop, state: *ProbeState) void {
    if (state.handle) |handle| closeSocket(loop, state, handle);
    state.clear();
    shutdownLoop(loop) catch |err| cleanupFatal("I/O loop shutdown", err);
}

fn shutdownLoop(loop: *Loop) !void {
    try loop.shutdown();
    const deadline = loop.now() + timeout_ns;
    var completions: [8]Completion = undefined;
    while (true) {
        const stats = loop.stats();
        if (stats.active_operations == 0 and stats.active_resources == 0 and stats.inbox.queued == 0 and stats.inbox.active_producers == 0) break;
        if (loop.now() >= deadline) return error.ShutdownTimeout;
        _ = try loop.poll(&completions, .{ .until = deadline });
    }
    try loop.deinit();
}

fn cleanupFatal(where: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal probe cleanup error ({s}): {s}\n", .{ where, @errorName(err) });
    std.process.exit(1);
}

fn asLifecycleId(id: OpId) lifecycle.Id {
    return .{ .index = id.index, .generation = id.generation };
}

fn asLifecycleHandle(handle: mox.types.Handle) lifecycle.Handle {
    return .{ .index = handle.index, .generation = handle.generation };
}

fn asLifecycleStatus(status: Status) lifecycle.Status {
    return switch (status) {
        .ok => .ok,
        .eof => .eof,
        .canceled => .canceled,
        .timed_out => .timed_out,
        .failed => .failed,
    };
}
