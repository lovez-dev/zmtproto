const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const lifecycle = @import("probe_lifecycle.zig");
const wire = @import("probe_wire.zig");
const pong_check = @import("probe_ping.zig");
const bot = @import("probe_bot.zig");
const service = zmt.mtproto.service;
const ClientSession = zmt.mtproto.client_session.State(64, 16, 32);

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
    padding: [32]u8 = undefined,
};

const ProbeState = struct {
    buffers: IoBuffers = .{},
    handshake: zmt.auth.handshake.Handshake = .{},
    packet: zmt.auth.handshake.Packet = .{ .storage = @splat(0), .len = 0 },
    packet_wire_len: usize = 0,
    auth_key: ?zmt.auth.handshake.AuthKey = null,
    session: ?ClientSession = null,
    ping_bytes: [16]u8 = undefined,
    tracker: lifecycle.Tracker = .{},
    handle: ?mox.types.Handle = null,

    fn clear(self: *ProbeState) void {
        self.handshake.clear();
        std.crypto.secureZero(u8, &self.packet.storage);
        if (self.auth_key) |*key| key.clear();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.buffers));
        self.auth_key = null;
        if (self.session) |*session| std.crypto.secureZero(u8, std.mem.asBytes(session));
        std.crypto.secureZero(u8, &self.ping_bytes);
        self.session = null;
    }
};

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    const Mode = enum { anonymous, ping, bot_self };
    const mode: Mode = if (args.next()) |arg| blk: {
        if (args.next() != null) return error.InvalidArgument;
        if (std.mem.eql(u8, arg, "--ping")) break :blk .ping;
        if (std.mem.eql(u8, arg, "--bot-self")) break :blk .bot_self;
        return error.InvalidArgument;
    } else .anonymous;
    const credentials = if (mode == .bot_self) try bot.Credentials.fromEnvironment(init.environ_map) else null;
    const dc: i32 = if (mode == .bot_self) blk: {
        const value = init.environ_map.get("ZMTPROTO_DC") orelse break :blk 2;
        break :blk std.fmt.parseInt(i32, value, 10) catch return error.InvalidDc;
    } else 2;
    if (dc < 1 or dc > 5) return error.InvalidDc;
    var loop: Loop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    var state: ProbeState = .{};

    const outcome = runProbe(init.io, &loop, &state, dc) catch |err| {
        cleanupOrExit(&loop, &state);
        std.debug.print("Anonymous auth-key probe failed: {s}\n", .{@errorName(err)});
        return err;
    };
    const probe_result = switch (mode) {
        .anonymous => {},
        .ping => runEncryptedPing(init.io, &loop, &state),
        .bot_self => runBotSelf(init.io, &loop, &state, credentials.?),
    };
    probe_result catch |err| {
        cleanupOrExit(&loop, &state);
        std.debug.print("Probe failed ({s}): {s}\n", .{ @tagName(mode), @errorName(err) });
        return err;
    };
    cleanupOrExit(&loop, &state);
    switch (mode) {
        .anonymous => std.debug.print("Anonymous auth-key probe authorized: DC {d}, server time {d}\n", .{ outcome.dc, outcome.server_time }),
        .ping => std.debug.print("Encrypted ping/pong probe succeeded: DC {d}\n", .{outcome.dc}),
        .bot_self => std.debug.print("Bot authorization and self-query succeeded: DC {d}\n", .{outcome.dc}),
    }
}

const Outcome = struct { dc: i32, server_time: i32 };

fn runProbe(io: std.Io, loop: *Loop, state: *ProbeState, dc: i32) !Outcome {
    const ip: [4]u8 = switch (dc) {
        1 => .{ 149, 154, 175, 53 },
        2 => .{ 149, 154, 167, 51 },
        3 => .{ 149, 154, 175, 100 },
        4 => .{ 149, 154, 167, 91 },
        5 => .{ 91, 108, 56, 130 },
        else => return error.InvalidDc,
    };
    const address = Address.ipv4(ip, 443);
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
    state.packet = try state.handshake.start(io, dc);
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
                if (step.authorized.dc != dc) return error.UnexpectedDc;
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
    const message_id = try ids.next(try wallTime(io));
    const envelope = try zmt.mtproto.plain_envelope.encode(.{ .message_id = message_id, .body = packet.bytes() }, &state.buffers.envelope);
    const frame = try zmt.transport.abridged.encodeFrame(envelope, &state.buffers.send, max_envelope_bytes);
    state.packet_wire_len = frame.len;
    return tcp.sendAll(frame, .{ .deadline = deadline });
}

fn wallTime(io: std.Io) !zmt.mtproto.message_id.Time {
    const nanos = std.Io.Clock.real.now(io).toNanoseconds();
    if (nanos < 0) return error.ClockOutOfRange;
    const seconds = @divTrunc(nanos, std.time.ns_per_s);
    if (seconds > std.math.maxInt(u32)) return error.ClockOutOfRange;
    return .{ .unix_seconds = @intCast(seconds), .nanoseconds = @intCast(@mod(nanos, std.time.ns_per_s)) };
}

fn readEnvelope(loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, deadline: u64) ![]const u8 {
    const payload = try readFrame(loop, tcp, state, deadline);
    const view = try zmt.mtproto.plain_envelope.parse(payload, max_frame_bytes);
    try zmt.mtproto.message_id.validateParity(view.message_id, .server);
    @memcpy(state.buffers.body[0..view.body.len], view.body);
    std.crypto.secureZero(u8, &state.buffers.recv);
    return state.buffers.body[0..view.body.len];
}

fn readFrame(loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, deadline: u64) ![]const u8 {
    const recv = &state.buffers.recv;
    try recvExact(loop, tcp, &state.tracker, recv[0..1], deadline);
    const header_len = try wire.headerLength(recv[0]);
    if (header_len == 4) try recvExact(loop, tcp, &state.tracker, recv[1..4], deadline);
    const frame_len = try wire.frameLength(recv[0..header_len], max_frame_bytes);
    if (frame_len > recv.len) return error.ResponseTooLarge;
    try recvExact(loop, tcp, &state.tracker, recv[header_len..frame_len], deadline);

    const parsed = try zmt.transport.abridged.parseFrame(recv[0..frame_len], max_frame_bytes);
    switch (parsed) {
        .need_more => return error.TruncatedFrame,
        .transport_error => return error.RemoteTransportError,
        .frame => |frame| {
            if (frame.consumed != frame_len) return error.TrailingFrameData;
            return frame.payload;
        },
    }
}

fn runEncryptedPing(io: std.Io, loop: *Loop, state: *ProbeState) !void {
    const key = if (state.auth_key) |*key| key else return error.MissingAuthKey;
    if (key.server_time < 0) return error.ClockOutOfRange;
    try io.randomSecure(&state.ping_bytes);
    const session_id = std.mem.readInt(u64, state.ping_bytes[0..8], .little);
    const ping_id = std.mem.readInt(u64, state.ping_bytes[8..16], .little);
    state.session = try ClientSession.init(session_id, key.server_salt, @intCast(key.server_time), try wallTime(io));
    const session = &state.session.?;
    const tcp: mox.net.Tcp(Loop) = .{ .loop = loop, .handle = state.handle.? };
    const deadline = loop.now() + timeout_ns;
    var correlation = try sendPing(io, loop, tcp, state, ping_id, deadline);
    var retries: usize = 0;
    var event_storage: [32]zmt.mtproto.client_session.Event = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&event_storage));
    for (0..16) |_| {
        const now = try wallTime(io);
        const server_now = try session.serverNow(now);
        const view = try readEncryptedEnvelope(loop, tcp, state, .{
            .expected_session = session.session_id,
            .expected_salt = null,
            .server_time = server_now.unix_seconds,
            .direction = .server_to_client,
        }, deadline);
        const events = try session.receiveAuthenticated(view, try wallTime(io), &event_storage);
        var retry_ping = false;
        for (events) |event| switch (event.message) {
            .pong => |pong| try correlation.accept(event.message_id, pong.msg_id, pong.ping_id),
            .new_session_created, .msgs_ack => {},
            .bad_server_salt => |bad| {
                if (bad.bad_msg_id != correlation.message_id or bad.error_code != 48 or event.action == null) return error.UnexpectedSaltRepair;
                retry_ping = true;
            },
            .bad_msg_notification => return error.ServerRejectedPing,
            else => return error.UnexpectedServiceMessage,
        };
        if (retry_ping and correlation.matched) return error.ConflictingPingResult;
        // All borrowed events are consumed before the send scratch is overwritten.
        if (session.ackIds().len != 0) {
            const count = session.ackIds().len;
            const body = try service.encodeAck(session.ackIds(), &state.buffers.body, .{});
            const header = try session.allocateSend(try wallTime(io), false);
            try sendEncryptedBody(io, loop, tcp, state, header, body, deadline);
            try session.commitAcks(count);
        }
        if (correlation.matched) return;
        if (retry_ping) {
            if (retries == 2) return error.RepairLimit;
            retries += 1;
            correlation = try sendPing(io, loop, tcp, state, ping_id, deadline);
        }
    }
    return error.PongMessageLimit;
}

fn sendPing(io: std.Io, loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, ping_id: u64, deadline: u64) !pong_check.Correlation {
    const header = try state.session.?.allocateSend(try wallTime(io), false);
    const body = try service.encode(.{ .ping = ping_id }, &state.buffers.body, .{});
    try sendEncryptedBody(io, loop, tcp, state, header, body, deadline);
    return .{ .message_id = header.message_id.value, .ping_id = ping_id };
}

fn runBotSelf(io: std.Io, loop: *Loop, state: *ProbeState, credentials: bot.Credentials) !void {
    const key = if (state.auth_key) |*key| key else return error.MissingAuthKey;
    if (key.server_time < 0) return error.ClockOutOfRange;
    var session_bytes: [8]u8 = undefined;
    try io.randomSecure(&session_bytes);
    const session_id = std.mem.readInt(u64, &session_bytes, .little);
    const RpcSession = zmt.mtproto.rpc_session.State(64, 16, 32, 1);
    var rpc = try RpcSession.init(session_id, key.server_salt, @intCast(key.server_time), try wallTime(io));
    const tcp: mox.net.Tcp(Loop) = .{ .loop = loop, .handle = state.handle.? };
    const deadline = loop.now() + timeout_ns;
    var scratch: [32]zmt.mtproto.client_session.Event = undefined;
    var output: [32]zmt.mtproto.rpc_session.Event = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&output));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&scratch));
    var flow: bot.Flow = .authorize;

    for (0..2) |_| {
        {
            var writer: zmt.tl.Writer = .{ .output = &state.buffers.body };
            defer std.crypto.secureZero(u8, &state.buffers.body);
            try flow.encode(credentials, &writer);
            const body = try writer.written();
            const header = try rpc.allocateRequest(try wallTime(io), loop.now(), deadline);
            try sendEncryptedBody(io, loop, tcp, state, header, body, deadline);
        }
        for (0..16) |_| {
            const now = try wallTime(io);
            const server_now = try rpc.session.serverNow(now);
            const view = try readEncryptedEnvelope(loop, tcp, state, .{
                .expected_session = session_id,
                .expected_salt = null,
                .server_time = server_now.unix_seconds,
                .direction = .server_to_client,
            }, deadline);
            var accepted = false;
            {
                defer std.crypto.secureZero(u8, &state.buffers.envelope);
                const events = try rpc.receiveAuthenticated(view, try wallTime(io), loop.now(), &scratch, &output);
                for (events) |event| switch (event.message.message) {
                    .new_session_created, .msgs_ack => {},
                    .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                    .rpc_result => switch (event.response.?) {
                        .completed => |outcome| {
                            if (outcome == .rpc_error) {
                                std.debug.print("Bot RPC failed ({s}): code {d}\n", .{ @tagName(flow), outcome.rpc_error.code });
                                if (outcome.rpc_error.code == 303) {
                                    const message = outcome.rpc_error.message;
                                    const prefix = "USER_MIGRATE_";
                                    if (std.mem.startsWith(u8, message, prefix)) {
                                        const target = std.fmt.parseInt(u8, message[prefix.len..], 10) catch return error.InvalidDcMigration;
                                        if (target < 1 or target > 5) return error.InvalidDcMigration;
                                        std.debug.print("Bot authorization requires DC {d}\n", .{target});
                                    }
                                }
                            }
                            try flow.accept(outcome);
                            accepted = true;
                        },
                        .unmatched => {},
                    },
                    else => return error.UnexpectedServiceMessage,
                };
            }
            if (rpc.session.ackIds().len != 0) {
                const count = rpc.session.ackIds().len;
                const body = try service.encodeAck(rpc.session.ackIds(), &state.buffers.body, .{});
                const ack = try rpc.session.allocateSend(try wallTime(io), false);
                try sendEncryptedBody(io, loop, tcp, state, ack, body, deadline);
                try rpc.session.commitAcks(count);
            }
            if (accepted) break;
        } else return error.BotReplyMessageLimit;
    }
    if (flow != .done) return error.IncompleteBotProbe;
}

fn sendEncryptedBody(io: std.Io, loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, header: zmt.mtproto.encrypted.Header, body: []const u8, deadline: u64) !void {
    const key = if (state.auth_key) |*key| key else return error.MissingAuthKey;
    try io.randomSecure(&state.buffers.padding);
    defer std.crypto.secureZero(u8, &state.buffers.padding);
    const packet = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = key.id,
        .header = header,
        .body = body,
    }, &key.bytes, .client_to_server, &state.buffers.padding, &state.buffers.envelope);
    const frame = try zmt.transport.abridged.encodeFrame(packet, &state.buffers.send, max_frame_bytes);
    const id = try tcp.sendAll(frame, .{ .deadline = deadline });
    state.tracker.expectOperation(asLifecycleId(id), .send, frame.len);
    try waitOperation(loop, &state.tracker, id, .send, deadline, frame.len);
    std.crypto.secureZero(u8, &state.buffers.send);
    std.crypto.secureZero(u8, &state.buffers.envelope);
}

fn readEncryptedEnvelope(loop: *Loop, tcp: mox.net.Tcp(Loop), state: *ProbeState, validation: zmt.mtproto.encrypted.Validation, deadline: u64) !zmt.mtproto.encrypted.View {
    const key = if (state.auth_key) |*key| key else return error.MissingAuthKey;
    const packet = try readFrame(loop, tcp, state, deadline);
    return zmt.mtproto.encrypted.decode(packet, &key.bytes, key.id, &state.buffers.envelope, validation);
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
