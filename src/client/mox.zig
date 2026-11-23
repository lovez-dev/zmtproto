//! Single-connection driver. The caller owns the loop and keeps this instance at
//! a stable address until close returns. Sends serialize; one receive may overlap.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const tcp = @import("../transport/mox_tcp.zig");
pub const Connection = tcp.Connection;
pub const Kind = tcp.Kind;
pub const Error = tcp.Error;
pub const Client = ClientWithLimits(mox.DefaultLoop, 64 * 1024, 256 * 1024);
const operation_timeout = 15 * std.time.ns_per_s;
const poll_interval = 100 * std.time.ns_per_ms;

pub fn wallTime() !zmt.mtproto.message_id.Time {
    const nanos = std.time.nanoTimestamp();
    if (nanos < 0 or @divTrunc(nanos, std.time.ns_per_s) > std.math.maxInt(u32)) return error.ClockOutOfRange;
    return .{ .unix_seconds = @intCast(@divTrunc(nanos, std.time.ns_per_s)), .nanoseconds = @intCast(@mod(nanos, std.time.ns_per_s)) };
}

pub fn ClientWithLimits(comptime Loop: type, comptime frame_bytes: usize, comptime expansion_bytes: usize) type {
    return struct {
        const Self = @This();
        pub const Rpc = zmt.mtproto.rpc_session.State(256, 64, 128, 16);
        loop: *Loop,
        stop: ?*const std.atomic.Value(bool),
        handle: ?mox.types.Handle = null,
        pending: ?struct { id: mox.types.OpId, kind: mox.types.Kind, bytes: usize } = null,
        terminal: ?mox.types.Completion = null,
        read_id: ?mox.types.OpId = null,
        read_status: ?mox.types.Status = null,
        close_seen: bool = false,
        closing: bool = false,
        broken: bool = false,
        stream: zmt.transport.receive.Stream,
        key: ?zmt.auth.handshake.AuthKey = null,
        rpc: ?Rpc = null,
        handshake: zmt.auth.handshake.Handshake = .{},
        rx: [frame_bytes + 4]u8 = undefined,
        tx: [frame_bytes + 4]u8 = undefined,
        encoded: [frame_bytes]u8 = undefined,
        plaintext: [frame_bytes]u8 = undefined,
        body: [frame_bytes]u8 = undefined,
        expanded: [expansion_bytes]u8 = undefined,
        scratch: [128]zmt.mtproto.client_session.Event = undefined,
        events: [128]zmt.mtproto.rpc_session.Event = undefined,
        ping: ?struct { message_id: u64, ping_id: u64, deadline: u64 } = null,
        last_rpc_error: ?i32 = null,
        migration_dc: ?i32 = null,
        retry_after_seconds: ?u32 = null,

        /// Initialize in final storage; do not copy an initialized client.
        /// The caller serializes calls, owns the loop and may atomically set stop.
        pub fn init(self: *Self, loop: *Loop, stop: ?*const std.atomic.Value(bool)) !void {
            self.* = .{ .loop = loop, .stop = stop, .stream = undefined };
            self.stream = try zmt.transport.receive.Stream.init(.abridged, &self.rx, frame_bytes);
        }

        fn stopped(self: *const Self) bool {
            return if (self.stop) |flag| flag.load(.acquire) else false;
        }

        fn sameId(a: mox.types.OpId, b: mox.types.OpId) bool {
            return a.index == b.index and a.generation == b.generation;
        }

        fn pump(self: *Self, until: u64) !void {
            var completions: [8]mox.types.Completion = undefined;
            const count = try self.loop.poll(&completions, .{ .until = @min(until, self.loop.now() + poll_interval) });
            for (completions[0..count]) |completion| {
                const handle = self.handle orelse return error.UnexpectedCompletion;
                if (completion.handle.index != handle.index or completion.handle.generation != handle.generation) return error.UnexpectedCompletion;
                if (completion.id) |id| {
                    if (self.read_id) |expected| {
                        if (sameId(id, expected)) {
                            if (completion.kind != .recv) return error.UnexpectedCompletion;
                            self.read_id = null;
                            try self.stream.commit(completion.bytes);
                            if (completion.status != .ok or completion.bytes == 0) self.read_status = if (completion.status == .ok) .eof else completion.status;
                            continue;
                        }
                    }
                    const expected = self.pending orelse return error.UnexpectedCompletion;
                    if (!sameId(id, expected.id) or completion.kind != expected.kind or self.terminal != null) return error.UnexpectedCompletion;
                    self.pending = null;
                    self.terminal = completion;
                } else {
                    if (!self.closing or completion.kind != .close or self.close_seen) return error.UnexpectedCompletion;
                    if (completion.status != .ok) return error.CloseFailed;
                    self.close_seen = true;
                }
            }
        }

        fn wait(self: *Self, until: u64) !void {
            const expected = self.pending orelse return error.OperationNotPending;
            while (self.terminal == null) {
                if (self.stopped()) return error.Canceled;
                if (self.loop.now() >= until) return error.OperationTimeout;
                try self.pump(until);
            }
            const completion = self.terminal.?;
            self.terminal = null;
            if (completion.status != .ok) return error.OperationFailed;
            if (completion.bytes != expected.bytes) return error.ByteCountMismatch;
        }

        fn sendFrame(self: *Self, payload: []const u8, until: u64) !void {
            if (self.broken or self.closing or self.pending != null or self.terminal != null) return error.ConnectionNotReady;
            if (self.stopped()) return error.Canceled;
            const handle = self.handle orelse return error.ConnectionNotReady;
            const bytes = try zmt.transport.abridged.encodeFrame(payload, &self.tx, frame_bytes);
            const id = try self.loop.sendAll(handle, bytes, .{ .deadline = until });
            self.pending = .{ .id = id, .kind = .send, .bytes = bytes.len };
            errdefer self.broken = true;
            try self.wait(until);
            std.crypto.secureZero(u8, &self.tx);
        }

        /// Returned payload retains internal rx storage until the next frame call.
        /// A null result means the polling deadline elapsed; the receive remains
        /// active in client storage, so heartbeat sends and close are safe.
        fn frame(self: *Self, until: u64) !?[]const u8 {
            if (self.broken or self.closing) return error.ConnectionNotReady;
            while (true) {
                if (self.stopped()) return error.Canceled;
                if (self.read_id == null) {
                    if (try self.stream.next()) |event| return switch (event) {
                        .payload => |payload| payload,
                        .transport_error => error.RemoteTransportError,
                    };
                    if (self.read_status) |status| {
                        if (status == .eof) {
                            try self.stream.finish();
                            return error.ConnectionClosed;
                        }
                        return error.ReceiveFailed;
                    }
                }
                if (self.loop.now() >= until) return null;
                if (self.read_id == null) {
                    const output = try self.stream.writable();
                    const id = self.loop.recv(self.handle.?, output, .{}) catch |err| {
                        try self.stream.commit(0);
                        return err;
                    };
                    self.read_id = id;
                }
                try self.pump(until);
            }
        }

        fn connect(self: *Self, dc: i32) !void {
            if (self.handle != null) return error.ConnectionNotReady;
            const ip: [4]u8 = switch (dc) {
                1 => .{ 149, 154, 175, 53 },
                2 => .{ 149, 154, 167, 51 },
                3 => .{ 149, 154, 175, 100 },
                4 => .{ 149, 154, 167, 91 },
                5 => .{ 91, 108, 56, 130 },
                else => return error.InvalidDc,
            };
            const until = self.loop.now() + operation_timeout;
            self.handle = try self.loop.openTcp(.ipv4);
            errdefer self.broken = true;
            const id = try self.loop.connect(self.handle.?, mox.types.Address.ipv4(ip, 443), .{ .deadline = until });
            self.pending = .{ .id = id, .kind = .connect, .bytes = 0 };
            try self.wait(until);
            self.tx[0] = 0xef;
            const marker = try self.loop.sendAll(self.handle.?, self.tx[0..1], .{ .deadline = until });
            self.pending = .{ .id = marker, .kind = .send, .bytes = 1 };
            try self.wait(until);
        }

        pub fn open(self: *Self, dc: i32) !void {
            try self.connect(dc);
            errdefer self.broken = true;
            const until = self.loop.now() + operation_timeout;
            var generator: zmt.mtproto.message_id.Generator = .{};
            var packet = try self.handshake.start(dc);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&packet));
            for (0..8) |_| {
                const envelope = try zmt.mtproto.plain_envelope.encode(.{ .message_id = try generator.next(try wallTime()), .body = packet.bytes() }, &self.encoded);
                try self.sendFrame(envelope, until);
                const payload = (try self.frame(until)) orelse return error.HandshakeTimeout;
                const plain = try zmt.mtproto.plain_envelope.parse(payload, frame_bytes);
                try zmt.mtproto.message_id.validateParity(plain.message_id, .server);
                var step = try self.handshake.receive(plain.body, &.{zmt.auth.production_key.key});
                defer std.crypto.secureZero(u8, std.mem.asBytes(&step));
                switch (step) {
                    .send => |packet_to_send| packet = packet_to_send,
                    .authorized => |key| {
                        if (key.dc != dc or key.server_time < 0) return error.UnexpectedDc;
                        self.key = key;
                        var session_id = std.crypto.random.int(u64);
                        while (session_id == 0) session_id = std.crypto.random.int(u64);
                        self.rpc = try Rpc.init(session_id, key.server_salt, @intCast(key.server_time), try wallTime());
                        self.rpc.?.session.incoming_options.max_decompressed_bytes = expansion_bytes;
                        return;
                    },
                }
            }
            return error.HandshakeMessageLimit;
        }

        /// Reuses an authorization key on a fresh TCP/MTProto session. The saved
        /// value can be erased after return; the client stores its own key copy.
        pub fn openSaved(self: *Self, saved: *const zmt.auth.saved.Authorization) !void {
            try saved.validate();
            try self.connect(saved.key.dc);
            errdefer self.broken = true;
            self.key = saved.key;
            var session_id = std.crypto.random.int(u64);
            while (session_id == 0) session_id = std.crypto.random.int(u64);
            const now = try wallTime();
            self.rpc = try Rpc.init(session_id, saved.key.server_salt, now.unix_seconds, now);
            self.rpc.?.session.offset_ns = saved.clock_offset_ns;
            _ = try self.rpc.?.session.serverNow(now);
            self.rpc.?.session.incoming_options.max_decompressed_bytes = expansion_bytes;
        }

        /// Returns an independent key copy; the caller protects/clears it.
        pub fn savedAuthorization(self: *const Self) ?zmt.auth.saved.Authorization {
            var key = self.key orelse return null;
            const rpc = self.rpc orelse return null;
            key.server_salt = rpc.session.salt;
            return .{ .key = key, .clock_offset_ns = rpc.session.offset_ns };
        }

        /// Initializes a resumed connection's API layer and verifies the Bot
        /// identity without importing authorization again or advancing updates.
        pub fn verifyBot(self: *Self, api_id: i32, expected_bot_id: i64) !void {
            const Query = struct {
                api_id: i32,
                pub fn encode(query: @This(), writer: *zmt.tl.Writer) !void {
                    try writer.writeInt(u32, 0xbf9459b7);
                    const input_users = [_]zmt.api.full.InputUser{.{ .inputUserSelf = .{} }};
                    const users_query = zmt.api.full.UsersGetUsers{
                        .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
                    };
                    try (zmt.api.connection.Init{ .api_id = query.api_id, .app_version = "0.0.0", .device_model = "zmtproto bot", .system_version = @tagName(@import("builtin").os.tag) }).encode(writer, users_query);
                }
            };
            const until = self.loop.now() + operation_timeout;
            // A resumed session can present a server salt the service already
            // rotated. The session applies the replacement carried by the
            // rejection, so resend at most twice before giving up.
            var attempts: usize = 0;
            while (attempts < 3) : (attempts += 1) {
                const request_id = try self.request(Query{ .api_id = api_id }, until);
                var rejected = false;
                var verified = false;
                for (0..16) |_| {
                    const events = (try self.next(until)) orelse return error.RpcTimeout;
                    for (events) |event| {
                        if (event.message.message == .bad_server_salt) {
                            rejected = true;
                            continue;
                        }
                        if (event.message.message == .bad_msg_notification) return error.ServerRejectedRequest;
                        if (event.message.message == .updates) return error.UnexpectedNotification;
                        if (event.response) |response| {
                            if (response == .unmatched) continue;
                            if (event.message.message.rpc_result.request_message_id != request_id) return error.UnexpectedReply;
                            const body = switch (response.completed) {
                                .success => |bytes| bytes,
                                .rpc_error => |failure| {
                                    self.last_rpc_error = failure.code;
                                    self.migration_dc = migrationTarget(failure);
                                    self.retry_after_seconds = retryAfter(failure);
                                    if (failure.code == 401) return error.AuthorizationExpired;
                                    return error.IdentityRpcError;
                                },
                            };
                            const users = try zmt.api.full.UsersGetUsers.Result.decode(body, .{});
                            if (users.count != 1) return error.UnexpectedBotIdentity;
                            var it = users.iterator();
                            const user = (try it.next()).?;
                            if (user != .user or !user.user.bot or !user.user.self or user.user.id != expected_bot_id) return error.UnexpectedBotIdentity;
                            verified = true;
                        }
                    }
                    try self.acknowledge();
                    if (rejected) break;
                    if (verified) return;
                }
                if (verified) return;
                if (!rejected) return error.AuthorizationMessageLimit;
                try self.rpc.?.cancel(request_id, self.loop.now());
            }
            return error.ServerRejectedRequest;
        }

        /// Encodes immediately. Query slices need remain valid only during this
        /// call; accepted send storage remains in the client through completion.
        pub fn request(self: *Self, query: anytype, until: u64) !u64 {
            var writer: zmt.tl.Writer = .{ .output = &self.body };
            defer std.crypto.secureZero(u8, &self.body);
            try query.encode(&writer);
            return self.requestBody(try writer.written(), until);
        }

        pub fn requestBody(self: *Self, body: []const u8, until: u64) !u64 {
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const header = try rpc.allocateRequest(try wallTime(), self.loop.now(), until);
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
            return header.message_id.value;
        }

        fn sendEncrypted(self: *Self, header: zmt.mtproto.encrypted.Header, body: []const u8, until: u64) !void {
            const key = if (self.key) |*value| value else return error.ConnectionNotReady;
            var padding: [32]u8 = undefined;
            std.crypto.random.bytes(&padding);
            defer std.crypto.secureZero(u8, &padding);
            const encrypted = try zmt.mtproto.encrypted.encode(.{ .auth_key_id = key.id, .header = header, .body = body }, &key.bytes, .client_to_server, &padding, &self.encoded);
            try self.sendFrame(encrypted, until);
            std.crypto.secureZero(u8, &self.encoded);
        }

        /// Sends an already allocated service header. Failures require closing
        /// the client because a prefix of the frame may have been transmitted.
        pub fn sendService(self: *Self, header: zmt.mtproto.encrypted.Header, body: []const u8, until: u64) !void {
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
        }

        /// Consume every returned view before the next receive. Sending and ACKs
        /// use separate buffers and therefore do not invalidate these events.
        pub fn next(self: *Self, until: u64) !?[]zmt.mtproto.rpc_session.Event {
            errdefer self.broken = true;
            const payload = (try self.frame(until)) orelse return null;
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const key = &self.key.?;
            const time = try wallTime();
            const server_now = try rpc.session.serverNow(time);
            std.crypto.secureZero(u8, &self.plaintext);
            std.crypto.secureZero(u8, &self.expanded);
            const view = try zmt.mtproto.encrypted.decode(payload, &key.bytes, key.id, &self.plaintext, .{
                .direction = .server_to_client,
                .expected_session = rpc.session.session_id,
                .server_time = server_now.unix_seconds,
            });
            const events = try rpc.receiveAuthenticatedWithStorage(view, time, self.loop.now(), &self.expanded, &self.scratch, &self.events);
            for (events) |event| switch (event.message.message) {
                .pong => |pong| {
                    const ping = self.ping orelse return error.UnexpectedPong;
                    if (self.loop.now() >= ping.deadline) return error.PingTimeout;
                    if (pong.msg_id != ping.message_id or pong.ping_id != ping.ping_id) return error.UnexpectedPong;
                    self.ping = null;
                },
                else => {},
            };
            return events;
        }

        pub fn acknowledge(self: *Self) !void {
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const count = rpc.session.ackIds().len;
            if (count == 0) return;
            const body = try zmt.mtproto.service.encodeAck(rpc.session.ackIds(), &self.body, .{});
            const header = try rpc.session.allocateSend(try wallTime(), false);
            self.sendEncrypted(header, body, self.loop.now() + operation_timeout) catch |err| {
                self.broken = true;
                return err;
            };
            try rpc.session.commitAcks(count);
        }

        pub fn heartbeat(self: *Self) !void {
            if (self.ping != null) return error.PingAlreadyPending;
            const rpc = if (self.rpc) |*value| value else return error.ConnectionNotReady;
            const ping_id = std.crypto.random.int(u64);
            const body = try zmt.mtproto.service.encode(.{ .ping = ping_id }, &self.body, .{});
            const header = try rpc.session.allocateSend(try wallTime(), false);
            const until = self.loop.now() + operation_timeout;
            self.sendEncrypted(header, body, until) catch |err| {
                self.broken = true;
                return err;
            };
            self.ping = .{ .message_id = header.message_id.value, .ping_id = ping_id, .deadline = until };
        }

        pub fn checkDeadlines(self: *Self) !void {
            if (self.ping) |ping| if (self.loop.now() >= ping.deadline) return error.PingTimeout;
            var expired: [16]u64 = undefined;
            if ((try self.rpc.?.expire(self.loop.now(), &expired)).len != 0) return error.RpcTimeout;
        }

        /// Identity-only authorization is kept separate from update subscription.
        /// Never logs credentials or response bodies. A numeric DC migration can
        /// be extracted with migrationTarget; the caller closes before rerunning.
        pub fn authorizeBot(self: *Self, credentials: zmt.auth.bot.Credentials) !i64 {
            var flow: zmt.auth.bot.Flow = .authorize;
            var bot_id: i64 = 0;
            for (0..2) |_| {
                const until = self.loop.now() + operation_timeout;
                var writer: zmt.tl.Writer = .{ .output = &self.body };
                try flow.encode(credentials, &writer);
                const request_id = try self.requestBody(try writer.written(), until);
                std.crypto.secureZero(u8, &self.body);
                var accepted = false;
                var packets: usize = 0;
                while (!accepted) {
                    if (packets == 16) return error.AuthorizationMessageLimit;
                    packets += 1;
                    const events = (try self.next(until)) orelse return error.RpcTimeout;
                    for (events) |event| {
                        if (event.message.message == .bad_server_salt or event.message.message == .bad_msg_notification) return error.ServerRejectedRequest;
                        if (event.response) |response| switch (response) {
                            .completed => |outcome| {
                                if (event.message.message.rpc_result.request_message_id != request_id) return error.UnexpectedReply;
                                if (outcome == .rpc_error) {
                                    self.last_rpc_error = outcome.rpc_error.code;
                                    self.migration_dc = migrationTarget(outcome.rpc_error);
                                    self.retry_after_seconds = retryAfter(outcome.rpc_error);
                                }
                                try flow.accept(outcome);
                                if (flow == .get_me) bot_id = flow.get_me;
                                accepted = true;
                            },
                            .unmatched => {},
                        };
                        if (event.message.message == .updates) return error.UnexpectedNotification;
                    }
                    try self.acknowledge();
                }
            }
            if (flow != .done) return error.IncompleteAuthorization;
            return bot_id;
        }

        pub fn migrationTarget(failure: zmt.mtproto.rpc.RpcError) ?i32 {
            if (failure.code != 303) return null;
            for ([_][]const u8{ "USER_MIGRATE_", "NETWORK_MIGRATE_", "PHONE_MIGRATE_" }) |prefix| {
                if (!std.mem.startsWith(u8, failure.message, prefix)) continue;
                const dc = std.fmt.parseInt(i32, failure.message[prefix.len..], 10) catch return null;
                if (dc >= 1 and dc <= 5) return dc;
            }
            return null;
        }

        pub fn retryAfter(failure: zmt.mtproto.rpc.RpcError) ?u32 {
            if (failure.code != 420) return null;
            for ([_][]const u8{ "FLOOD_WAIT_", "FLOOD_PREMIUM_WAIT_" }) |prefix| {
                if (!std.mem.startsWith(u8, failure.message, prefix)) continue;
                const seconds = std.fmt.parseInt(u32, failure.message[prefix.len..], 10) catch return null;
                if (seconds != 0 and seconds <= 86400) return seconds;
            }
            return null;
        }

        /// Cancels and drains all accepted operations before erasing buffers and
        /// keys. On failure the caller must keep client and loop alive, or exit
        /// the process; freeing their storage would invalidate active I/O.
        pub fn close(self: *Self) !void {
            if (self.handle) |handle| {
                if (!self.closing) {
                    try self.loop.close(handle, .cancel, 0);
                    self.closing = true;
                }
                const until = self.loop.now() + operation_timeout;
                while (!self.close_seen or self.pending != null or self.read_id != null) {
                    if (self.loop.now() >= until) return error.CloseTimeout;
                    try self.pump(until);
                }
                self.handle = null;
            }
            self.handshake.clear();
            if (self.key) |*key| key.clear();
            self.key = null;
            if (self.rpc) |*rpc| std.crypto.secureZero(u8, std.mem.asBytes(rpc));
            self.rpc = null;
            inline for (.{ "rx", "tx", "encoded", "plaintext", "body", "expanded", "scratch", "events" }) |field| std.crypto.secureZero(u8, std.mem.asBytes(&@field(self, field)));
        }
    };
}
