//! Serialized temporary-key lifecycle for the optional client integration.
//! Keep the permanent authorization in this manager and persist only independent
//! copies returned by permanentAuthorization. Never persist a temporary key.

const std = @import("std");
const zmt = @import("zmtproto");
const pfs = zmt.auth.pfs;

pub const Fallback = enum {
    require_temporary,
    allow_permanent,
};

pub const Options = struct {
    expires_in: u32,
    rotation_margin_seconds: u32 = 30,
    fallback: Fallback = .require_temporary,
};

/// Client.call must allocate the actual RPC header before invoking
/// query.encodeForMessage(writer, header.message_id.value). It must send that
/// exact header once, without regenerating the ID or retrying an ambiguous send.
/// Ordinary query.encode(writer) remains supported by the client for other RPCs.
pub const BindingQuery = struct {
    permanent: *const zmt.auth.saved.Authorization,
    inner: pfs.BindAuthKeyInner,
    random16: [16]u8,
    padding: [8]u8,

    pub fn encodeForMessage(self: BindingQuery, writer: *zmt.tl.Writer, message_id: u64) !void {
        if (message_id == 0 or message_id & 3 != 0) return error.InvalidMessageId;
        var binding: [104]u8 = undefined;
        defer std.crypto.secureZero(u8, &binding);
        const encrypted = try pfs.buildBindingMessage(
            &binding,
            &self.permanent.key.bytes,
            self.permanent.key.id,
            self.inner,
            message_id,
            self.random16,
            &self.padding,
        );
        try (pfs.BindTempAuthKey{
            .perm_auth_key_id = @bitCast(self.permanent.key.id),
            .nonce = self.inner.nonce,
            .expires_at = self.inner.expires_at,
            .encrypted_message = encrypted,
        }).encode(writer);
    }
};

/// Client is initialized at its final address and provides public io/loop/stop,
/// key/rpc/is_temporary fields plus init, close, openSaved, openTemporary and call.
/// loop.now() and all deadlines are monotonic nanoseconds. Calls are serialized.
/// Rotate only with zero pending RPCs; after success rewrite initConnection and
/// resynchronize updates before resuming application work. No RPC is retried here.
/// When Client exposes open_deadline, the manager clamps every open stage to
/// the caller deadline too. Other clients must bound their own open operations;
/// the manager checks the deadline again at every completed stage.
pub fn Manager(comptime Client: type) type {
    return struct {
        const Self = @This();
        const Active = struct { key_id: u64, expires_ns: u64, rotate_ns: u64 };

        permanent: zmt.auth.saved.Authorization,
        options: Options,
        active: ?Active = null,
        last_now_ns: u64 = 0,
        permanent_ready: bool = false,

        /// Copies saved material; caller and manager must erase their copies.
        pub fn init(saved: *const zmt.auth.saved.Authorization, options: Options) !Self {
            try saved.validate();
            if (options.expires_in == 0 or options.expires_in > std.math.maxInt(i32) or
                options.rotation_margin_seconds >= options.expires_in)
            {
                return error.InvalidLifetime;
            }
            return .{ .permanent = saved.*, .options = options };
        }

        /// Erases this manager only. Close the client separately before release.
        pub fn clear(self: *Self) void {
            std.crypto.secureZero(u8, std.mem.asBytes(self));
        }

        pub fn permanentAuthorization(self: *const Self) zmt.auth.saved.Authorization {
            return self.permanent;
        }

        pub fn needsRotation(self: *const Self, now_ns: u64) bool {
            if (now_ns < self.last_now_ns) return true;
            const active = self.active orelse return true;
            return now_ns >= active.rotate_ns;
        }

        /// Call immediately before application sends. Expiry and clock regression
        /// invalidate the active state; expired connections must be closed/rotated.
        /// Permanent traffic is allowed only after explicit opt-in and rollback.
        pub fn requireActive(self: *Self, now_ns: u64) !void {
            try self.observe(now_ns);
            if (self.active) |active| {
                if (now_ns < active.expires_ns) return;
                self.active = null;
                return error.TemporaryKeyExpired;
            }
            if (self.permanent_ready and self.options.fallback == .allow_permanent) return;
            return error.TemporaryKeyRequired;
        }

        /// Clamp application RPC/poll deadlines to the bound key lifetime.
        /// The client must also reject new sends after its own temporary expiry.
        pub fn trafficDeadline(self: *Self, now_ns: u64, requested_ns: u64) !u64 {
            try self.requireActive(now_ns);
            if (requested_ns <= now_ns) return error.OperationTimeout;
            return if (self.active) |active|
                @min(requested_ns, active.expires_ns)
            else
                requested_ns;
        }

        fn observe(self: *Self, now_ns: u64) !void {
            if (now_ns < self.last_now_ns) {
                self.active = null;
                self.permanent_ready = false;
                return error.MonotonicClockRegressed;
            }
            self.last_now_ns = now_ns;
        }

        fn checkDeadline(self: *Self, client: *Client, deadline: u64) !void {
            try self.observe(client.loop.now());
            if (client.stop) |stop| {
                if (stop.load(.acquire)) return error.Canceled;
            }
            if (self.last_now_ns >= deadline) return error.OperationTimeout;
        }

        fn setOpenDeadline(client: *Client, deadline: ?u64) void {
            if (comptime @hasField(Client, "open_deadline")) {
                client.open_deadline = deadline;
            }
        }

        fn reset(client: *Client) !void {
            const io = client.io;
            const loop = client.loop;
            const stop = client.stop;
            try client.close();
            if (comptime @hasDecl(Client, "reinitialize")) {
                try client.reinitialize();
            } else {
                try client.init(io, loop, stop);
            }
        }

        /// A failed bind is never active. Close its connection and restore the
        /// permanent authorization on a fresh connection when time/cancel allows.
        /// Restoration failure leaves the manager inactive and retains saved data.
        fn rollback(self: *Self, client: *Client, deadline: u64, reconnect: bool) !void {
            self.active = null;
            self.permanent_ready = false;
            try reset(client);
            if (!reconnect) return;
            self.checkDeadline(client, deadline) catch return;
            setOpenDeadline(client, deadline);
            defer setOpenDeadline(client, null);
            client.openSaved(&self.permanent) catch |err| {
                try reset(client);
                return err;
            };
            self.checkDeadline(client, deadline) catch |err| {
                try reset(client);
                return err;
            };
            self.permanent_ready = true;
        }

        /// Returns the original failure after cleanup/restoration, or
        /// RollbackFailed if cleanup/reconnect fails. Cancellation and an elapsed
        /// deadline only close the failed connection; the caller can reconnect
        /// later with permanentAuthorization. No fallback is ever implicit.
        pub fn rotate(self: *Self, client: *Client, deadline: u64) !void {
            try self.checkDeadline(client, deadline);
            if (client.rpc) |*rpc| {
                if (rpc.pendingCount() != 0) return error.PendingRequests;
            }
            const start_ns = self.last_now_ns;
            const lifetime_ns = @as(u64, self.options.expires_in) * std.time.ns_per_s;
            const expires_ns = std.math.add(u64, start_ns, lifetime_ns) catch
                return error.InvalidLifetime;
            self.active = null;
            self.permanent_ready = false;
            self.install(client, deadline, expires_ns) catch |err| {
                self.rollback(client, deadline, err != error.Canceled) catch
                    return error.RollbackFailed;
                return err;
            };
        }

        fn install(self: *Self, client: *Client, deadline: u64, expires_ns: u64) !void {
            try reset(client);
            try self.checkDeadline(client, deadline);
            const bind_deadline = @min(deadline, expires_ns);
            setOpenDeadline(client, bind_deadline);
            defer setOpenDeadline(client, null);
            try client.openTemporary(self.permanent.key.dc, self.options.expires_in);
            try self.checkDeadline(client, bind_deadline);
            const key = if (client.key) |*key| key else return error.TemporaryKeyRequired;
            const rpc = if (client.rpc) |*rpc| rpc else return error.TemporaryKeyRequired;
            if (!client.is_temporary or key.dc != self.permanent.key.dc or
                key.id == self.permanent.key.id or key.id == 0 or key.server_time <= 0)
            {
                return error.InvalidTemporaryKey;
            }
            const expires_at = std.math.add(
                i32,
                key.server_time,
                @intCast(self.options.expires_in),
            ) catch
                return error.InvalidLifetime;
            var entropy: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &entropy);
            try client.io.randomSecure(&entropy);
            var query: BindingQuery = .{
                .permanent = &self.permanent,
                .inner = .{
                    .nonce = std.mem.readInt(i64, entropy[0..8], .little),
                    .temp_auth_key_id = @bitCast(key.id),
                    .perm_auth_key_id = @bitCast(self.permanent.key.id),
                    .temp_session_id = @bitCast(rpc.session.session_id),
                    .expires_at = expires_at,
                },
                .random16 = entropy[8..24].*,
                .padding = entropy[24..32].*,
            };
            defer std.crypto.secureZero(u8, std.mem.asBytes(&query));
            var output: [4]u8 = undefined;
            defer std.crypto.secureZero(u8, &output);
            const result = try client.call(query, &output, bind_deadline);
            if (result.len != 4) return error.InvalidBindingResult;
            switch (std.mem.readInt(u32, result[0..4], .little)) {
                0x997275b5 => {},
                0xbc799737 => return error.BindingRejected,
                else => return error.InvalidBindingResult,
            }
            try self.checkDeadline(client, bind_deadline);
            const margin_ns = @as(u64, self.options.rotation_margin_seconds) * std.time.ns_per_s;
            if (self.last_now_ns >= expires_ns - margin_ns) return error.InsufficientLifetime;
            self.active = .{
                .key_id = key.id,
                .expires_ns = expires_ns,
                .rotate_ns = expires_ns - margin_ns,
            };
        }
    };
}

test {
    _ = @import("key_rotation_test.zig");
}
