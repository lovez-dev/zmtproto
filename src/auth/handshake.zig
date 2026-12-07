//! Transport-independent client handshake for permanent and temporary MTProto keys.

const std = @import("std");
const tl = @import("tl.zig");
const crypto = @import("../crypto/root.zig");

pub const Error = std.Io.RandomSecureError || tl.Error || crypto.factor.Error || crypto.rsa.Error || crypto.dh.Error || error{
    InvalidState,
    InvalidDc,
    InvalidExpiry,
    NonceMismatch,
    UntrustedServerKey,
    InvalidServerDhAnswer,
    InvalidDhResultHash,
    ServerRejectedDh,
    RetryLimit,
};

pub const Packet = struct {
    storage: [384]u8,
    len: usize,

    pub fn bytes(self: *const Packet) []const u8 {
        return self.storage[0..self.len];
    }

    fn init(object: tl.Object) tl.Error!Packet {
        var packet: Packet = .{ .storage = @splat(0), .len = 0 };
        packet.len = (try tl.encode(object, &packet.storage)).len;
        return packet;
    }
};

pub const AuthKey = struct {
    bytes: [256]u8,
    id: u64,
    server_salt: u64,
    dc: i32,
    server_time: i32,

    /// Erases the key bytes in this instance. The caller must erase any copies separately.
    pub fn clear(self: *AuthKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

pub const Step = union(enum) {
    send: Packet,
    authorized: AuthKey,
};

const Phase = enum { idle, pq, server_dh, dh_result };
const max_dh_answer = 640;
const max_dh_attempts = 3;

/// Keep one instance per in-flight handshake. Serialize calls and do not copy active state.
/// Call clear if the transport closes or the handshake is canceled. Errors discard the attempt.
pub const Handshake = struct {
    phase: Phase = .idle,
    dc: i32 = 0,
    expires_in: ?i32 = null,
    nonce: u128 = 0,
    server_nonce: u128 = 0,
    new_nonce: [32]u8 = @splat(0),
    candidate: [256]u8 = @splat(0),
    params: crypto.dh.Parameters = undefined,
    peer_public: [256]u8 = @splat(0),
    server_time: i32 = 0,
    dh_attempts: u8 = 0,

    pub fn clear(self: *Handshake) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = .{};
    }

    /// `dc` is the signed wire DC identifier, including any test or media adjustment.
    /// Secure entropy errors abort and clear the attempt.
    pub fn start(self: *Handshake, io: std.Io, dc: i32) Error!Packet {
        if (self.phase != .idle) return error.InvalidState;
        errdefer self.clear();
        if (dc == 0) return error.InvalidDc;
        var nonce: [16]u8 = undefined;
        defer std.crypto.secureZero(u8, &nonce);
        try io.randomSecure(&nonce);
        self.nonce = std.mem.readInt(u128, &nonce, .little);
        self.dc = dc;
        const packet = try Packet.init(.{ .req_pq_multi = .{ .nonce = self.nonce } });
        self.phase = .pq;
        return packet;
    }

    /// Requests a temporary DH key with a positive signed TL lifetime in seconds.
    /// This does not bind it; unbound keys must only send permitted auth/help RPCs.
    pub fn startTemporary(self: *Handshake, io: std.Io, dc: i32, expires_in: u32) Error!Packet {
        if (self.phase != .idle) return error.InvalidState;
        errdefer self.clear();
        if (expires_in == 0 or expires_in > std.math.maxInt(i32)) return error.InvalidExpiry;
        const packet = try self.start(io, dc);
        self.expires_in = @intCast(expires_in);
        return packet;
    }

    /// Consumes a plain envelope's exact TL body. Packets contain only TL bodies.
    /// The caller manages connection framing, message IDs, timeouts, and the DC's trusted RSA keys.
    /// On success the returned key is the caller's to protect and erase. No slices borrow `body`.
    pub fn receive(self: *Handshake, io: std.Io, body: []const u8, trusted_keys: []const crypto.rsa.PublicKey) Error!Step {
        errdefer self.clear();
        var fingerprints: [64]u64 = undefined;
        const object = try tl.decode(body, &fingerprints, .{ .bytes = max_dh_answer });
        return switch (self.phase) {
            .idle => error.InvalidState,
            .pq => switch (object) {
                .res_pq => |pq| .{ .send = try self.handlePq(io, pq, trusted_keys) },
                else => error.UnexpectedConstructor,
            },
            .server_dh => switch (object) {
                .server_dh_params_ok => |answer| .{ .send = try self.handleServerDh(io, answer) },
                else => error.UnexpectedConstructor,
            },
            .dh_result => switch (object) {
                .dh_gen_ok => |result| self.handleResult(io, .ok, result.nonce, result.server_nonce, result.new_nonce_hash1),
                .dh_gen_retry => |result| self.handleResult(io, .retry, result.nonce, result.server_nonce, result.new_nonce_hash2),
                .dh_gen_fail => |result| self.handleResult(io, .fail, result.nonce, result.server_nonce, result.new_nonce_hash3),
                else => error.UnexpectedConstructor,
            },
        };
    }

    fn handlePq(self: *Handshake, io: std.Io, response: tl.ResPq, trusted_keys: []const crypto.rsa.PublicKey) Error!Packet {
        if (response.nonce != self.nonce) return error.NonceMismatch;
        const key, const fingerprint = for (trusted_keys) |*key| {
            const fingerprint = try key.fingerprint();
            if (std.mem.indexOfScalar(u64, response.server_public_key_fingerprints, fingerprint) != null) break .{ key, fingerprint };
        } else return error.UntrustedServerKey;
        const factors = try crypto.factor.factorPq(response.pq);
        var p_buf: [8]u8 = undefined;
        var q_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &p_buf, factors.p, .big);
        std.mem.writeInt(u64, &q_buf, factors.q, .big);
        const p = std.mem.trimStart(u8, &p_buf, &.{0});
        const q = std.mem.trimStart(u8, &q_buf, &.{0});
        self.server_nonce = response.server_nonce;
        try io.randomSecure(&self.new_nonce);

        var inner: [144]u8 = undefined;
        defer std.crypto.secureZero(u8, &inner);
        var object: tl.Object = if (self.expires_in) |expires_in| .{ .pq_inner_data_temp_dc = .{
            .pq = response.pq,
            .p = p,
            .q = q,
            .nonce = self.nonce,
            .server_nonce = self.server_nonce,
            .new_nonce = std.mem.readInt(u256, &self.new_nonce, .little),
            .dc = self.dc,
            .expires_in = expires_in,
        } } else .{ .pq_inner_data_dc = .{
            .pq = response.pq,
            .p = p,
            .q = q,
            .nonce = self.nonce,
            .server_nonce = self.server_nonce,
            .new_nonce = std.mem.readInt(u256, &self.new_nonce, .little),
            .dc = self.dc,
        } };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&object));
        const data = try tl.encode(object, &inner);
        var pad_storage: [192]u8 = undefined;
        const padding = pad_storage[0 .. 192 - data.len];
        try io.randomSecure(padding);
        var temp_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &temp_key);
        const encrypted = for (0..32) |_| {
            try io.randomSecure(&temp_key);
            break crypto.rsa.encryptAttempt(data, padding, temp_key, key) catch |err| switch (err) {
                error.RetryWithNewKey => continue,
                else => return err,
            };
        } else return error.RetryLimit;
        const packet = try Packet.init(.{ .req_dh_params = .{
            .nonce = self.nonce,
            .server_nonce = self.server_nonce,
            .p = p,
            .q = q,
            .public_key_fingerprint = fingerprint,
            .encrypted_data = &encrypted,
        } });
        self.phase = .server_dh;
        return packet;
    }

    fn handleServerDh(self: *Handshake, io: std.Io, response: tl.ServerDhParamsOk) Error!Packet {
        try self.checkNonces(response.nonce, response.server_nonce);
        const len = response.encrypted_answer.len;
        if (len < 32 or len > max_dh_answer or len % 16 != 0) return error.InvalidServerDhAnswer;
        var plain: [max_dh_answer]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        var material = self.aesMaterial();
        defer material.clear();
        try crypto.ige.decrypt(plain[0..len], response.encrypted_answer, material.key, material.iv);

        const data = plain[20..len];
        const decoded = tl.decodePrefix(data, &.{}, .{ .bytes = 256 }) catch return error.InvalidServerDhAnswer;
        const answer = switch (decoded.object) {
            .server_dh_inner_data => |answer| answer,
            else => return error.InvalidServerDhAnswer,
        };
        if (data.len - decoded.consumed > 15) return error.InvalidServerDhAnswer;
        const digest = crypto.hash.sha1(&.{data[0..decoded.consumed]});
        if (!std.crypto.timing_safe.eql([20]u8, plain[0..20].*, digest)) return error.InvalidServerDhAnswer;
        try self.checkNonces(answer.nonce, answer.server_nonce);
        self.params = try crypto.dh.Parameters.init(answer.dh_prime, answer.g);
        try self.params.validatePublic(answer.g_a);
        @memcpy(self.peer_public[256 - answer.g_a.len ..], answer.g_a);
        self.server_time = answer.server_time;
        return self.sendClientDh(io, 0);
    }

    fn sendClientDh(self: *Handshake, io: std.Io, retry_id: u64) Error!Packet {
        if (self.dh_attempts == max_dh_attempts) return error.RetryLimit;
        self.dh_attempts += 1;
        var secret: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        const public = for (0..8) |_| {
            try io.randomSecure(&secret);
            break self.params.publicValue(&secret) catch |err| switch (err) {
                error.NullExponent, error.UnsafePublicValue => continue,
                else => return err,
            };
        } else return error.RetryLimit;
        self.candidate = try self.params.sharedKey(&self.peer_public, &secret);
        var plain: [336]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        const data = try tl.encode(.{ .client_dh_inner_data = .{
            .nonce = self.nonce,
            .server_nonce = self.server_nonce,
            .retry_id = retry_id,
            .g_b = std.mem.trimStart(u8, &public, &.{0}),
        } }, plain[20..]);
        plain[0..20].* = crypto.hash.sha1(&.{data});
        const end = 20 + data.len;
        const aligned = std.mem.alignForward(usize, end, 16);
        if (aligned > end) try io.randomSecure(plain[end..aligned]);
        var material = self.aesMaterial();
        defer material.clear();
        try crypto.ige.encrypt(plain[0..aligned], plain[0..aligned], material.key, material.iv);
        const packet = try Packet.init(.{ .set_client_dh_params = .{
            .nonce = self.nonce,
            .server_nonce = self.server_nonce,
            .encrypted_data = plain[0..aligned],
        } });
        self.phase = .dh_result;
        return packet;
    }

    fn handleResult(self: *Handshake, io: std.Io, result: crypto.kdf.DhResult, nonce: u128, server_nonce: u128, result_hash: u128) Error!Step {
        try self.checkNonces(nonce, server_nonce);
        const aux = crypto.kdf.authKeyAuxHash(&self.candidate);
        const expected = crypto.kdf.newNonceHash(self.new_nonce, result, aux);
        var received: [16]u8 = undefined;
        std.mem.writeInt(u128, &received, result_hash, .little);
        if (!std.crypto.timing_safe.eql([16]u8, expected, received)) return error.InvalidDhResultHash;
        switch (result) {
            .fail => return error.ServerRejectedDh,
            .retry => {
                std.crypto.secureZero(u8, &self.candidate);
                return .{ .send = try self.sendClientDh(io, std.mem.readInt(u64, &aux, .little)) };
            },
            .ok => {
                const key: AuthKey = .{
                    .bytes = self.candidate,
                    .id = crypto.kdf.authKeyId(&self.candidate),
                    .server_salt = crypto.kdf.initialSalt(self.new_nonce, self.serverNonceBytes()),
                    .dc = self.dc,
                    .server_time = self.server_time,
                };
                self.clear();
                return .{ .authorized = key };
            },
        }
    }

    fn serverNonceBytes(self: *const Handshake) [16]u8 {
        var bytes: [16]u8 = undefined;
        std.mem.writeInt(u128, &bytes, self.server_nonce, .little);
        return bytes;
    }

    fn aesMaterial(self: *const Handshake) crypto.kdf.KeyIv {
        return crypto.kdf.handshake(self.new_nonce, self.serverNonceBytes());
    }

    fn checkNonces(self: *const Handshake, nonce: u128, server_nonce: u128) Error!void {
        if (nonce != self.nonce or server_nonce != self.server_nonce) return error.NonceMismatch;
    }
};
