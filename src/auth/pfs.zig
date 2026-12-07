//! Bounded perfect-forward-secrecy support: a temporary authorization key is
//! bound to a permanent key with an MTProto v1 encrypted binding message.
//! Spec: https://core.telegram.org/method/auth.bindTempAuthKey

const std = @import("std");
const tl = @import("../tl/root.zig");
const crypto = @import("../crypto/root.zig");

pub const Error = tl.Error || crypto.ige.Error || error{
    InvalidParameter,
    BufferTooSmall,
    PaddingRequired,
};

/// MTProto v1 message key: the lower 128 bits of SHA-1 over the plaintext with
/// no padding appended yet. v1 uses bytes 4..20, unlike v2's SHA-256 bytes 8..24.
pub fn messageKeyV1(plaintext: []const u8) [16]u8 {
    var digest = crypto.hash.sha1(&.{plaintext});
    defer std.crypto.secureZero(u8, &digest);
    return digest[4..20].*;
}

/// MTProto v1 AES-256 key and IV derived from the permanent auth key and the
/// v1 message key. `x` is 0 for client-to-server and 8 for server-to-client.
pub fn keysV1(auth_key: *const [256]u8, msg_key: [16]u8, x: usize) crypto.kdf.KeyIv {
    std.debug.assert(x == 0 or x == 8);
    var sha1_a = crypto.hash.sha1(&.{ &msg_key, auth_key[x..][0..32] });
    defer std.crypto.secureZero(u8, &sha1_a);
    var sha1_b = crypto.hash.sha1(&.{ auth_key[32 + x ..][0..16], &msg_key, auth_key[48 + x ..][0..16] });
    defer std.crypto.secureZero(u8, &sha1_b);
    var sha1_c = crypto.hash.sha1(&.{ auth_key[64 + x ..][0..32], &msg_key });
    defer std.crypto.secureZero(u8, &sha1_c);
    var sha1_d = crypto.hash.sha1(&.{ &msg_key, auth_key[96 + x ..][0..32] });
    defer std.crypto.secureZero(u8, &sha1_d);
    return .{
        .key = sha1_a[0..8].* ++ sha1_b[8..20].* ++ sha1_c[4..16].*,
        .iv = sha1_a[8..20].* ++ sha1_b[0..8].* ++ sha1_c[16..20].* ++ sha1_d[0..8].*,
    };
}

/// `bind_auth_key_inner#75a3f765`. Exactly 40 wire bytes.
pub const BindAuthKeyInner = struct {
    nonce: i64,
    temp_auth_key_id: i64,
    perm_auth_key_id: i64,
    temp_session_id: i64,
    expires_at: i32,

    pub const wire_len: usize = 40;

    pub fn encode(self: BindAuthKeyInner, writer: *tl.Writer) Error!void {
        try writer.writeInt(u32, 0x75a3f765);
        try writer.writeInt(i64, self.nonce);
        try writer.writeInt(i64, self.temp_auth_key_id);
        try writer.writeInt(i64, self.perm_auth_key_id);
        try writer.writeInt(i64, self.temp_session_id);
        try writer.writeInt(i32, self.expires_at);
    }
};

/// Builds the MTProto v1 encrypted binding payload for `auth.bindTempAuthKey`.
///
/// The unencrypted message is `random:int128 | msg_id:long | seqno:int(=0) |
/// msg_len:int | bind_auth_key_inner`, i.e. 72 bytes with the 40-byte inner
/// object. v1 appends only the padding needed to reach a 16-byte block, so with
/// a 72-byte body the caller must supply exactly 8 random bytes. The output is
/// `perm_auth_key_id:long | msg_key:int128 | AES-IGE(ciphertext)`.
pub fn buildBindingMessage(
    output: []u8,
    perm_auth_key: *const [256]u8,
    perm_auth_key_id: u64,
    inner: BindAuthKeyInner,
    msg_id: u64,
    random16: [16]u8,
    padding: []const u8,
) Error![]const u8 {
    if (padding.len > 15) return error.InvalidParameter;
    var plain: [72 + 15]u8 = undefined;
    defer std.crypto.secureZero(u8, &plain);
    @memcpy(plain[0..16], &random16);
    std.mem.writeInt(u64, plain[16..24], msg_id, .little);
    std.mem.writeInt(i32, plain[24..28], 0, .little);
    std.mem.writeInt(i32, plain[28..32], @intCast(BindAuthKeyInner.wire_len), .little);
    var writer: tl.Writer = .{ .output = plain[32..] };
    try inner.encode(&writer);
    const body_len = 32 + writer.position;

    const total = std.mem.alignForward(usize, body_len, 16);
    const pad_len = total - body_len;
    if (padding.len != pad_len) return error.PaddingRequired;
    @memcpy(plain[body_len..total], padding);

    const msg_key = messageKeyV1(plain[0..body_len]);
    var material = keysV1(perm_auth_key, msg_key, 0);
    defer material.clear();

    const out_len = 8 + 16 + total;
    if (output.len < out_len) return error.BufferTooSmall;
    std.mem.writeInt(u64, output[0..8], perm_auth_key_id, .little);
    @memcpy(output[8..24], &msg_key);
    try crypto.ige.encrypt(output[24..out_len], plain[0..total], material.key, material.iv);
    return output[0..out_len];
}

/// `auth.bindTempAuthKey#cdd42a05`.
pub const BindTempAuthKey = struct {
    perm_auth_key_id: i64,
    nonce: i64,
    expires_at: i32,
    encrypted_message: []const u8,

    pub fn encode(self: BindTempAuthKey, writer: *tl.Writer) Error!void {
        if (self.perm_auth_key_id == 0 or self.expires_at <= 0) return error.InvalidParameter;
        if (self.encrypted_message.len == 0 or self.encrypted_message.len % 4 != 0) return error.InvalidParameter;
        try writer.writeInt(u32, 0xcdd42a05);
        try writer.writeInt(i64, self.perm_auth_key_id);
        try writer.writeInt(i64, self.nonce);
        try writer.writeInt(i32, self.expires_at);
        try writer.writeBytes(self.encrypted_message);
    }
};

/// A client-side temporary key schedule. `expires_in` is the server-approved
/// lifetime requested through `pq_inner_data_temp_dc`.
pub const TemporaryKey = struct {
    bytes: [256]u8 = @splat(0),
    id: u64 = 0,
    session_id: i64 = 0,
    expires_at: i32 = 0,

    pub fn init(bytes: [256]u8, session_id: i64, expires_at: i32) TemporaryKey {
        return .{ .bytes = bytes, .id = crypto.kdf.authKeyId(&bytes), .session_id = session_id, .expires_at = expires_at };
    }

    pub fn clear(self: *TemporaryKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Compares server Unix seconds. Runtime rotation must separately enforce
    /// a monotonic deadline so wall-clock adjustments cannot extend the lifetime.
    /// A key whose lifetime has elapsed must never encrypt new traffic.
    pub fn expired(self: TemporaryKey, now: i64) bool {
        return now >= self.expires_at;
    }
};

test "v1 key derivation matches an independent Python reference" {
    const perm: [256]u8 = @splat(0xAA);
    const msg_key = [_]u8{ 0x51, 0x48, 0x6d, 0x08, 0x15, 0x34, 0x21, 0x04, 0x81, 0x58, 0x08, 0x09, 0xe6, 0x18, 0x75, 0xcf };
    var material = keysV1(&perm, msg_key, 0);
    defer material.clear();
    const want_key = [_]u8{ 0x70, 0xff, 0xc0, 0xd4, 0xbd, 0x4f, 0x6f, 0xda, 0x0f, 0x65, 0x8b, 0x7d, 0x71, 0x2d, 0x65, 0x48, 0x93, 0x03, 0x29, 0x22, 0x22, 0xb0, 0xd6, 0x9b, 0xa5, 0x5d, 0xe6, 0x3e, 0x01, 0x56, 0x93, 0x21 };
    const want_iv = [_]u8{ 0x5f, 0x44, 0xdc, 0x57, 0x36, 0x31, 0x8a, 0x82, 0x10, 0xc2, 0xa0, 0x68, 0xce, 0x3b, 0xfb, 0xa1, 0x28, 0x8c, 0x78, 0x08, 0x7a, 0xcc, 0x37, 0x68, 0x70, 0xff, 0xc0, 0xd4, 0xbd, 0x4f, 0x6f, 0xda };
    try std.testing.expectEqualSlices(u8, &want_key, &material.key);
    try std.testing.expectEqualSlices(u8, &want_iv, &material.iv);
}

test "binding message layout matches an independent reference" {
    const perm: [256]u8 = @splat(0xAA);
    const inner: BindAuthKeyInner = .{
        .nonce = 0x0123456789abcdef,
        .temp_auth_key_id = 0x1111111111111111,
        .perm_auth_key_id = 0x2222222222222222,
        .temp_session_id = 0x3333333333333333,
        .expires_at = 1700000000,
    };
    var inner_buf: [BindAuthKeyInner.wire_len]u8 = undefined;
    var w: tl.Writer = .{ .output = &inner_buf };
    try inner.encode(&w);
    const want_inner = [_]u8{ 0x65, 0xf7, 0xa3, 0x75, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x00, 0xf1, 0x53, 0x65 };
    try std.testing.expectEqualSlices(u8, &want_inner, &inner_buf);

    var out: [128]u8 = undefined;
    const message = try buildBindingMessage(&out, &perm, 0x2222222222222222, inner, 0x1122334455667788, @splat(0x11), &@as([8]u8, @splat(0x22)));
    // 8-byte key id + 16-byte msg_key + 80-byte ciphertext.
    try std.testing.expectEqual(@as(usize, 104), message.len);
    try std.testing.expectEqual(@as(u64, 0x2222222222222222), std.mem.readInt(u64, message[0..8], .little));
    // msg_key is the v1 SHA-1 slice over the 72-byte unencrypted body.
    const want_msg_key = [_]u8{ 0x51, 0x48, 0x6d, 0x08, 0x15, 0x34, 0x21, 0x04, 0x81, 0x58, 0x08, 0x09, 0xe6, 0x18, 0x75, 0xcf };
    try std.testing.expectEqualSlices(u8, &want_msg_key, message[8..24]);
}

test "binding message rejects wrong padding length and small buffers" {
    const perm: [256]u8 = @splat(0xAA);
    const inner: BindAuthKeyInner = .{ .nonce = 1, .temp_auth_key_id = 2, .perm_auth_key_id = 3, .temp_session_id = 4, .expires_at = 5 };
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.PaddingRequired, buildBindingMessage(&out, &perm, 1, inner, 2, @splat(0), &.{}));
    var small: [32]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, buildBindingMessage(&small, &perm, 1, inner, 2, @splat(0), &@as([8]u8, @splat(0))));
}

test "bindTempAuthKey rejects zero ids and misaligned payloads" {
    var storage: [128]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try std.testing.expectError(error.InvalidParameter, (BindTempAuthKey{ .perm_auth_key_id = 0, .nonce = 1, .expires_at = 1, .encrypted_message = "abcd" }).encode(&w));
    try std.testing.expectError(error.InvalidParameter, (BindTempAuthKey{ .perm_auth_key_id = 1, .nonce = 1, .expires_at = 1, .encrypted_message = "abc" }).encode(&w));
}

test "temporary keys expire monotonically and clear their bytes" {
    var bytes: [256]u8 = @splat(7);
    var temp = TemporaryKey.init(bytes, 99, 1000);
    try std.testing.expect(!temp.expired(999));
    try std.testing.expect(temp.expired(1000));
    try std.testing.expect(temp.id == crypto.kdf.authKeyId(&bytes));
    temp.clear();
    try std.testing.expectEqual(@as(u64, 0), temp.id);
    bytes = @splat(0);
}
