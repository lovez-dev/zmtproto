const std = @import("std");
const hash = @import("hash.zig");

pub const Direction = enum { client_to_server, server_to_client };
pub const KeyIv = struct {
    key: [32]u8,
    iv: [32]u8,

    pub fn clear(self: *KeyIv) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.iv);
    }
};

/// Key material for the DH handshake, not for MTProto 2.0 application messages.
/// Nonces are their raw wire bytes; do not reinterpret them as big integers.
pub fn handshake(new_nonce: [32]u8, server_nonce: [16]u8) KeyIv {
    var a = hash.sha1(&.{ &new_nonce, &server_nonce });
    defer std.crypto.secureZero(u8, &a);
    var b = hash.sha1(&.{ &server_nonce, &new_nonce });
    defer std.crypto.secureZero(u8, &b);
    var c = hash.sha1(&.{ &new_nonce, &new_nonce });
    defer std.crypto.secureZero(u8, &c);
    return .{
        .key = a ++ b[0..12].*,
        .iv = b[12..20].* ++ c ++ new_nonce[0..4].*,
    };
}

/// MTProto 2.0 message key. Plaintext must include the internal header and random padding.
pub fn messageKey(auth_key: *const [256]u8, padded_plaintext: []const u8, direction: Direction) [16]u8 {
    const x: usize = if (direction == .client_to_server) 0 else 8;
    var digest = hash.sha256(&.{ auth_key[88 + x ..][0..32], padded_plaintext });
    defer std.crypto.secureZero(u8, &digest);
    return digest[8..24].*;
}

pub fn message(auth_key: *const [256]u8, msg_key: [16]u8, direction: Direction) KeyIv {
    const x: usize = if (direction == .client_to_server) 0 else 8;
    var a = hash.sha256(&.{ &msg_key, auth_key[x..][0..36] });
    defer std.crypto.secureZero(u8, &a);
    var b = hash.sha256(&.{ auth_key[40 + x ..][0..36], &msg_key });
    defer std.crypto.secureZero(u8, &b);
    return .{
        .key = a[0..8].* ++ b[8..24].* ++ a[24..32].*,
        .iv = b[0..8].* ++ a[8..24].* ++ b[24..32].*,
    };
}

/// SHA-1 bytes 12..20 interpreted in little-endian TL wire order.
pub fn authKeyId(auth_key: *const [256]u8) u64 {
    var digest = hash.sha1(&.{auth_key});
    defer std.crypto.secureZero(u8, &digest);
    return std.mem.readInt(u64, digest[12..20], .little);
}

pub fn authKeyAuxHash(auth_key: *const [256]u8) [8]u8 {
    var digest = hash.sha1(&.{auth_key});
    defer std.crypto.secureZero(u8, &digest);
    return digest[0..8].*;
}

pub const DhResult = enum(u8) { ok = 1, retry = 2, fail = 3 };

pub fn newNonceHash(new_nonce: [32]u8, result: DhResult, aux_hash: [8]u8) [16]u8 {
    const tag = [_]u8{@intFromEnum(result)};
    var digest = hash.sha1(&.{ &new_nonce, &tag, &aux_hash });
    defer std.crypto.secureZero(u8, &digest);
    return digest[4..20].*;
}

pub fn initialSalt(new_nonce: [32]u8, server_nonce: [16]u8) u64 {
    return std.mem.readInt(u64, new_nonce[0..8], .little) ^ std.mem.readInt(u64, server_nonce[0..8], .little);
}
