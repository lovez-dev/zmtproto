const std = @import("std");
const tl = @import("../tl/root.zig");
const hash = @import("hash.zig");
const ige = @import("ige.zig");
const modular = @import("modular.zig");

pub const Error = modular.Error || ige.Error || tl.Error || error{ InvalidPublicKey, DataTooLong, RetryWithNewKey };

/// Trusted 2048-bit RSA public key. Creating this value does not establish trust;
/// callers must obtain keys from an authenticated source and match the server fingerprint.
pub const PublicKey = struct {
    modulus: [256]u8,
    exponent: u32 = 65537,

    pub fn validate(self: *const PublicKey) Error!void {
        if (self.modulus[0] & 0x80 == 0 or self.modulus[255] & 1 == 0 or self.exponent < 3 or self.exponent & 1 == 0) return error.InvalidPublicKey;
    }

    fn exponentBytes(self: *const PublicKey, storage: *[4]u8) []const u8 {
        std.mem.writeInt(u32, storage, self.exponent, .big);
        var start: usize = 0;
        while (start < 3 and storage[start] == 0) : (start += 1) {}
        return storage[start..];
    }

    /// Low 64 SHA-1 bits over bare TL strings (n, e), interpreted in TL wire order.
    pub fn fingerprint(self: *const PublicKey) Error!u64 {
        try self.validate();
        var storage: [268]u8 = undefined;
        var writer: tl.Writer = .{ .output = &storage };
        var exponent: [4]u8 = undefined;
        try writer.writeBytes(&self.modulus);
        try writer.writeBytes(self.exponentBytes(&exponent));
        const digest = hash.sha1(&.{try writer.written()});
        return std.mem.readInt(u64, digest[12..20], .little);
    }

    /// Raw public-key operation on one already padded, canonical unsigned integer.
    /// This is deliberately not a general-purpose RSA encryption API.
    pub fn encryptBlock(self: *const PublicKey, block: *const [256]u8) Error![256]u8 {
        try self.validate();
        var exponent: [4]u8 = undefined;
        return modular.pow2048(block, self.exponentBytes(&exponent), &self.modulus, true);
    }
};

/// One deterministic RSA_PAD attempt from Telegram's auth-key protocol.
/// `data_with_padding` is data || random bytes, totaling exactly 192 bytes;
/// data_length must be the actual serialized-data length (at most 144).
/// Caller supplies a fresh CSPRNG temp_key. On RetryWithNewKey, reuse the padded data
/// and retry with a new key. Never use fixed/test randomness outside tests.
pub fn padAttempt(data_with_padding: *const [192]u8, data_length: usize, temp_key: [32]u8, public_key: *const PublicKey) Error![256]u8 {
    if (data_length > 144) return error.DataTooLong;
    try public_key.validate();
    var data_with_hash: [224]u8 = undefined;
    defer std.crypto.secureZero(u8, &data_with_hash);
    for (0..192) |i| data_with_hash[i] = data_with_padding[191 - i];
    var digest = hash.sha256(&.{ &temp_key, data_with_padding });
    defer std.crypto.secureZero(u8, &digest);
    @memcpy(data_with_hash[192..], &digest);
    var block: [256]u8 = undefined;
    errdefer std.crypto.secureZero(u8, &block);
    try ige.encrypt(block[32..], &data_with_hash, temp_key, @splat(0));
    var encrypted_hash = hash.sha256(&.{block[32..]});
    defer std.crypto.secureZero(u8, &encrypted_hash);
    for (block[0..32], temp_key, encrypted_hash) |*b, key_byte, h| b.* = key_byte ^ h;
    if (std.mem.order(u8, &block, &public_key.modulus) != .lt) return error.RetryWithNewKey;
    return block;
}

/// Pads a real serialized payload using caller-supplied CSPRNG bytes and encrypts it.
/// Requires exactly 192 - data.len padding bytes; retries are caller-controlled.
pub fn encryptAttempt(data: []const u8, padding: []const u8, temp_key: [32]u8, public_key: *const PublicKey) Error![256]u8 {
    if (data.len > 144) return error.DataTooLong;
    if (padding.len != 192 - data.len) return error.InvalidLength;
    var padded: [192]u8 = undefined;
    defer std.crypto.secureZero(u8, &padded);
    @memcpy(padded[0..data.len], data);
    @memcpy(padded[data.len..], padding);
    var block = try padAttempt(&padded, data.len, temp_key, public_key);
    defer std.crypto.secureZero(u8, &block);
    return public_key.encryptBlock(&block);
}
