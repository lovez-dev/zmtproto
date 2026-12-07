//! Bounded CDN redirect ownership and authenticated plaintext verification.
//! See https://core.telegram.org/cdn: the last four IV bytes are replaced by
//! offset / 16 in big endian, and SHA-256 covers the decrypted hash region.
const std = @import("std");
const api = @import("generated.zig").full;
const response = @import("response_tl.zig");

pub const max_hashes = 128;
pub const max_token_bytes = 4096;
pub const max_chunk_bytes = 1024 * 1024;
pub const max_file_bytes: u64 = @as(u64, 1) << 36;

pub const Hash = struct {
    offset: u64,
    limit: u32,
    sha256: [32]u8,
};

/// Owns every field borrowed from the RPC response. Wipe with clear after use.
pub const Redirect = struct {
    dc: i32 = 0,
    token: [max_token_bytes]u8 = @splat(0),
    token_len: usize = 0,
    key: [32]u8 = @splat(0),
    iv: [16]u8 = @splat(0),
    hashes: [max_hashes]Hash = undefined,
    hash_count: usize = 0,

    pub fn init(value: api.UploadFile) !Redirect {
        if (value != .fileCdnRedirect) return error.InvalidRedirect;
        const wire = value.fileCdnRedirect;
        if (wire.dc_id <= 0 or wire.file_token.len == 0 or
            wire.file_token.len > max_token_bytes or wire.encryption_key.len != 32 or
            wire.encryption_iv.len != 16) return error.InvalidRedirect;
        var result: Redirect = .{ .dc = wire.dc_id, .token_len = wire.file_token.len };
        errdefer result.clear();
        @memcpy(result.token[0..result.token_len], wire.file_token);
        @memcpy(&result.key, wire.encryption_key);
        @memcpy(&result.iv, wire.encryption_iv);
        try result.merge(wire.file_hashes);
        return result;
    }

    pub fn clear(self: *Redirect) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    pub fn fileToken(self: *const Redirect) []const u8 {
        return self.token[0..self.token_len];
    }

    /// Reject overlapping, malformed and conflicting hashes. A full cache may be
    /// cleared by the caller only between verified regions before fetching more.
    pub fn merge(self: *Redirect, vector: response.Vector(api.FileHash)) !void {
        var iterator = vector.iterator();
        while (try iterator.next()) |wire| {
            if (wire.offset < 0 or wire.limit <= 0 or wire.limit > max_chunk_bytes or
                wire.hash.len != 32) return error.InvalidHash;
            const offset: u64 = @intCast(wire.offset);
            const length: u64 = @intCast(wire.limit);
            if (offset >= max_file_bytes or length > max_file_bytes - offset or
                offset % 4096 != 0) return error.InvalidHash;
            var duplicate = false;
            for (self.hashes[0..self.hash_count]) |existing| {
                if (offset >= existing.offset + existing.limit or
                    existing.offset >= offset + length) continue;
                if (offset != existing.offset or length != existing.limit or
                    !std.mem.eql(u8, &existing.sha256, wire.hash)) return error.ConflictingHash;
                duplicate = true;
            }
            if (duplicate) continue;
            if (self.hash_count == self.hashes.len) return error.HashLimit;
            self.hashes[self.hash_count] = .{
                .offset = offset,
                .limit = @intCast(length),
                .sha256 = wire.hash[0..32].*,
            };
            self.hash_count += 1;
        }
    }

    pub fn covering(self: *const Redirect, offset: u64) ?Hash {
        for (self.hashes[0..self.hash_count]) |hash| {
            if (offset >= hash.offset and offset - hash.offset < hash.limit) return hash;
        }
        return null;
    }

    pub fn find(self: *const Redirect, offset: u64) ?Hash {
        for (self.hashes[0..self.hash_count]) |hash| {
            if (hash.offset == offset) return hash;
        }
        return null;
    }
};

/// XOR AES-256-CTR in place. Non-block-aligned starts are intentionally rejected.
/// No counter wrap is permitted; Telegram replaces only a 32-bit counter.
pub fn crypt(bytes: []u8, key: [32]u8, iv: [16]u8, offset: u64) !void {
    if (offset % 16 != 0 or offset >= max_file_bytes or
        bytes.len > max_file_bytes - offset) return error.InvalidOffset;
    var context = std.crypto.core.aes.Aes256.initEnc(key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&context));
    var counter = iv;
    defer std.crypto.secureZero(u8, &counter);
    var block: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &block);
    var index: usize = 0;
    while (index < bytes.len) : (index += @min(16, bytes.len - index)) {
        const number: u32 = @intCast((offset + index) / 16);
        std.mem.writeInt(u32, counter[12..16], number, .big);
        context.encrypt(&block, &counter);
        for (bytes[index..][0..@min(16, bytes.len - index)], 0..) |*byte, j| {
            byte.* ^= block[j];
        }
    }
}

/// On any verification failure, erase plaintext before returning it to a caller.
pub fn decryptVerified(bytes: []u8, redirect: *const Redirect, hash: Hash) !void {
    errdefer std.crypto.secureZero(u8, bytes);
    if (bytes.len != hash.limit) return error.InvalidHash;
    try crypt(bytes, redirect.key, redirect.iv, hash.offset);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    if (!std.crypto.timing_safe.eql([32]u8, digest, hash.sha256)) {
        return error.HashMismatch;
    }
}

test "CDN counter replaces IV suffix at nonzero offset and rejects corrupt plaintext" {
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    var bytes: [32]u8 = @splat(0);
    try crypt(&bytes, key, iv, 16);
    // AES-256 encrypting the big-endian counters 1 and 2 under a zero key.
    const expected = [_]u8{
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9,
        0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73, 0x8b,
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
        0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
    };
    try std.testing.expectEqualSlices(u8, &expected, &bytes);
    var redirect: Redirect = .{};
    defer redirect.clear();
    const hash: Hash = .{ .offset = 16, .limit = 32, .sha256 = @splat(0) };
    try std.testing.expectError(error.HashMismatch, decryptVerified(&bytes, &redirect, hash));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &bytes);
    try std.testing.expectError(error.InvalidOffset, crypt(&bytes, key, iv, max_file_bytes));
}

test "redirect rejects malformed secrets and overlapping or conflicting trusted hashes" {
    const Vector = response.Vector(api.FileHash);
    var value: api.UploadFile = .{ .fileCdnRedirect = .{
        .dc_id = 9,
        .file_token = "token",
        .encryption_key = &@as([32]u8, @splat(1)),
        .encryption_iv = &@as([16]u8, @splat(2)),
        .file_hashes = try Vector.fromSlice(&.{}, .{}),
    } };
    var redirect = try Redirect.init(value);
    defer redirect.clear();
    const first: api.FileHash = .{
        .offset = 0,
        .limit = 8192,
        .hash = &@as([32]u8, @splat(3)),
    };
    try redirect.merge(try Vector.fromSlice(&.{first}, .{}));
    const conflicting: api.FileHash = .{
        .offset = 0,
        .limit = 8192,
        .hash = &@as([32]u8, @splat(4)),
    };
    try std.testing.expectError(
        error.ConflictingHash,
        redirect.merge(try Vector.fromSlice(&.{conflicting}, .{})),
    );
    const overlapping: api.FileHash = .{
        .offset = 4096,
        .limit = 4096,
        .hash = first.hash,
    };
    try std.testing.expectError(
        error.ConflictingHash,
        redirect.merge(try Vector.fromSlice(&.{overlapping}, .{})),
    );
    value.fileCdnRedirect.encryption_iv = "short";
    try std.testing.expectError(error.InvalidRedirect, Redirect.init(value));
    value.fileCdnRedirect.encryption_iv = &@as([16]u8, @splat(0));
    value.fileCdnRedirect.file_token = "";
    try std.testing.expectError(error.InvalidRedirect, Redirect.init(value));
}
