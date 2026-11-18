const std = @import("std");
const Aes256 = std.crypto.core.aes.Aes256;

pub const Error = error{ InvalidLength, OverlappingBuffers };

fn validate(output: []u8, input: []const u8) Error!void {
    if (output.len != input.len or input.len % 16 != 0) return error.InvalidLength;
    if (input.len == 0 or output.ptr == input.ptr) return;
    const a = @intFromPtr(output.ptr);
    const b = @intFromPtr(input.ptr);
    if ((a < b and b - a < output.len) or (b < a and a - b < input.len)) return error.OverlappingBuffers;
}

/// AES-256-IGE with IV = previous ciphertext || previous plaintext.
/// Supports disjoint storage or exact in-place operation; rejects partial overlap.
/// Does not pad or authenticate. The supplied IV is not modified.
pub fn encrypt(output: []u8, input: []const u8, key: [32]u8, iv: [32]u8) Error!void {
    try validate(output, input);
    var ctx = Aes256.initEnc(key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));
    var previous_cipher = iv[0..16].*;
    var previous_plain = iv[16..32].*;
    defer std.crypto.secureZero(u8, &previous_plain);
    var offset: usize = 0;
    while (offset < input.len) : (offset += 16) {
        const plain = input[offset..][0..16].*;
        var block: [16]u8 = undefined;
        for (&block, plain, previous_cipher) |*v, p, c| v.* = p ^ c;
        var cipher: [16]u8 = undefined;
        ctx.encrypt(&cipher, &block);
        for (&cipher, previous_plain) |*v, p| v.* ^= p;
        @memcpy(output[offset..][0..16], &cipher);
        previous_cipher = cipher;
        previous_plain = plain;
        std.crypto.secureZero(u8, &block);
    }
}

/// Same storage contract as encrypt. Authentication and padding checks belong to the caller.
pub fn decrypt(output: []u8, input: []const u8, key: [32]u8, iv: [32]u8) Error!void {
    try validate(output, input);
    var ctx = Aes256.initDec(key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ctx));
    var previous_cipher = iv[0..16].*;
    var previous_plain = iv[16..32].*;
    defer std.crypto.secureZero(u8, &previous_plain);
    var offset: usize = 0;
    while (offset < input.len) : (offset += 16) {
        const cipher = input[offset..][0..16].*;
        var block: [16]u8 = undefined;
        for (&block, cipher, previous_plain) |*v, c, p| v.* = c ^ p;
        var plain: [16]u8 = undefined;
        ctx.decrypt(&plain, &block);
        for (&plain, previous_cipher) |*v, c| v.* ^= c;
        @memcpy(output[offset..][0..16], &plain);
        previous_cipher = cipher;
        previous_plain = plain;
        std.crypto.secureZero(u8, &block);
        std.crypto.secureZero(u8, &plain);
    }
}

test "AES-256 IGE known answers and exact in-place operation" {
    const hex = @import("test_support.zig").hex;
    const key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const iv: [32]u8 = @splat(0);
    const plain = hex("00112233445566778899aabbccddeeff");
    // FIPS 197 AES-256 block answer is also the one-block, zero-IV IGE answer.
    const expected = hex("8ea2b7ca516745bfeafc49904b496089");
    var output: [16]u8 = undefined;
    try encrypt(&output, &plain, key, iv);
    try std.testing.expectEqualSlices(u8, &expected, &output);
    try decrypt(&output, &output, key, iv);
    try std.testing.expectEqualSlices(u8, &plain, &output);
    try encrypt(&output, &output, key, iv);
    try std.testing.expectEqualSlices(u8, &expected, &output);
}

test "IGE rejects bad lengths and partial overlap before writing" {
    var storage: [48]u8 = @splat(0x55);
    const before = storage;
    try std.testing.expectError(error.InvalidLength, encrypt(storage[0..15], storage[16..32], @splat(0), @splat(0)));
    try std.testing.expectError(error.OverlappingBuffers, encrypt(storage[1..33], storage[0..32], @splat(0), @splat(0)));
    try std.testing.expectError(error.OverlappingBuffers, decrypt(storage[0..32], storage[1..33], @splat(0), @splat(0)));
    try std.testing.expectEqualSlices(u8, &before, &storage);
    try encrypt(&.{}, &.{}, @splat(0), @splat(0));
}
