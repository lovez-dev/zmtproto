const std = @import("std");
const modular = @import("modular.zig");

/// The safe prime published in Telegram's auth-key and security documentation.
/// Unknown primes are rejected; this implementation does not silently skip primality checks.
pub const telegram_prime: [256]u8 = blk: {
    @setEvalBranchQuota(10000);
    var prime: [256]u8 = undefined;
    _ = std.fmt.hexToBytes(
        &prime,
        "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f" ++
            "48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c3720" ++
            "fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f642477" ++
            "fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4a4a6" ++
            "95811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754fd17" ++
            "ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4e418" ++
            "fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f0d8115" ++
            "f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b",
    ) catch unreachable;
    break :blk prime;
};

pub const Error = modular.Error || error{ UnsupportedPrime, InvalidGenerator, UnsafePublicValue };

fn remainder(bytes: []const u8, modulus: u16) u16 {
    var r: u16 = 0;
    for (bytes) |byte| r = @intCast((@as(u32, r) * 256 + byte) % modulus);
    return r;
}

pub const Parameters = struct {
    prime: [256]u8,
    g: u8,

    pub fn init(prime: []const u8, g: i32) Error!Parameters {
        if (!std.mem.eql(u8, prime, &telegram_prime)) return error.UnsupportedPrime;
        const valid = switch (g) {
            2 => remainder(prime, 8) == 7,
            3 => remainder(prime, 3) == 2,
            4 => true,
            5 => remainder(prime, 5) == 1 or remainder(prime, 5) == 4,
            6 => remainder(prime, 24) == 19 or remainder(prime, 24) == 23,
            7 => remainder(prime, 7) == 3 or remainder(prime, 7) == 5 or remainder(prime, 7) == 6,
            else => false,
        };
        if (!valid) return error.InvalidGenerator;
        return .{ .prime = prime[0..256].*, .g = @intCast(g) };
    }

    /// Enforces 2^1984 < value < prime - 2^1984, stronger than 1 < value < prime - 1.
    pub fn validatePublic(self: *const Parameters, value: []const u8) Error!void {
        _ = try init(&self.prime, self.g);
        if (value.len == 0 or value.len > 256) return error.UnsafePublicValue;
        var padded: [256]u8 = @splat(0);
        @memcpy(padded[256 - value.len ..], value);
        var lower: [256]u8 = @splat(0);
        lower[7] = 1;
        const Int = std.crypto.ff.Uint(2048);
        var upper = try Int.fromBytes(&self.prime, .big);
        _ = upper.subWithOverflow(try Int.fromBytes(&lower, .big));
        var upper_bytes: [256]u8 = undefined;
        try upper.toBytes(&upper_bytes, .big);
        if (std.mem.order(u8, &padded, &lower) != .gt or std.mem.order(u8, &padded, &upper_bytes) != .lt) return error.UnsafePublicValue;
    }

    /// Caller must supply a fresh CSPRNG-generated 256-byte exponent for each attempt,
    /// keep it private, and securely erase it when the handshake finishes or fails.
    pub fn publicValue(self: *const Parameters, secret: *const [256]u8) Error![256]u8 {
        _ = try init(&self.prime, self.g);
        const value = try modular.pow2048(&.{self.g}, secret, &self.prime, false);
        try self.validatePublic(&value);
        return value;
    }

    /// Returns exactly 256 big-endian bytes, retaining leading zeros in the auth key.
    /// Validates the peer value before applying the secret-exponent path in std.crypto.ff.
    pub fn sharedKey(self: *const Parameters, peer: []const u8, secret: *const [256]u8) Error![256]u8 {
        try self.validatePublic(peer);
        return modular.pow2048(peer, secret, &self.prime, false);
    }
};

test "DH validates the published prime, generator residues, and strict public-value boundaries" {
    const params = try Parameters.init(&telegram_prime, 3);
    _ = try Parameters.init(&telegram_prime, 4);
    _ = try Parameters.init(&telegram_prime, 7);
    for ([_]i32{ -1, 0, 1, 2, 5, 6, 8 }) |g| try std.testing.expectError(error.InvalidGenerator, Parameters.init(&telegram_prime, g));
    var bad_prime = telegram_prime;
    bad_prime[255] ^= 2;
    try std.testing.expectError(error.UnsupportedPrime, Parameters.init(&bad_prime, 3));
    try std.testing.expectError(error.UnsupportedPrime, Parameters.init(telegram_prime[1..], 3));
    var lower: [256]u8 = @splat(0);
    lower[7] = 1;
    try std.testing.expectError(error.UnsafePublicValue, params.validatePublic(&lower));
    lower[255] = 1;
    try params.validatePublic(&lower);
    var upper = telegram_prime;
    upper[7] -= 1;
    try std.testing.expectError(error.UnsafePublicValue, params.validatePublic(&upper));
    upper[255] -= 1;
    try params.validatePublic(&upper);
    try std.testing.expectError(error.UnsafePublicValue, params.validatePublic(&.{1}));
    try std.testing.expectError(error.UnsafePublicValue, params.validatePublic(&telegram_prime));
    try std.testing.expectError(error.UnsafePublicValue, params.sharedKey(&.{1}, &@splat(0x55)));
}
