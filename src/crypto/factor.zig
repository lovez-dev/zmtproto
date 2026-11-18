const std = @import("std");

pub const Error = error{ InvalidPq, FactorizationFailed };
pub const Factors = struct { p: u64, q: u64 };

fn mulMod(a: u64, b: u64, modulus: u64) u64 {
    return @intCast((@as(u128, a) * b) % modulus);
}

fn addMod(a: u64, b: u64, modulus: u64) u64 {
    return @intCast((@as(u128, a) + b) % modulus);
}

fn powMod(base_value: u64, exponent_value: u64, modulus: u64) u64 {
    var base = base_value % modulus;
    var exponent = exponent_value;
    var result: u64 = 1;
    while (exponent != 0) : (exponent >>= 1) {
        if (exponent & 1 != 0) result = mulMod(result, base, modulus);
        base = mulMod(base, base, modulus);
    }
    return result;
}

fn isPrime(n: u64) bool {
    if (n < 2) return false;
    inline for (.{ 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 }) |p| {
        if (n % p == 0) return n == p;
    }
    var d = n - 1;
    var s: u6 = 0;
    while (d & 1 == 0) : (d >>= 1) s += 1;
    for ([_]u64{ 2, 325, 9375, 28178, 450775, 9780504, 1795265022 }) |a_| {
        const a = a_ % n;
        if (a == 0) continue;
        var x = powMod(a, d, n);
        if (x == 1 or x == n - 1) continue;
        var witness = true;
        var r: u6 = 1;
        while (r < s) : (r += 1) {
            x = mulMod(x, x, n);
            if (x == n - 1) {
                witness = false;
                break;
            }
        }
        if (witness) return false;
    }
    return true;
}

fn gcd(a_: u64, b_: u64) u64 {
    var a = a_;
    var b = b_;
    while (b != 0) {
        const r = a % b;
        a = b;
        b = r;
    }
    return a;
}

fn rho(n: u64) ?u64 {
    if (n % 2 == 0) return 2;
    if (n % 3 == 0) return 3;
    var c: u64 = 1;
    while (c <= 32) : (c += 1) {
        var x: u64 = 2 + c;
        var y = x;
        var divisor: u64 = 1;
        var iterations: usize = 0;
        while (divisor == 1 and iterations < 1_000_000) : (iterations += 1) {
            x = addMod(mulMod(x, x, n), c, n);
            y = addMod(mulMod(y, y, n), c, n);
            y = addMod(mulMod(y, y, n), c, n);
            const delta = if (x > y) x - y else y - x;
            divisor = gcd(delta, n);
        }
        if (divisor > 1 and divisor < n) return divisor;
    }
    return null;
}

/// Factors a canonical unsigned big-endian pq in the bounded unsigned 64-bit range.
/// This is proof-of-work input supplied by the server, not a cryptographic secret.
pub fn factorPq(pq_bytes: []const u8) Error!Factors {
    if (pq_bytes.len == 0 or pq_bytes.len > 8 or (pq_bytes.len > 1 and pq_bytes[0] == 0)) return error.InvalidPq;
    var pq: u64 = 0;
    for (pq_bytes) |byte| pq = (pq << 8) | byte;
    if (pq < 15 or pq & 1 == 0 or isPrime(pq)) return error.InvalidPq;
    const p0 = rho(pq) orelse return error.FactorizationFailed;
    const q0 = pq / p0;
    // With q0 rounded down, p0 * q0 is at most pq and cannot overflow.
    if (p0 * q0 != pq or p0 == q0 or (p0 & 1 == 0) or (q0 & 1 == 0) or !isPrime(p0) or !isPrime(q0)) return error.InvalidPq;
    return if (p0 < q0) .{ .p = p0, .q = q0 } else .{ .p = q0, .q = p0 };
}

test "factorPq factors existing semiprime vectors" {
    const factors = try factorPq(&.{ 0x63, 0x07 });
    try std.testing.expectEqual(@as(u64, 101), factors.p);
    try std.testing.expectEqual(@as(u64, 251), factors.q);
    const larger = try factorPq(&.{ 0x17, 0xed, 0x48, 0x94, 0x1a, 0x08, 0xf9, 0x81 });
    try std.testing.expectEqual(@as(u64, 1229739323), larger.p);
    try std.testing.expectEqual(@as(u64, 1402015859), larger.q);
    const largest = try factorPq(&.{ 0x7f, 0xff, 0xff, 0xfc, 0x80, 0, 0, 5 });
    try std.testing.expectEqual(@as(u64, 2147483647), largest.p);
    try std.testing.expectEqual(@as(u64, 4294967291), largest.q);
}

test "factorPq factors semiprimes above the signed 64-bit range" {
    // Both pairs were verified by trial division and encoded independently.
    const above_signed_max = try factorPq(&.{ 0xa6, 0x88, 0x90, 0x82, 0x6e, 0x56, 0x8a, 0x85 });
    try std.testing.expectEqual(@as(u64, 3000000019), above_signed_max.p);
    try std.testing.expectEqual(@as(u64, 4000000007), above_signed_max.q);

    const near_unsigned_max = try factorPq(&.{ 0xff, 0xff, 0xff, 0xea, 0, 0, 0, 0x55 });
    try std.testing.expectEqual(@as(u64, 4294967279), near_unsigned_max.p);
    try std.testing.expectEqual(@as(u64, 4294967291), near_unsigned_max.q);
}

test "factorPq rejects malformed and unsupported pq values" {
    try std.testing.expectError(error.InvalidPq, factorPq(&.{}));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{0}));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 0, 15 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 1, 0, 0, 0, 0, 0, 0, 0, 15 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 2, 2 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{25}));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{97}));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 0x0f, 0x88, 0xe1 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 3, 3, 3 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc5 }));
    try std.testing.expectError(error.InvalidPq, factorPq(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }));
}
