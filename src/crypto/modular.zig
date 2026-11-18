const std = @import("std");

pub const Error = std.crypto.ff.Error || error{InvalidLength};

/// Fixed-capacity 2048-bit modular arithmetic backed by std.crypto.ff.
/// Values use unsigned big-endian bytes. Public exponents may use the faster public path;
/// never pass a secret DH exponent to that path. No claim of side-channel immunity is made.
pub fn pow2048(base: []const u8, exponent: []const u8, modulus: *const [256]u8, comptime public_exponent: bool) Error![256]u8 {
    if (base.len == 0 or base.len > 256 or exponent.len == 0 or exponent.len > 256) return error.InvalidLength;
    const Modulus = std.crypto.ff.Modulus(2048);
    const m = try Modulus.fromBytes(modulus, .big);
    const b = try Modulus.Fe.fromBytes(m, base, .big);
    const result = if (public_exponent)
        try m.powWithEncodedPublicExponent(b, exponent, .big)
    else
        try m.powWithEncodedExponent(b, exponent, .big);
    var output: [256]u8 = undefined;
    try result.toBytes(&output, .big);
    return output;
}

test "modular exponentiation uses big-endian unsigned values and both exponent paths" {
    var modulus: [256]u8 = @splat(0);
    std.mem.writeInt(u16, modulus[254..256], 497, .big);
    const public = try pow2048(&.{4}, &.{13}, &modulus, true);
    const secret = try pow2048(&.{4}, &.{13}, &modulus, false);
    try std.testing.expectEqual(@as(u16, 445), std.mem.readInt(u16, public[254..256], .big));
    try std.testing.expectEqualSlices(u8, &public, &secret);
    try std.testing.expectError(error.NullExponent, pow2048(&.{4}, &.{0}, &modulus, false));
    try std.testing.expectError(error.NonCanonical, pow2048(&.{ 1, 0xf1 }, &.{1}, &modulus, true));
    modulus[255] = 0xf0;
    try std.testing.expectError(error.EvenModulus, pow2048(&.{4}, &.{13}, &modulus, true));
}
