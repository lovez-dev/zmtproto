//! Telegram's client-side SRP-6a login proof (https://core.telegram.org/api/srp).
//! Only the published Telegram group and the current password KDF are supported.

const std = @import("std");
const dh = @import("../crypto/dh.zig");
const full = @import("../api/generated.zig").full;
const Modulus = std.crypto.ff.Modulus(2048);
const Digest = [32]u8;
const Number = [256]u8;

pub const Proof = struct {
    srp_id: i64,
    A: Number,
    M1: Digest,

    /// Erase after encoding inputCheckPasswordSRP, including on failure.
    pub fn clear(self: *Proof) void {
        wipe(self);
    }
};

/// Make a one-use proof for a fresh account.getPassword response. The password
/// is borrowed as UTF-8 bytes; the caller remains responsible for erasing it.
pub fn prove(io: std.Io, challenge: *const full.AccountPassword, password: []const u8) !Proof {
    if (password.len == 0) return error.EmptyPassword;
    const params = try Challenge.init(challenge);
    var a: Number = undefined;
    defer wipe(&a);
    try io.randomSecure(&a);
    return params.compute(password, &a);
}

const Challenge = struct {
    id: i64,
    group: dh.Parameters,
    B: Number,
    salt1: []const u8,
    salt2: []const u8,

    fn init(input: *const full.AccountPassword) !Challenge {
        if (!input.has_password) return error.InvalidSrpChallenge;
        const id = input.srp_id orelse return error.InvalidSrpChallenge;
        if (id == 0) return error.InvalidSrpChallenge;
        const B = input.srp_B orelse return error.InvalidSrpChallenge;
        const algo = input.current_algo orelse return error.InvalidSrpChallenge;
        const kdf = switch (algo) {
            .passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow => |kdf| kdf,
            .passwordKdfAlgoUnknown => return error.UnsupportedPasswordKdf,
        };
        if (kdf.salt1.len == 0 or kdf.salt2.len == 0) return error.InvalidSrpChallenge;
        const group = try dh.Parameters.init(kdf.p, kdf.g);
        try group.validatePublic(B);
        var padded: Number = @splat(0);
        @memcpy(padded[padded.len - B.len ..], B);
        return .{
            .id = id,
            .group = group,
            .B = padded,
            .salt1 = kdf.salt1,
            .salt2 = kdf.salt2,
        };
    }

    fn compute(self: *const Challenge, password: []const u8, a: *const Number) !Proof {
        // Every integer in the transcript is exactly 256 bytes, including g.
        var g: Number = @splat(0);
        g[g.len - 1] = self.group.g;
        const A = try self.group.publicValue(a);
        const u = hash(&.{ &A, &self.B });
        if (std.mem.allEqual(u8, &u, 0)) return error.InvalidSrpChallenge;

        var x = try self.passwordHash(password);
        defer wipe(&x);
        var key = try self.sessionKey(&g, a, &u, &x);
        defer wipe(&key);

        var group_hash = hash(&.{&self.group.prime});
        for (&group_hash, hash(&.{&g})) |*byte, other| byte.* ^= other;
        const M1 = hash(&.{
            &group_hash,
            &hash(&.{self.salt1}),
            &hash(&.{self.salt2}),
            &A,
            &self.B,
            &key,
        });
        return .{ .srp_id = self.id, .A = A, .M1 = M1 };
    }

    fn passwordHash(self: *const Challenge, password: []const u8) !Digest {
        var inner = hash(&.{ self.salt1, password, self.salt1 });
        defer wipe(&inner);
        var ph1 = hash(&.{ self.salt2, &inner, self.salt2 });
        defer wipe(&ph1);
        var stretched: [64]u8 = undefined;
        defer wipe(&stretched);
        try std.crypto.pwhash.pbkdf2(
            &stretched,
            &ph1,
            self.salt1,
            100_000,
            std.crypto.auth.hmac.sha2.HmacSha512,
        );
        return hash(&.{ self.salt2, &stretched, self.salt2 });
    }

    fn sessionKey(
        self: *const Challenge,
        g: *const Number,
        a: *const Number,
        u: *const Digest,
        x: *const Digest,
    ) !Digest {
        const m = try Modulus.fromBytes(&self.group.prime, .big);
        const generator = try Modulus.Fe.fromBytes(m, g, .big);
        const B = try Modulus.Fe.fromBytes(m, &self.B, .big);
        const k = try Modulus.Fe.fromBytes(m, &hash(&.{ &self.group.prime, g }), .big);
        var v = try m.powWithEncodedExponent(generator, x, .big);
        defer wipe(&v);
        var kv = m.mul(k, v);
        defer wipe(&kv);
        var t = m.sub(B, kv);
        defer wipe(&t);

        // Apply the DH bounds to B - k*v too, using field comparisons because
        // the unmasked base depends on the password.
        var lower: Number = @splat(0);
        lower[7] = 1;
        const minimum = try Modulus.Fe.fromBytes(m, &lower, .big);
        const maximum = m.sub(m.zero, minimum);
        const above = t.compare(minimum) == .gt;
        const below = t.compare(maximum) == .lt;
        if (!above or !below) return error.UnsafePublicValue;

        // a + u*x is an integer, not a field element: preserve a possible 2049th bit.
        const Exponent = std.crypto.ff.Uint(2049);
        var sum = try Exponent.fromBytes(a, .big);
        defer wipe(&sum);
        var factor = try Exponent.fromBytes(x, .big);
        defer wipe(&factor);
        if (sum.mulAddWithOverflow(try Exponent.fromBytes(u, .big), factor) != 0) {
            return error.Overflow;
        }
        var exponent: [257]u8 = undefined;
        defer wipe(&exponent);
        try sum.toBytes(&exponent, .big);
        var secret = try m.powWithEncodedExponent(t, &exponent, .big);
        defer wipe(&secret);
        var bytes: Number = undefined;
        defer wipe(&bytes);
        try secret.toBytes(&bytes, .big);
        return hash(&.{&bytes});
    }
};

fn hash(parts: []const []const u8) Digest {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    defer wipe(&h);
    for (parts) |part| h.update(part);
    return h.finalResult();
}

fn wipe(value: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(value));
}

const testing = std.testing;

fn fixture(B: []const u8) full.AccountPassword {
    return .{
        .flags = 4,
        .has_password = true,
        .srp_id = -17,
        .srp_B = B,
        .current_algo = .{
            .passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow = .{
                .salt1 = "synthetic salt 1",
                .salt2 = "synthetic salt 2",
                .g = 3,
                .p = &dh.telegram_prime,
            },
        },
        .new_algo = .{ .passwordKdfAlgoUnknown = .{} },
        .new_secure_algo = .{ .securePasswordKdfAlgoUnknown = .{} },
        .secure_random = "",
    };
}

test "SRP client matches an independent server proof and clears its output" {
    // Python hashlib + integer pow, b = int.from_bytes(bytes(range(256)), 'big').
    // The server computes S = (A * v^u)^b mod p. All-ones a forces a carry in a + u*x.
    var B: Number = undefined;
    _ = try std.fmt.hexToBytes(
        &B,
        "14d26bef999a64c030ce342c0fb831159cc8de5cc73aa5a9f91f3e510953a753" ++
            "bba0ed9e040ec157417a40b0d59293a462cc9adc152a307b7879cfbbb9c834ac" ++
            "f802a21aa3a7b6cd5cfe4c63c5395e77f065793041d646c40f38b7ee4f17c8e6" ++
            "64dbd75208152f2975e3ebb8ffe8cc7cae6e1e32ccdb18a16ac55fcb3570a3ba" ++
            "282ba914c60b617c5d4df4abb28eeb400fa9be815abfd01b9b644e08ed07e825" ++
            "23338d5b25a755f7d0092ccbd7ba81438d6b9feecd2c44ba013c272da9570d0a" ++
            "1b01bf7ec5b5bf4045b292e6820659158b5570f7473eae4fd45d7bdf9a79d696" ++
            "863a008efccc17e166f58f83472174083ba786f093ef48d5ef32aaf7740e2dba",
    );
    var expected_A: Number = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_A,
        "2a1e067731394cbf35176cefbc9f9b631ee5cb66f3bca2b1c85c4bf23b9a7000" ++
            "a97eae2b0d6a0462039cf48e0e22b88fee0443abe66da6d6c1fa61cd9fa8d921" ++
            "725525c1f7385be1cd34c00100af45b289d75eb54ab1241ee7936bda8eed6544" ++
            "b5979a60906df642867b16dd36dcbcb163e1bacdc39277ef72078e99b0e5ddf6" ++
            "7d2ced61f13e87f6bc63334a0b631998bcd8c1a026d4a756b97e1642eb800ea2" ++
            "2a9a113b11488ffc6b985f4b23ed65c44f6d163d37dc45f714f25932acb63a14" ++
            "90f4e7bf2748d7dc22cef3c2266cda6272a335a8b2f44fa9e50fa150638a3db4" ++
            "e70a0a2e5364ce2f3cc4fe7ca513a4a3fd4cd923df51f114db12393064af64ca",
    );
    var expected_M1: Digest = undefined;
    _ = try std.fmt.hexToBytes(
        &expected_M1,
        "9a710ca141a875fca683614f549768442762f1888b4d4018453f1d9ed99b1173",
    );

    var vtable = std.Io.failing.vtable.*;
    vtable.randomSecure = struct {
        fn fill(_: ?*anyopaque, bytes: []u8) std.Io.RandomSecureError!void {
            @memset(bytes, 0xff);
        }
    }.fill;
    const io: std.Io = .{ .userdata = null, .vtable = &vtable };
    var proof = try prove(io, &fixture(&B), "offline test");
    defer proof.clear();
    try testing.expectEqual(@as(i64, -17), proof.srp_id);
    try testing.expectEqualSlices(u8, &expected_A, &proof.A);
    try testing.expectEqualSlices(u8, &expected_M1, &proof.M1);

    proof.clear();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&proof), 0));
}

test "SRP fails closed when secure randomness is unavailable" {
    const input = fixture(&@as(Number, @splat(0x41)));
    try testing.expectError(error.EntropyUnavailable, prove(std.Io.failing, &input, "test"));
}

test "SRP rejects incomplete challenges, empty passwords and unsupported algorithms" {
    const io = testing.io;
    var input = fixture(&@as(Number, @splat(0x41)));
    try testing.expectError(error.EmptyPassword, prove(io, &input, ""));
    input.has_password = false;
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    input.has_password = true;
    input.srp_id = null;
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    input.srp_id = 0;
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    input.srp_id = 17;
    input.srp_B = null;
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    input.srp_B = &@as(Number, @splat(0x41));
    input.current_algo = null;
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    input.current_algo = .{ .passwordKdfAlgoUnknown = .{} };
    try testing.expectError(error.UnsupportedPasswordKdf, prove(io, &input, "test"));
}

test "SRP rejects invalid server values, custom groups and empty salts" {
    const io = testing.io;
    const overlong: [257]u8 = @splat(1);
    for ([_][]const u8{ "", &.{1}, &dh.telegram_prime, &overlong }) |B| {
        try testing.expectError(error.UnsafePublicValue, prove(io, &fixture(B), "test"));
    }

    var input = fixture(&@as(Number, @splat(0x41)));
    const algo = &input.current_algo.?;
    const kdf = &algo.passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow;
    kdf.g = 2;
    try testing.expectError(error.InvalidGenerator, prove(io, &input, "test"));
    kdf.g = 3;
    kdf.p = &@as(Number, @splat(0xff));
    try testing.expectError(error.UnsupportedPrime, prove(io, &input, "test"));
    kdf.p = &dh.telegram_prime;
    kdf.salt1 = "";
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
    kdf.salt1 = "synthetic salt 1";
    kdf.salt2 = "";
    try testing.expectError(error.InvalidSrpChallenge, prove(io, &input, "test"));
}
