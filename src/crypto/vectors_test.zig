//! Independent reference values computed using Python hashlib, pow, and
//! cryptography's AES-ECB primitive, following the official Telegram formulas.
//! Test data is synthetic and contains no Telegram keys or credentials.

const std = @import("std");
const testing = std.testing;
const hex = @import("test_support.zig").hex;
const hash = @import("hash.zig");
const ige = @import("ige.zig");
const kdf = @import("kdf.zig");
const rsa = @import("rsa.zig");
const dh = @import("dh.zig");

fn sequence(comptime length: usize, start: u8) [length]u8 {
    var bytes: [length]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = start +% @as(u8, @truncate(i));
    return bytes;
}

test "independent AES-256 IGE three-block vector with nonzero IV" {
    const key = sequence(32, 0);
    const iv = sequence(32, 32);
    const plaintext = sequence(48, 0);
    const ciphertext = hex("42e66e1a756cccf5b27acc47523ad074ee39bf54e3db37bbdf415df6b400fca977f708327c9e9341cc3dc8efd31e7646");
    var output: [48]u8 = undefined;
    try ige.encrypt(&output, &plaintext, key, iv);
    try testing.expectEqualSlices(u8, &ciphertext, &output);
    try ige.decrypt(&output, &output, key, iv);
    try testing.expectEqualSlices(u8, &plaintext, &output);
    try ige.encrypt(&output, &output, key, iv);
    try testing.expectEqualSlices(u8, &ciphertext, &output);
    try ige.decrypt(&output, &ciphertext, key, iv);
    try testing.expectEqualSlices(u8, &plaintext, &output);
}

test "independent handshake KDF, key identifiers, salt, and result discriminators" {
    const new_nonce = sequence(32, 0);
    const server_nonce = sequence(16, 0);
    var material = kdf.handshake(new_nonce, server_nonce);
    defer material.clear();
    try testing.expectEqualSlices(u8, &hex("0758f1533b615d24f6e8a94a6fcbee0a55eaab2217d7295ca9213d1a2d7d16a6"), &material.key);
    try testing.expectEqualSlices(u8, &hex("5a84108e9805656ce864070e166e6218f6783e8511471a5ab7802cf200010203"), &material.iv);
    const auth_key = sequence(256, 0);
    const aux = kdf.authKeyAuxHash(&auth_key);
    try testing.expectEqualSlices(u8, &hex("4916d6bdb7f78e68"), &aux);
    try testing.expectEqual(@as(u64, 0xc8df57a46e58d132), kdf.authKeyId(&auth_key));
    try testing.expectEqual(@as(u64, 0x2020202020202020), kdf.initialSalt(new_nonce, sequence(16, 32)));
    try testing.expectEqualSlices(u8, &hex("c2ced2b33e593a55d27f4a5dabee7c67"), &kdf.newNonceHash(new_nonce, .ok, aux));
    try testing.expectEqualSlices(u8, &hex("f4318e85bd2ff3be84d9fefce3dce39f"), &kdf.newNonceHash(new_nonce, .retry, aux));
    try testing.expectEqualSlices(u8, &hex("4bf9d7b37db413ee431d28517631cb3d"), &kdf.newNonceHash(new_nonce, .fail, aux));
    material.clear();
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &material.key);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &material.iv);
}

test "independent MTProto 2.0 directional message-key and AES KDF vectors" {
    const auth_key = sequence(256, 0);
    const plaintext = sequence(64, 0);
    const vectors = [_]struct { direction: kdf.Direction, msg_key: [16]u8, key: [32]u8, iv: [32]u8 }{
        .{
            .direction = .client_to_server,
            .msg_key = hex("e49f11289d422637af5d2db54562ad19"),
            .key = hex("ea1bc16c17490296e4537b3c16cbdd1a172da62a85db4aae2eb67765cebe7971"),
            .iv = hex("fcf7aeb7894a72991892bd151030e8f891b12b774fc97d57d3d0a5b7999d9bf5"),
        },
        .{
            .direction = .server_to_client,
            .msg_key = hex("aea64dd261353032696868c799753ba6"),
            .key = hex("09cb94814399491d0120abc4ae502a9c99a5181dd17993a7fc7ea742893a55f8"),
            .iv = hex("a314adfc19e4b9f87a95f1c2fa668b4312697eeb32d950f37593da7f08317e2b"),
        },
    };
    for (vectors) |v| {
        const msg_key = kdf.messageKey(&auth_key, &plaintext, v.direction);
        try testing.expectEqualSlices(u8, &v.msg_key, &msg_key);
        var material = kdf.message(&auth_key, msg_key, v.direction);
        defer material.clear();
        try testing.expectEqualSlices(u8, &v.key, &material.key);
        try testing.expectEqualSlices(u8, &v.iv, &material.iv);
        var changed = plaintext;
        changed[63] ^= 1;
        try testing.expect(!std.mem.eql(u8, &msg_key, &kdf.messageKey(&auth_key, &changed, v.direction)));
    }
}

// Synthetic 2048-bit RSA public modulus. Its private key was never saved.
const rsa_key: rsa.PublicKey = .{
    .modulus = hex(
        "ac0ca68e708cc0e7c1381c2ca19d312febb6e0d04b674c6286554e52f387299d" ++
            "29f6b0c239175ec5d8464f2451fcf608333530d00d103e7f5cc93b9a126665b1" ++
            "7820272bb6039ba6ab3f9c99417facc1b4244b93544fe4c92dec55b293b5f5f9" ++
            "1ba39ed1a42dc4b70cab4a4067e30e1cd4838646e017966a4d93c235f7aff712a" ++
            "eb8d6d46962259701d90173ad0216912c3aab5a3373bd4450c9a4845d69a96e1" ++
            "6c54906de1c0d5652f99cf5519334649b513878f619016b4cd381286f50ca4486" ++
            "3b6b3a93cdedac87d8851e3f6946b070e8fdd2d6d6bda1def0d2aeeeb43642d" ++
            "e4d3c0cabdc5b0a99dbb33a66bbc0f367d59eaae990c64a2a96c580045ba6ef",
    ),
};

test "independent RSA_PAD block, TL fingerprint, RSA output, and key-retry vectors" {
    const padded = sequence(192, 0);
    const block = try rsa.padAttempt(&padded, 144, @splat(0), &rsa_key);
    try testing.expectEqualSlices(u8, &hex("cb77a9ee9df05104efe80e196d46523ae5f9240bc86c6449e7dbcc0a31df7ad3"), &hash.sha256(&.{&block}));
    try testing.expectEqual(@as(u64, 0x2bd605cc76f938a9), try rsa_key.fingerprint());
    const expected_ciphertext = hex(
        "7ec57b2f788581d3b094635f64faab17f42327f81e20da65cb5d80efaabcd1174" ++
            "5303c05489691b34f587c2d274c9d25a4594bbd1f82e0582c88184b61e336ff7" ++
            "54788c54dd1d68fd5f84b9faada74dfb6c2bed74a630802f86227900f5b9ada8" ++
            "75d2ee25660d4ce6811cba491e1be13730e9920e841ed591be93aa13d3b20f6b" ++
            "a3d2c5b6712f206dc4d8c1c2339551a045bde56762adb65e55e96c28d2a8a70" ++
            "9dc7d7bd4ab97e230fbc264b934f45e43c65078f39a92fbc984a9198717267f8" ++
            "6275337d77f8e8bc651bae9d97b475e5116d81d197aefe5b610456e8102a70c3" ++
            "9b27bdeb133db6224bb5b1d2295a23a5fc67d61fec460248bfb710ee55e05160",
    );
    const ciphertext = try rsa.encryptAttempt(padded[0..144], padded[144..], @splat(0), &rsa_key);
    try testing.expectEqualSlices(u8, &expected_ciphertext, &ciphertext);
    try testing.expectError(error.RetryWithNewKey, rsa.encryptAttempt(padded[0..144], padded[144..], @splat(1), &rsa_key));
    try testing.expectError(error.DataTooLong, rsa.padAttempt(&padded, 145, @splat(0), &rsa_key));
    try testing.expectError(error.InvalidLength, rsa.encryptAttempt(padded[0..144], padded[145..], @splat(0), &rsa_key));
    try testing.expectError(error.NonCanonical, rsa_key.encryptBlock(&rsa_key.modulus));
    var bad = rsa_key;
    bad.exponent = 2;
    try testing.expectError(error.InvalidPublicKey, bad.fingerprint());
    bad = rsa_key;
    bad.modulus[0] &= 0x7f;
    try testing.expectError(error.InvalidPublicKey, bad.fingerprint());
    bad = rsa_key;
    bad.modulus[255] &= 0xfe;
    try testing.expectError(error.InvalidPublicKey, bad.encryptBlock(&block));
}

test "independent 2048-bit DH values and shared-key vector" {
    const params = try dh.Parameters.init(&dh.telegram_prime, 3);
    const alice_secret = sequence(256, 0);
    var bob_secret = sequence(256, 0);
    std.mem.reverse(u8, &bob_secret);
    const alice_public = try params.publicValue(&alice_secret);
    const bob_public = try params.publicValue(&bob_secret);
    try testing.expectEqualSlices(u8, &hex("5a6121b88303c209ca550110abaf7a46068b0347e4b7904c3c3b9ea55e8de9cb"), &hash.sha256(&.{&alice_public}));
    try testing.expectEqualSlices(u8, &hex("2d916992956ef07ff6af1766f0e53a65835f851dd8e22f67c26cd3e8842d41a3"), &hash.sha256(&.{&bob_public}));
    var alice_key = try params.sharedKey(&bob_public, &alice_secret);
    defer std.crypto.secureZero(u8, &alice_key);
    var bob_key = try params.sharedKey(&alice_public, &bob_secret);
    defer std.crypto.secureZero(u8, &bob_key);
    try testing.expectEqualSlices(u8, &hex("5c206cafad40c402f84cdcd98598cef48bfd0e824bbfa71f47fc75d0a093abf7"), &hash.sha256(&.{&alice_key}));
    try testing.expectEqualSlices(u8, &alice_key, &bob_key);
    try testing.expectError(error.NullExponent, params.publicValue(&@splat(0)));
    var one: [256]u8 = @splat(0);
    one[255] = 1;
    try testing.expectError(error.UnsafePublicValue, params.publicValue(&one));
}
