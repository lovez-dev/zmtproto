const std = @import("std");
const testing = std.testing;
const tl = @import("tl.zig");
const handshake = @import("handshake.zig");
const crypto = @import("../crypto/root.zig");
const fixture = @import("rsa_fixture_test.zig");
const rsa_key: crypto.rsa.PublicKey = .{ .modulus = fixture.modulus };

const server_nonce: u128 = 0x102030405060708090a0b0c0d0e0f001;
const server_time: i32 = 1_700_000_000;
const server_secret: [256]u8 = @splat(0x42);

fn exchangePq(client: *handshake.Handshake) ![32]u8 {
    return exchangePqMode(client, null);
}

fn exchangePqMode(client: *handshake.Handshake, expires_in: ?u32) ![32]u8 {
    const first = if (expires_in) |seconds|
        try client.startTemporary(testing.io, 2, seconds)
    else
        try client.start(testing.io, 2);
    const request = (try tl.decode(first.bytes(), &.{}, .{})).req_pq_multi;
    const fingerprint = try rsa_key.fingerprint();
    var body: [64]u8 = undefined;
    const response = try tl.encode(.{ .res_pq = .{
        .nonce = request.nonce,
        .server_nonce = server_nonce,
        .pq = &.{15},
        .server_public_key_fingerprints = &.{ fingerprint ^ 1, fingerprint },
    } }, &body);
    const step = try client.receive(std.testing.io, response, &.{rsa_key});
    const dh = (try tl.decode(step.send.bytes(), &.{}, .{})).req_dh_params;
    try testing.expectEqual(request.nonce, dh.nonce);
    try testing.expectEqual(server_nonce, dh.server_nonce);
    try testing.expectEqualSlices(u8, &.{3}, dh.p);
    try testing.expectEqualSlices(u8, &.{5}, dh.q);
    try testing.expectEqual(fingerprint, dh.public_key_fingerprint);
    try testing.expectEqual(@as(usize, 256), dh.encrypted_data.len);

    const block = try crypto.modular.pow2048(dh.encrypted_data, &fixture.exponent, &fixture.modulus, false);
    const encrypted = block[32..];
    const mask = crypto.hash.sha256(&.{encrypted});
    var temp_key: [32]u8 = undefined;
    for (&temp_key, block[0..32], mask) |*byte, masked, h| byte.* = masked ^ h;
    var plain: [224]u8 = undefined;
    try crypto.ige.decrypt(&plain, encrypted, temp_key, @splat(0));
    const padded = plain[0..192];
    std.mem.reverse(u8, padded);
    try testing.expectEqualSlices(u8, &crypto.hash.sha256(&.{ &temp_key, padded }), plain[192..]);
    const parsed = try tl.decodePrefix(padded, &.{}, .{ .bytes = 8 });
    try testing.expect(parsed.consumed <= 144);
    const nonce = if (expires_in) |seconds| blk: {
        const inner = parsed.object.pq_inner_data_temp_dc;
        try testing.expectEqual(@as(i32, @intCast(seconds)), inner.expires_in);
        // Independent little-endian wire reference; no production TL encoder.
        var expected: [88]u8 = @splat(0);
        expected[0..16].* = .{ 0x88, 0xdf, 0xfd, 0x56, 1, 15, 0, 0, 1, 3, 0, 0, 1, 5, 0, 0 };
        std.mem.writeInt(u128, expected[16..32], request.nonce, .little);
        std.mem.writeInt(u128, expected[32..48], server_nonce, .little);
        std.mem.writeInt(u256, expected[48..80], inner.new_nonce, .little);
        std.mem.writeInt(i32, expected[80..84], 2, .little);
        std.mem.writeInt(u32, expected[84..88], seconds, .little);
        try testing.expectEqualSlices(u8, &expected, padded[0..parsed.consumed]);
        break :blk inner.new_nonce;
    } else blk: {
        const inner = parsed.object.pq_inner_data_dc;
        try testing.expectEqual(request.nonce, inner.nonce);
        try testing.expectEqual(server_nonce, inner.server_nonce);
        try testing.expectEqualSlices(u8, &.{15}, inner.pq);
        try testing.expectEqualSlices(u8, dh.p, inner.p);
        try testing.expectEqualSlices(u8, dh.q, inner.q);
        try testing.expectEqual(@as(i32, 2), inner.dc);
        break :blk inner.new_nonce;
    };
    var new_nonce: [32]u8 = undefined;
    std.mem.writeInt(u256, &new_nonce, nonce, .little);
    return new_nonce;
}

test "temporary DH handshake emits the exact temp DC layout and agrees with the peer" {
    var client: handshake.Handshake = .{};
    defer client.clear();
    const new_nonce = try exchangePqMode(&client, 600);
    const request = try serverAnswer(&client, new_nonce, .valid);
    var peer_key = try derivePeerKey(&client, new_nonce, &request.send, 0);
    defer std.crypto.secureZero(u8, &peer_key);
    var completed = try finish(&client, new_nonce, &peer_key, .ok, false);
    defer completed.authorized.clear();
    try testing.expectEqualSlices(u8, &peer_key, &completed.authorized.bytes);
    try testing.expectEqual(server_time, completed.authorized.server_time);
    try testing.expectEqual(@as(i32, 2), completed.authorized.dc);
    try testing.expectEqual(@as(?i32, null), client.expires_in);
    try expectCleared(&client);
}

test "temporary handshake validates expiry and preserves active attempts" {
    var client: handshake.Handshake = .{};
    defer client.clear();
    try testing.expectError(error.InvalidExpiry, client.startTemporary(testing.io, 2, 0));
    try testing.expectError(error.InvalidExpiry, client.startTemporary(testing.io, 2, 0x80000000));
    try testing.expectError(error.InvalidDc, client.startTemporary(testing.io, 0, 600));
    try testing.expectError(error.EntropyUnavailable, client.startTemporary(std.Io.failing, 2, 600));
    try expectCleared(&client);
    _ = try client.startTemporary(testing.io, -10002, 600);
    try testing.expectError(error.InvalidState, client.startTemporary(testing.io, 2, 600));
    try testing.expectEqual(@as(i32, -10002), client.dc);
    try testing.expectEqual(@as(?i32, 600), client.expires_in);
}

fn serverMaterial(new_nonce: [32]u8) crypto.kdf.KeyIv {
    var nonce_bytes: [16]u8 = undefined;
    std.mem.writeInt(u128, &nonce_bytes, server_nonce, .little);
    return crypto.kdf.handshake(new_nonce, nonce_bytes);
}

const ServerAnswer = enum { valid, wrong_hash, wrong_inner_nonce, extra_padding, unsafe_public_value };

fn serverAnswer(client: *handshake.Handshake, new_nonce: [32]u8, kind: ServerAnswer) !handshake.Step {
    const parameters = try crypto.dh.Parameters.init(&crypto.dh.telegram_prime, 3);
    const public = try parameters.publicValue(&server_secret);
    var plain: [640]u8 = @splat(0x6f);
    const data = try tl.encode(.{ .server_dh_inner_data = .{
        .nonce = if (kind == .wrong_inner_nonce) client.nonce ^ 1 else client.nonce,
        .server_nonce = server_nonce,
        .g = 3,
        .dh_prime = &crypto.dh.telegram_prime,
        .g_a = if (kind == .unsafe_public_value) &.{1} else &public,
        .server_time = server_time,
    } }, plain[20..]);
    plain[0..20].* = crypto.hash.sha1(&.{data});
    if (kind == .wrong_hash) plain[0] ^= 1;
    const length = std.mem.alignForward(usize, 20 + data.len, 16) + @as(usize, if (kind == .extra_padding) 16 else 0);
    var material = serverMaterial(new_nonce);
    defer material.clear();
    var ciphertext: [640]u8 = undefined;
    try crypto.ige.encrypt(ciphertext[0..length], plain[0..length], material.key, material.iv);
    var body: [680]u8 = undefined;
    const response = try tl.encode(.{ .server_dh_params_ok = .{
        .nonce = client.nonce,
        .server_nonce = server_nonce,
        .encrypted_answer = ciphertext[0..length],
    } }, &body);
    return client.receive(std.testing.io, response, &.{});
}

fn derivePeerKey(client: *const handshake.Handshake, new_nonce: [32]u8, packet: *const handshake.Packet, retry_id: u64) ![256]u8 {
    const outer = (try tl.decode(packet.bytes(), &.{}, .{})).set_client_dh_params;
    try testing.expectEqual(client.nonce, outer.nonce);
    try testing.expectEqual(server_nonce, outer.server_nonce);
    var plain: [384]u8 = undefined;
    const decrypted = plain[0..outer.encrypted_data.len];
    var material = serverMaterial(new_nonce);
    defer material.clear();
    try crypto.ige.decrypt(decrypted, outer.encrypted_data, material.key, material.iv);
    const parsed = try tl.decodePrefix(decrypted[20..], &.{}, .{});
    try testing.expect(decrypted.len - 20 - parsed.consumed < 16);
    try testing.expectEqualSlices(u8, &crypto.hash.sha1(&.{decrypted[20..][0..parsed.consumed]}), decrypted[0..20]);
    const inner = parsed.object.client_dh_inner_data;
    try testing.expectEqual(retry_id, inner.retry_id);
    try testing.expectEqual(client.nonce, inner.nonce);
    try testing.expectEqual(server_nonce, inner.server_nonce);
    const parameters = try crypto.dh.Parameters.init(&crypto.dh.telegram_prime, 3);
    return parameters.sharedKey(inner.g_b, &server_secret);
}

fn finish(client: *handshake.Handshake, new_nonce: [32]u8, peer_key: *const [256]u8, result: crypto.kdf.DhResult, corrupt_hash: bool) !handshake.Step {
    const hash = crypto.kdf.newNonceHash(new_nonce, result, crypto.kdf.authKeyAuxHash(peer_key));
    const wire_hash = std.mem.readInt(u128, &hash, .little) ^ @as(u128, @intFromBool(corrupt_hash));
    const reply: tl.Object = switch (result) {
        .ok => .{ .dh_gen_ok = .{ .nonce = client.nonce, .server_nonce = server_nonce, .new_nonce_hash1 = wire_hash } },
        .retry => .{ .dh_gen_retry = .{ .nonce = client.nonce, .server_nonce = server_nonce, .new_nonce_hash2 = wire_hash } },
        .fail => .{ .dh_gen_fail = .{ .nonce = client.nonce, .server_nonce = server_nonce, .new_nonce_hash3 = wire_hash } },
    };
    var body: [52]u8 = undefined;
    return client.receive(std.testing.io, try tl.encode(reply, &body), &.{});
}

fn expectCleared(client: *const handshake.Handshake) !void {
    try testing.expect(client.phase == .idle);
    try testing.expectEqualSlices(u8, &@as([256]u8, @splat(0)), &client.candidate);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &client.new_nonce);
}

test "handshake entropy failures clear the attempt" {
    var client: handshake.Handshake = .{ .candidate = @splat(0x55), .new_nonce = @splat(0x66) };
    defer client.clear();
    try testing.expectError(error.EntropyUnavailable, client.start(std.Io.failing, 2));
    try expectCleared(&client);

    _ = try client.start(testing.io, 2);
    const fingerprint = try rsa_key.fingerprint();
    var body: [64]u8 = undefined;
    const response = try tl.encode(.{ .res_pq = .{
        .nonce = client.nonce,
        .server_nonce = server_nonce,
        .pq = &.{15},
        .server_public_key_fingerprints = &.{fingerprint},
    } }, &body);
    try testing.expectError(error.EntropyUnavailable, client.receive(std.Io.failing, response, &.{rsa_key}));
    try expectCleared(&client);
}

test "local MTProto DH exchange handles retry and returns the agreed permanent key" {
    var client: handshake.Handshake = .{};
    defer client.clear();
    const new_nonce = try exchangePq(&client);
    const first = try serverAnswer(&client, new_nonce, .valid);
    var first_key = try derivePeerKey(&client, new_nonce, &first.send, 0);
    defer std.crypto.secureZero(u8, &first_key);
    const retry = try finish(&client, new_nonce, &first_key, .retry, false);
    const aux = crypto.kdf.authKeyAuxHash(&first_key);
    var final_key = try derivePeerKey(&client, new_nonce, &retry.send, std.mem.readInt(u64, &aux, .little));
    defer std.crypto.secureZero(u8, &final_key);
    var nonce_bytes: [16]u8 = undefined;
    std.mem.writeInt(u128, &nonce_bytes, server_nonce, .little);
    const salt = crypto.kdf.initialSalt(new_nonce, nonce_bytes);
    var completed = try finish(&client, new_nonce, &final_key, .ok, false);
    defer completed.authorized.clear();
    try testing.expectEqualSlices(u8, &final_key, &completed.authorized.bytes);
    try testing.expectEqual(crypto.kdf.authKeyId(&final_key), completed.authorized.id);
    try testing.expectEqual(salt, completed.authorized.server_salt);
    try testing.expectEqual(@as(i32, 2), completed.authorized.dc);
    try testing.expectEqual(server_time, completed.authorized.server_time);
    try expectCleared(&client);
}

test "handshake rejects untrusted keys and out-of-order objects" {
    var client: handshake.Handshake = .{};
    defer client.clear();
    const nonce = (try tl.decode((try client.start(std.testing.io, 2)).bytes(), &.{}, .{})).req_pq_multi.nonce;
    var body: [64]u8 = undefined;
    const pq = try tl.encode(.{ .res_pq = .{ .nonce = nonce, .server_nonce = server_nonce, .pq = &.{15}, .server_public_key_fingerprints = &.{0} } }, &body);
    try testing.expectError(error.UntrustedServerKey, client.receive(std.testing.io, pq, &.{rsa_key}));
    try expectCleared(&client);
    _ = try client.start(std.testing.io, 2);
    const wrong = try tl.encode(.{ .dh_gen_fail = .{ .nonce = nonce, .server_nonce = server_nonce, .new_nonce_hash3 = 0 } }, &body);
    try testing.expectError(error.UnexpectedConstructor, client.receive(std.testing.io, wrong, &.{rsa_key}));
    try expectCleared(&client);
}

test "handshake clears secrets after malformed or unsafe DH replies" {
    const cases = .{
        .{ .wrong_hash, error.InvalidServerDhAnswer },
        .{ .wrong_inner_nonce, error.NonceMismatch },
        .{ .extra_padding, error.InvalidServerDhAnswer },
        .{ .unsafe_public_value, error.UnsafePublicValue },
    };
    inline for (cases) |case| {
        var client: handshake.Handshake = .{};
        defer client.clear();
        const new_nonce = try exchangePq(&client);
        try testing.expectError(case[1], serverAnswer(&client, new_nonce, case[0]));
        try expectCleared(&client);
    }
}

test "handshake verifies result hashes and rejects authenticated failure" {
    for ([_]bool{ true, false }) |corrupt_hash| {
        var client: handshake.Handshake = .{};
        defer client.clear();
        const new_nonce = try exchangePq(&client);
        const request = try serverAnswer(&client, new_nonce, .valid);
        var peer_key = try derivePeerKey(&client, new_nonce, &request.send, 0);
        defer std.crypto.secureZero(u8, &peer_key);
        if (corrupt_hash) {
            try testing.expectError(error.InvalidDhResultHash, finish(&client, new_nonce, &peer_key, .ok, true));
        } else {
            try testing.expectError(error.ServerRejectedDh, finish(&client, new_nonce, &peer_key, .fail, false));
        }
        try expectCleared(&client);
    }
}
