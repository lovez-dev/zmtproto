const std = @import("std");
const testing = std.testing;
const encrypted = @import("encrypted.zig");
const crypto = @import("../crypto/root.zig");

const auth_key = blk: {
    var key: [256]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @truncate(i);
    break :blk key;
};
const body = blk: {
    var bytes: [64]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i);
    break :blk bytes;
};
const server_time: u32 = 0x6553f100;
const zero_fraction_id = @as(u64, server_time) << 32;
const input_header: encrypted.Header = .{
    .server_salt = 0x1122334455667788,
    .session_id = 0x8877665544332211,
    .message_id = .{ .value = zero_fraction_id | 4 },
    .sequence_no = 1,
};
const expected_packet_hash = [_]u8{
    0xb0, 0xda, 0x7f, 0x5b, 0x2a, 0x77, 0x59, 0x2c, 0x5d, 0xb7, 0xbf, 0xbd, 0x28, 0x0c, 0xc1, 0x64,
    0xe8, 0x28, 0xf5, 0xc7, 0xb1, 0x4f, 0xec, 0xd2, 0xee, 0x98, 0xf7, 0x89, 0x85, 0x6a, 0x10, 0x82,
};

fn deterministicPadding(comptime length: usize) [length]u8 {
    var bytes: [length]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i + 64);
    return bytes;
}

// Build authenticated test packets independently of encode's validation.
fn authenticateClientPlaintext(plaintext: []const u8, id: u64, packet: []u8) !void {
    const msg_key = crypto.kdf.messageKey(&auth_key, plaintext, .client_to_server);
    var material = crypto.kdf.message(&auth_key, msg_key, .client_to_server);
    defer material.clear();
    std.mem.writeInt(u64, packet[0..8], id, .little);
    packet[8..24].* = msg_key;
    try crypto.ige.encrypt(packet[24..], plaintext, material.key, material.iv);
}

fn expectDecodeErrorAndWipe(expected: encrypted.Error, packet: []const u8, id: u64, storage: []u8, validation: encrypted.Validation) !void {
    @memset(storage, 0xa5);
    try testing.expectError(expected, encrypted.decode(packet, &auth_key, id, storage, validation));
    const plaintext_len = packet.len - 24;
    try testing.expect(std.mem.allEqual(u8, storage[0..plaintext_len], 0));
    try testing.expect(std.mem.allEqual(u8, storage[plaintext_len..], 0xa5));
}

test "in-place body uses the independent wire vector without relaxing disjoint encoding" {
    const id = crypto.kdf.authKeyId(&auth_key);
    const padding = deterministicPadding(16);
    var packet: [136]u8 = undefined;
    const staged = packet[encrypted.body_offset..][0..body.len];
    @memcpy(staged, &body);
    try testing.expectError(error.OverlappingBuffers, encrypted.encode(.{ .auth_key_id = id, .header = input_header, .body = staged }, &auth_key, .client_to_server, &padding, &packet));
    try testing.expectError(error.OverlappingBuffers, encrypted.encodeInPlace(id, input_header, body.len, &auth_key, .client_to_server, packet[0..16], &packet));
    try testing.expectError(error.NoSpace, encrypted.encodeInPlace(id, input_header, body.len, &auth_key, .client_to_server, &padding, packet[0..135]));
    try testing.expectError(error.NoSpace, encrypted.encodeInPlace(id, input_header, body.len, &auth_key, .client_to_server, &padding, packet[0..48]));
    try testing.expectEqualSlices(u8, &body, staged);
    const encoded = try encrypted.encodeInPlace(id, input_header, body.len, &auth_key, .client_to_server, &padding, &packet);
    try testing.expectEqualSlices(u8, &expected_packet_hash, &crypto.hash.sha256(&.{encoded}));
}

test "MTProto 2.0 encrypted envelope matches independent wire vector" {
    const id = crypto.kdf.authKeyId(&auth_key);
    try testing.expectEqual(@as(u64, 0xc8df57a46e58d132), id);
    var output: [256]u8 = undefined;
    const encoded = try encrypted.encode(.{ .auth_key_id = id, .header = input_header, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output);
    try testing.expectEqual(@as(usize, 136), encoded.len);
    try testing.expectEqualSlices(u8, &expected_packet_hash, &crypto.hash.sha256(&.{encoded}));

    var decoded_storage: [224]u8 = undefined;
    const decoded = try encrypted.decode(encoded, &auth_key, id, &decoded_storage, .{
        .expected_salt = input_header.server_salt,
        .expected_session = input_header.session_id,
        .server_time = server_time,
        .direction = .client_to_server,
    });
    try testing.expectEqual(id, decoded.auth_key_id);
    try testing.expectEqual(input_header.session_id, decoded.header.session_id);
    try testing.expectEqual(input_header.message_id.value, decoded.header.message_id.value);
    try testing.expectEqual(input_header.sequence_no, decoded.header.sequence_no);
    try testing.expectEqualSlices(u8, &body, decoded.body);
}

test "encrypted server messages accept a low word of one" {
    const id = crypto.kdf.authKeyId(&auth_key);
    var output: [256]u8 = undefined;
    const server_header = encrypted.Header{
        .server_salt = input_header.server_salt,
        .session_id = input_header.session_id,
        .message_id = .{ .value = zero_fraction_id | 1 },
        .sequence_no = 0,
    };
    const packet = try encrypted.encode(.{ .auth_key_id = id, .header = server_header, .body = &body }, &auth_key, .server_to_client, &deterministicPadding(16), &output);
    var plain: [224]u8 = undefined;
    const parsed = try encrypted.decode(packet, &auth_key, id, &plain, .{
        .expected_salt = server_header.server_salt,
        .expected_session = server_header.session_id,
        .server_time = server_time,
        .direction = .server_to_client,
    });
    try testing.expectEqual(server_header.message_id.value, parsed.header.message_id.value);
    try testing.expectEqualSlices(u8, &body, parsed.body);
}

test "encrypted envelope validates inputs, padding, direction, and tampering" {
    const id = crypto.kdf.authKeyId(&auth_key);
    var output: [256]u8 = undefined;
    const short_padding: [15]u8 = @splat(0);
    try testing.expectError(error.InvalidPadding, encrypted.encode(.{ .auth_key_id = id, .header = input_header, .body = &body }, &auth_key, .client_to_server, &short_padding, &output));
    try testing.expectError(error.InvalidMessageId, encrypted.encode(.{ .auth_key_id = id, .header = .{ .server_salt = 1, .session_id = 2, .message_id = .{ .value = input_header.message_id.value | 1 }, .sequence_no = 1 }, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output));
    var zero_fraction_header = input_header;
    zero_fraction_header.message_id = .{ .value = zero_fraction_id };
    try testing.expectError(error.InvalidMessageId, encrypted.encode(.{ .auth_key_id = id, .header = zero_fraction_header, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output));
    try testing.expectError(error.InvalidSession, encrypted.encode(.{ .auth_key_id = id, .header = .{ .server_salt = 1, .session_id = 0, .message_id = input_header.message_id, .sequence_no = 1 }, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output));

    const packet = try encrypted.encode(.{ .auth_key_id = id, .header = input_header, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output);
    var decoded_storage: [224]u8 = undefined;
    var tampered = output;
    tampered[24 + 32 + body.len] ^= 1;
    try expectDecodeErrorAndWipe(error.InvalidMessageKey, tampered[0..packet.len], id, &decoded_storage, .{ .server_time = server_time, .direction = .client_to_server });
    try testing.expectError(error.InvalidAuthKeyId, encrypted.decode(packet, &auth_key, id ^ 1, &decoded_storage, .{ .server_time = server_time, .direction = .client_to_server }));
    try testing.expectError(error.InvalidSalt, encrypted.decode(packet, &auth_key, id, &decoded_storage, .{ .expected_salt = input_header.server_salt ^ 1, .server_time = server_time, .direction = .client_to_server }));
    try testing.expectError(error.InvalidSession, encrypted.decode(packet, &auth_key, id, &decoded_storage, .{ .expected_session = input_header.session_id ^ 1, .server_time = server_time, .direction = .client_to_server }));
}

test "encrypted decode enforces the asymmetric message ID time window" {
    const id = crypto.kdf.authKeyId(&auth_key);
    var output: [256]u8 = undefined;
    const packet = try encrypted.encode(.{ .auth_key_id = id, .header = input_header, .body = &body }, &auth_key, .client_to_server, &deterministicPadding(16), &output);
    var storage: [224]u8 = undefined;

    for ([_]u32{ server_time + 300, server_time - 30 }) |now| {
        const parsed = try encrypted.decode(packet, &auth_key, id, &storage, .{ .server_time = now, .direction = .client_to_server });
        try testing.expectEqualSlices(u8, &body, parsed.body);
    }
    for ([_]u32{ server_time + 301, server_time - 31 }) |now| {
        try expectDecodeErrorAndWipe(error.InvalidMessageId, packet, id, &storage, .{ .server_time = now, .direction = .client_to_server });
    }
}

test "encrypted decode rejects authenticated malformed plaintext and wipes output" {
    const id = crypto.kdf.authKeyId(&auth_key);
    const min_fixture_len = 32 + body.len + 16;
    const oversized_padding_len = 32 + body.len + encrypted.MaxPadding + 16;
    var plaintext: [oversized_padding_len]u8 = @splat(0x42);
    std.mem.writeInt(u64, plaintext[0..8], input_header.server_salt, .little);
    std.mem.writeInt(u64, plaintext[8..16], input_header.session_id, .little);
    @memcpy(plaintext[32..][0..body.len], &body);
    var packet_storage: [24 + plaintext.len]u8 = undefined;
    var decode_storage: [plaintext.len + 16]u8 = undefined;

    const cases = [_]struct {
        expected: encrypted.Error,
        plaintext_len: usize = min_fixture_len,
        message_id: u64 = input_header.message_id.value,
        sequence_no: i32 = input_header.sequence_no,
        body_len: u32 = body.len,
    }{
        .{ .expected = error.InvalidBodyLength, .body_len = 0 },
        .{ .expected = error.InvalidBodyLength, .body_len = body.len + 1 },
        .{ .expected = error.InvalidBodyLength, .body_len = body.len + 20 },
        .{ .expected = error.InvalidPadding, .body_len = body.len + 8 },
        .{ .expected = error.InvalidPadding, .plaintext_len = oversized_padding_len },
        .{ .expected = error.InvalidMessageId, .message_id = zero_fraction_id },
        .{ .expected = error.InvalidSequence, .sequence_no = -1 },
    };
    for (cases) |case| {
        std.mem.writeInt(u64, plaintext[16..24], case.message_id, .little);
        std.mem.writeInt(i32, plaintext[24..28], case.sequence_no, .little);
        std.mem.writeInt(u32, plaintext[28..32], case.body_len, .little);
        const packet = packet_storage[0 .. 24 + case.plaintext_len];
        try authenticateClientPlaintext(plaintext[0..case.plaintext_len], id, packet);
        try expectDecodeErrorAndWipe(case.expected, packet, id, &decode_storage, .{ .server_time = server_time, .direction = .client_to_server });
    }
}
