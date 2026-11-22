//! Exercises service/session bookkeeping through actual encrypted envelopes, without sockets.

const std = @import("std");
const zmt = @import("zmtproto");
const service = zmt.mtproto.service;
const Session = zmt.mtproto.client_session.State(8, 8, 8);

test "encrypted ping, new-session container, pong and ack preserve session boundaries" {
    var key: [256]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    defer std.crypto.secureZero(u8, &key);
    const key_id = zmt.crypto.kdf.authKeyId(&key);
    const now: zmt.mtproto.message_id.Time = .{ .unix_seconds = 100, .nanoseconds = 125_000_000 };
    var session = try Session.init(42, 8, 100, now);
    const ping_id: u64 = 0x0123456789abcdef;
    const sent = try session.allocateSend(now, false);
    var request_storage: [64]u8 = undefined;
    const request = try service.encode(.{ .ping = ping_id }, &request_storage, .{});
    var client_wire: [256]u8 = undefined;
    const packet = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = key_id,
        .header = sent,
        .body = request,
    }, &key, .client_to_server, &@as([32]u8, @splat(0x43)), &client_wire);
    var plaintext: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    const decoded_request = try zmt.mtproto.encrypted.decode(packet, &key, key_id, &plaintext, .{
        .expected_session = 42,
        .expected_salt = 8,
        .server_time = 100,
        .direction = .client_to_server,
    });
    try std.testing.expectEqual(ping_id, (try service.decode(decoded_request.body, .{})).ping);
    try std.testing.expectEqual(@as(i32, 0), decoded_request.header.sequence_no);

    var new_session_storage: [32]u8 = undefined;
    const new_session = try service.encode(.{ .new_session_created = .{
        .first_msg_id = sent.message_id.value,
        .unique_id = 99,
        .server_salt = 9,
    } }, &new_session_storage, .{});
    var pong_storage: [32]u8 = undefined;
    const pong = try service.encode(.{ .pong = .{ .msg_id = sent.message_id.value, .ping_id = ping_id } }, &pong_storage, .{});
    const first_server_id: u64 = (@as(u64, 100) << 32) | 3;
    var inner_storage: [80]u8 = undefined;
    var position: usize = 0;
    std.mem.writeInt(u64, inner_storage[position..][0..8], first_server_id, .little);
    position += 8;
    std.mem.writeInt(i32, inner_storage[position..][0..4], 1, .little);
    position += 4;
    std.mem.writeInt(i32, inner_storage[position..][0..4], @intCast(new_session.len), .little);
    position += 4;
    @memcpy(inner_storage[position..][0..new_session.len], new_session);
    position += new_session.len;
    std.mem.writeInt(u64, inner_storage[position..][0..8], first_server_id + 2, .little);
    position += 8;
    std.mem.writeInt(i32, inner_storage[position..][0..4], 2, .little);
    position += 4;
    std.mem.writeInt(i32, inner_storage[position..][0..4], @intCast(pong.len), .little);
    position += 4;
    @memcpy(inner_storage[position..][0..pong.len], pong);
    position += pong.len;
    try std.testing.expectEqual(inner_storage.len, position);
    var server_body_storage: [256]u8 = undefined;
    const container = try service.encode(.{ .msg_container = .{ .count = 2, .bytes = &inner_storage } }, &server_body_storage, .{});
    var server_wire: [512]u8 = undefined;
    const reply = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = key_id,
        .header = .{ .session_id = 42, .server_salt = 9, .message_id = .{ .value = first_server_id + 4 }, .sequence_no = 2 },
        .body = container,
    }, &key, .server_to_client, &@as([32]u8, @splat(0x52)), &server_wire);
    const incoming = try zmt.mtproto.encrypted.decode(reply, &key, key_id, &plaintext, .{
        .expected_session = 42,
        .server_time = 100,
        .direction = .server_to_client,
    });
    var events: [4]zmt.mtproto.client_session.Event = undefined;
    const received = try session.receiveAuthenticated(incoming, now, &events);
    try std.testing.expectEqual(@as(usize, 2), received.len);
    try std.testing.expectEqual(ping_id, received[1].message.pong.ping_id);
    try std.testing.expectEqual(sent.message_id.value, received[1].message.pong.msg_id);
    try std.testing.expectEqual(@as(u64, 9), session.salt);
    try std.testing.expectEqualSlices(u64, &.{first_server_id}, session.ackIds());
    try std.testing.expectError(error.Replay, session.receiveAuthenticated(incoming, now, &events));

    const ack = try service.encodeAck(session.ackIds(), &request_storage, .{});
    const ack_header = try session.allocateSend(now, false);
    const ack_packet = try zmt.mtproto.encrypted.encode(.{
        .auth_key_id = key_id,
        .header = ack_header,
        .body = ack,
    }, &key, .client_to_server, &@as([32]u8, @splat(0x63)), &client_wire);
    const decoded_ack = try zmt.mtproto.encrypted.decode(ack_packet, &key, key_id, &plaintext, .{
        .expected_session = 42,
        .expected_salt = 9,
        .server_time = 100,
        .direction = .client_to_server,
    });
    const ack_message = try service.decode(decoded_ack.body, .{});
    try std.testing.expectEqual(@as(usize, 1), ack_message.msgs_ack.count());
    try std.testing.expectEqual(first_server_id, ack_message.msgs_ack.at(0));
    try session.commitAcks(1);
    try std.testing.expectEqual(@as(usize, 0), session.ackIds().len);

    server_wire[8] ^= 1;
    try std.testing.expectError(error.InvalidMessageKey, zmt.mtproto.encrypted.decode(reply, &key, key_id, &plaintext, .{
        .expected_session = 42,
        .server_time = 100,
        .direction = .server_to_client,
    }));
    for (plaintext[0 .. reply.len - 24]) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
}
