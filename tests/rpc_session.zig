//! Offline RPC acceptance through encrypted envelopes and authenticated session state.
const std = @import("std");
const zmt = @import("zmtproto");
const encrypted = zmt.mtproto.encrypted;
const service = zmt.mtproto.service;
const rpc_session = zmt.mtproto.rpc_session;
const RpcSession = rpc_session.State(16, 8, 8, 4);
const Time = zmt.mtproto.message_id.Time;
const now: Time = .{ .unix_seconds = 1000, .nanoseconds = 125_000_000 };
const base = @as(u64, 1000) << 32;
const truth = [_]u8{ 0xb5, 0x75, 0x72, 0x99 };

fn keyBytes() [256]u8 {
    var key: [256]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    return key;
}

fn receive(state: anytype, key: *const [256]u8, id: u64, sequence: i32, body: []const u8, ticks: u64, plaintext: []u8, scratch: []zmt.mtproto.client_session.Event, output: []rpc_session.Event) ![]rpc_session.Event {
    var ciphertext: [1024]u8 = undefined;
    const wire = try encrypted.encode(.{
        .auth_key_id = zmt.crypto.kdf.authKeyId(key),
        .header = .{ .server_salt = 7, .session_id = 9, .message_id = .{ .value = id }, .sequence_no = sequence },
        .body = body,
    }, key, .server_to_client, &@as([32]u8, @splat(0x81)), &ciphertext);
    const view = try encrypted.decode(wire, key, zmt.crypto.kdf.authKeyId(key), plaintext, .{
        .direction = .server_to_client,
        .server_time = 1000,
        .expected_session = 9,
    });
    return state.receiveAuthenticated(view, now, ticks, scratch, output);
}

fn entry(output: []u8, id: u64, sequence: i32, body: []const u8) usize {
    std.mem.writeInt(u64, output[0..8], id, .little);
    std.mem.writeInt(i32, output[8..12], sequence, .little);
    std.mem.writeInt(i32, output[12..16], @intCast(body.len), .little);
    @memcpy(output[16..][0..body.len], body);
    return 16 + body.len;
}

fn result(request_id: u64, object: []const u8, output: []u8) ![]const u8 {
    return service.encode(.{ .rpc_result = .{ .request_message_id = request_id, .result = object } }, output, .{});
}

const bad_request = [_]u8{
    0x19, 0xca, 0x44, 0x21, 0x90, 0x01, 0x00, 0x00,
    0x0b, 'B',  'A',  'D',  '_',  'R',  'E',  'Q',
    'U',  'E',  'S',  'T',
};

test "encrypted RPC requests, out-of-order success/error results and local cancellation" {
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try RpcSession.init(9, 7, 1000, now);
    const a = try state.allocateRequest(now, 10, 50);
    const b = try state.allocateRequest(now, 10, 50);
    const c = try state.allocateRequest(now, 10, 50);
    try std.testing.expectEqual(@as(i32, 1), a.sequence_no);
    try std.testing.expectEqual(@as(i32, 3), b.sequence_no);
    try std.testing.expectEqual(@as(i32, 5), c.sequence_no);
    try state.cancel(a.message_id.value, 11);
    try std.testing.expectEqual(@as(usize, 2), state.pendingCount());
    try std.testing.expectEqual(@as(?u64, 50), state.nextDeadline());

    // The generated request body is carried unchanged by the encrypted envelope.
    var request_storage: [32]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &request_storage };
    try (zmt.api.UsersGetUsers{ .id = &.{.self} }).encode(&writer);
    var ciphertext: [256]u8 = undefined;
    const packet = try encrypted.encode(.{
        .auth_key_id = zmt.crypto.kdf.authKeyId(&key),
        .header = b,
        .body = try writer.written(),
    }, &key, .client_to_server, &@as([32]u8, @splat(0x42)), &ciphertext);
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    const request = try encrypted.decode(packet, &key, zmt.crypto.kdf.authKeyId(&key), &plaintext, .{
        .expected_session = 9,
        .expected_salt = 7,
        .server_time = 1000,
        .direction = .client_to_server,
    });
    var reader: zmt.tl.Reader = .{ .input = request.body };
    var users: [1]zmt.api.InputUser = undefined;
    const method = try zmt.api.UsersGetUsers.decode(&reader, &users);
    try reader.finish();
    try std.testing.expect(method.id[0] == .self);
    try std.testing.expectEqual(b.message_id.value, request.header.message_id.value);

    const users_result = [_]u8{
        0x15, 0xc4, 0xb5, 0x1c, 1,  0, 0, 0,
        0x7a, 0x4b, 0xbc, 0xd3, 42, 0, 0, 0,
        0,    0,    0,    0,
    };
    var b_storage: [32]u8 = undefined;
    const b_result = try result(b.message_id.value, &users_result, &b_storage);
    var c_storage: [32]u8 = undefined;
    const c_result = try result(c.message_id.value, &bad_request, &c_storage);
    var inner: [96]u8 = undefined;
    const first = entry(&inner, base + 5, 3, c_result);
    const size = first + entry(inner[first..], base + 1, 1, b_result);
    var container_storage: [104]u8 = undefined;
    const container = try service.encode(.{ .msg_container = .{ .count = 2, .bytes = inner[0..size] } }, &container_storage, .{});
    var scratch: [2]zmt.mtproto.client_session.Event = undefined;
    var output: [2]rpc_session.Event = undefined;
    const events = try receive(&state, &key, base + 9, 4, container, 12, &plaintext, &scratch, &output);
    try std.testing.expectEqual(c.message_id.value, events[0].message.message.rpc_result.request_message_id);
    const failure = events[0].response.?.completed.rpc_error;
    try std.testing.expectEqual(@as(i32, 400), failure.code);
    try std.testing.expectEqualStrings("BAD_REQUEST", failure.message);
    const decoded_users = try zmt.api.UsersGetUsersResult.decode(events[1].response.?.completed.success, .{});
    var user_iter = decoded_users.iterator();
    try std.testing.expectEqual(@as(i64, 42), (try user_iter.next()).?.user_empty.id);
    try std.testing.expect((try user_iter.next()) == null);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
    try std.testing.expectEqual(@as(?u64, null), state.nextDeadline());
    // ACK server IDs, never the client request IDs used for correlation.
    try std.testing.expectEqualSlices(u64, &.{ base + 5, base + 1 }, state.session.ackIds());
    try std.testing.expectError(error.Replay, receive(&state, &key, base + 9, 4, container, 13, &plaintext, &scratch, &output));

    // A late reply after local cancellation still passes session validation and is ACKed.
    const late = try result(a.message_id.value, &truth, &b_storage);
    const late_event = try receive(&state, &key, base + 13, 5, late, 14, &plaintext, &scratch, &output);
    try std.testing.expect(late_event[0].response.? == .unmatched);
    const duplicate = try result(b.message_id.value, &truth, &b_storage);
    const duplicate_event = try receive(&state, &key, base + 17, 7, duplicate, 15, &plaintext, &scratch, &output);
    try std.testing.expect(duplicate_event[0].response.? == .unmatched);
    try std.testing.expectEqualSlices(u64, &.{ base + 5, base + 1, base + 13, base + 17 }, state.session.ackIds());

    const d = try state.allocateRequest(now, 16, 20);
    var expired: [1]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{d.message_id.value}, try state.expire(20, &expired));
    const expired_result = try result(d.message_id.value, &truth, &b_storage);
    const expired_event = try receive(&state, &key, base + 21, 9, expired_result, 20, &plaintext, &scratch, &output);
    try std.testing.expect(expired_event[0].response.? == .unmatched);
}

test "encrypted RPC authorization decodes a full bot user" {
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try RpcSession.init(9, 7, 1000, now);
    const request = try state.allocateRequest(now, 0, 100);
    const auth_object = [_]u8{
        0xd4, 0xc0, 0xa2, 0x2e, 0, 0, 0, 0, // auth.authorization
        0x83, 0xcc, 0xb8, 0xb1, 0x0a, 0x44, 0,   0, // user: first_name, username, self, bot
        0,    0,    0,    0,    42,   0,    0,   0,
        0,    0,    0,    0,    3,    'B',  'o', 't',
        3,    'b',  'o',  't',  2,    0,    0,   0,
    };
    var body: [52]u8 = undefined;
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]rpc_session.Event = undefined;
    const response = try result(request.message_id.value, &auth_object, &body);
    const events = try receive(&state, &key, base + 1, 1, response, 1, &plaintext, &scratch, &output);
    const auth = (try zmt.api.Authorization.decode(events[0].response.?.completed.success, .{})).authorization;
    try std.testing.expect(auth.future_auth_token == null);
    try std.testing.expect(auth.user.user.self and auth.user.user.bot);
    try std.testing.expectEqual(@as(i64, 42), auth.user.user.id);
    try std.testing.expectEqualStrings("Bot", auth.user.user.first_name.?);
    try std.testing.expectEqualStrings("bot", auth.user.user.username.?);
    try std.testing.expectEqual(@as(?i32, 2), auth.user.user.bot_info_version);
    try std.testing.expectEqualSlices(u64, &.{base + 1}, state.session.ackIds());
}

test "malformed container response preserves both session and RPC state" {
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try RpcSession.init(9, 7, 1000, now);
    const a = try state.allocateRequest(now, 0, 100);
    const b = try state.allocateRequest(now, 0, 100);
    var a_storage: [16]u8 = undefined;
    const a_result = try result(a.message_id.value, &truth, &a_storage);
    var b_storage: [16]u8 = undefined;
    const malformed = [_]u8{ 0x19, 0xca, 0x44, 0x21 };
    const b_result = try result(b.message_id.value, &malformed, &b_storage);
    var inner: [64]u8 = undefined;
    const first = entry(&inner, base + 1, 1, a_result);
    const size = first + entry(inner[first..], base + 5, 3, b_result);
    var wire: [72]u8 = undefined;
    var container = try service.encode(.{ .msg_container = .{ .count = 2, .bytes = inner[0..size] } }, &wire, .{});
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    var scratch: [2]zmt.mtproto.client_session.Event = undefined;
    var output: [2]rpc_session.Event = undefined;
    try std.testing.expectError(error.MalformedRpcError, receive(&state, &key, base + 9, 4, container, 10, &plaintext, &scratch, &output));
    try std.testing.expectEqual(@as(usize, 2), state.pendingCount());
    try std.testing.expectEqual(@as(usize, 0), state.session.ackIds().len);
    try std.testing.expectEqual(@as(usize, 0), state.session.replay_len);
    const corrected = try result(b.message_id.value, &truth, &b_storage);
    _ = entry(inner[first..], base + 5, 3, corrected);
    container = try service.encode(.{ .msg_container = .{ .count = 2, .bytes = &inner } }, &wire, .{});
    try std.testing.expectError(error.EventCapacity, receive(&state, &key, base + 9, 4, container, 11, &plaintext, &scratch, output[0..1]));
    try std.testing.expectEqual(@as(usize, 2), state.pendingCount());
    try std.testing.expectEqual(@as(usize, 0), state.session.replay_len);
    const received = try receive(&state, &key, base + 9, 4, container, 12, &plaintext, &scratch, &output);
    try std.testing.expectEqual(@as(usize, 2), received.len);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
}

test "ACK capacity failure preserves pending requests and a deadline reply cannot hide expiry" {
    const Small = rpc_session.State(4, 4, 1, 2);
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try Small.init(9, 7, 1000, now);
    const a = try state.allocateRequest(now, 0, 20);
    const b = try state.allocateRequest(now, 0, 30);
    var body: [16]u8 = undefined;
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]rpc_session.Event = undefined;
    const first = try result(a.message_id.value, &truth, &body);
    // At the exact deadline, the caller must still receive a timeout ID from expire.
    const late = try receive(&state, &key, base + 1, 1, first, 20, &plaintext, &scratch, &output);
    try std.testing.expect(late[0].response.? == .unmatched);
    try std.testing.expectEqual(@as(usize, 2), state.pendingCount());
    try std.testing.expectEqual(@as(?u64, 20), state.nextDeadline());
    var expired: [1]u64 = undefined;
    try std.testing.expectEqualSlices(u64, &.{a.message_id.value}, try state.expire(20, &expired));
    const second = try result(b.message_id.value, &truth, &body);
    try std.testing.expectError(error.AckCapacity, receive(&state, &key, base + 5, 3, second, 21, &plaintext, &scratch, &output));
    try std.testing.expectEqual(@as(usize, 1), state.pendingCount());
    try std.testing.expectEqual(@as(usize, 1), state.session.replay_len);
    try std.testing.expectEqualSlices(u64, &.{base + 1}, state.session.ackIds());
    try state.session.commitAcks(1);
    const retried_receive = try receive(&state, &key, base + 5, 3, second, 22, &plaintext, &scratch, &output);
    try std.testing.expectEqualSlices(u8, &truth, retried_receive[0].response.?.completed.success);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
}

test "request capacity and deadline failures do not consume sequence or ID" {
    const Small = rpc_session.State(4, 4, 1, 1);
    var state = try Small.init(9, 7, 1000, now);
    try std.testing.expectError(error.InvalidDeadline, state.allocateRequest(now, 5, 5));
    try std.testing.expectEqual(@as(u32, 0), state.session.sequence.content_count);
    try std.testing.expect(state.session.generator.last == null);
    const first = try state.allocateRequest(now, 5, 10);
    try std.testing.expectError(error.Full, state.allocateRequest(now, 5, 10));
    try std.testing.expectEqual(first.message_id.value, state.session.generator.last.?.value);
    try std.testing.expectEqual(@as(u32, 1), state.session.sequence.content_count);
    try std.testing.expectEqual(@as(usize, 1), state.pendingCount());
}
