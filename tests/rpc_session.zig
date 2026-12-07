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
    return receiveWithStorage(state, key, id, sequence, body, ticks, plaintext, &.{}, scratch, output);
}

fn receiveWithStorage(state: anytype, key: *const [256]u8, id: u64, sequence: i32, body: []const u8, ticks: u64, plaintext: []u8, storage: []u8, scratch: []zmt.mtproto.client_session.Event, output: []rpc_session.Event) ![]rpc_session.Event {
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
    return state.receiveAuthenticatedWithStorage(view, now, ticks, storage, scratch, output);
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
    const input_users = [_]zmt.api.full.InputUser{.{ .inputUserSelf = .{} }};
    try (zmt.api.full.UsersGetUsers{
        .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
    }).encode(&writer);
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
    const method = try zmt.api.full.UsersGetUsers.decodePrefix(&reader, .{});
    try reader.finish();
    var method_ids = method.id.iterator();
    try std.testing.expect((try method_ids.next()).? == .inputUserSelf);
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
    const decoded_users = try zmt.api.full.UsersGetUsers.Result.decode(events[1].response.?.completed.success, .{});
    var user_iter = decoded_users.iterator();
    try std.testing.expectEqual(@as(i64, 42), (try user_iter.next()).?.userEmpty.id);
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
    const auth = (try zmt.api.full.AuthAuthorization.decode(events[0].response.?.completed.success, .{})).authorization;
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

test "encrypted send RPC exposes a decoded short sent update" {
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try RpcSession.init(9, 7, 1000, now);
    const header = try state.allocateRequest(now, 0, 100);
    const sent = [_]u8{
        1,  0xe1, 0x15, 0x90, 2,    0, 0, 0,
        42, 0,    0,    0,    10,   0, 0, 0,
        1,  0,    0,    0,    0xe8, 3, 0, 0,
    };
    var body: [36]u8 = undefined;
    const reply = try result(header.message_id.value, &sent, &body);
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]rpc_session.Event = undefined;
    const events = try receive(&state, &key, base + 1, 1, reply, 1, &plaintext, &scratch, &output);
    const update = (try zmt.api.messages.Updates.decode(events[0].response.?.completed.success, .{})).short_sent_message;
    try std.testing.expect(update.out);
    try std.testing.expectEqual(@as(i32, 42), update.id);
    try std.testing.expectEqual(@as(i32, 10), update.pts);
    try std.testing.expectEqual(@as(i32, 1), update.pts_count);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
    try std.testing.expectEqualSlices(u64, &.{base + 1}, state.session.ackIds());
}

fn compressedObject(body: []const u8, output: []u8) ![]const u8 {
    var compressed: [768]u8 = undefined;
    var target = std.Io.Writer.fixed(&compressed);
    var buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var compressor = try std.compress.flate.Compress.Raw.init(&target, &buffer, .gzip);
    try compressor.writer.writeAll(body);
    try compressor.finish();
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, 0x3072cfa1);
    try writer.writeBytes(target.buffered());
    return writer.written();
}

const short_push = [_]u8{
    0xf8, 0xc7, 0x3b, 0x31, 0, 0, 0, 0, 42,   0,   0,   0,
    100,  0,    0,    0,    0, 0, 0, 0, 2,    'h', 'i', 0,
    10,   0,    0,    0,    1, 0, 0, 0, 0xe8, 3,   0,   0,
};

fn definedState() !RpcSession {
    var state = try RpcSession.init(9, 7, 1000, now);
    // Only comparison fixtures initialize capacity beyond the live prefixes.
    @memset(&state.session.replay, 0);
    @memset(&state.session.sent, .{ .message_id = 0, .sequence_no = 0 });
    @memset(&state.session.acks, 0);
    @memset(&state.requests.slots, .{ .id = 0, .deadline = 0 });
    return state;
}

test "compressed encrypted containers route RPC results and pushes and ACK their server IDs" {
    var key = keyBytes();
    defer std.crypto.secureZero(u8, &key);
    var state = try RpcSession.init(9, 7, 1000, now);
    const request = try state.allocateRequest(now, 0, 100);
    var packed_result: [128]u8 = undefined;
    const packed_truth = try compressedObject(&truth, &packed_result);
    var rpc_storage: [144]u8 = undefined;
    const rpc_body = try result(request.message_id.value, packed_truth, &rpc_storage);
    var packed_push: [128]u8 = undefined;
    const push_body = try compressedObject(&short_push, &packed_push);
    var container: [512]u8 = undefined;
    std.mem.writeInt(u32, container[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, container[4..8], 2, .little);
    var end: usize = 8;
    end += entry(container[end..], base + 1, 1, rpc_body);
    end += entry(container[end..], base + 7, 3, push_body);
    var compressed: [768]u8 = undefined;
    const body = try compressedObject(container[0..end], &compressed);
    var plaintext: [1024]u8 = undefined;
    var expanded: [1024]u8 = undefined;
    var scratch: [2]zmt.mtproto.client_session.Event = undefined;
    var output: [2]rpc_session.Event = undefined;
    const got = try receiveWithStorage(&state, &key, base + 13, 4, body, 1, &plaintext, &expanded, &scratch, &output);
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqualSlices(u8, &truth, got[0].response.?.completed.success);
    try std.testing.expect(got[1].response == null);
    try std.testing.expectEqualStrings("hi", got[1].message.message.updates.short_message.message);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
    try std.testing.expectEqualSlices(u64, &.{ base + 1, base + 7 }, state.session.ackIds());
    // All inner views came from expansion storage, not the encrypted plaintext.
    @memset(&plaintext, 0);
    try std.testing.expectEqualStrings("hi", got[1].message.message.updates.short_message.message);
    try std.testing.expectError(error.Replay, receiveWithStorage(&state, &key, base + 13, 4, body, 2, &plaintext, &expanded, &scratch, &output));
}

test "mixed packet decoding errors preserve RPC completion, replay, salt and ACK state" {
    var key = keyBytes();
    var state = try definedState();
    const request = try state.allocateRequest(now, 0, 100);
    var rpc_storage: [32]u8 = undefined;
    const rpc_body = try result(request.message_id.value, &truth, &rpc_storage);
    var container: [512]u8 = undefined;
    std.mem.writeInt(u32, container[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, container[4..8], 2, .little);
    var end: usize = 8;
    end += entry(container[end..], base + 1, 1, rpc_body);
    end += entry(container[end..], base + 7, 3, &short_push);
    var plaintext: [1024]u8 = undefined;
    var storage: [1024]u8 = undefined;
    var scratch: [2]zmt.mtproto.client_session.Event = undefined;
    var output: [2]rpc_session.Event = undefined;
    const saved = state;
    const push_offset = 8 + 16 + rpc_body.len + 16;
    container[push_offset + 5] |= 2; // Unknown flags in a later push.
    try std.testing.expectError(error.UnknownFlags, receiveWithStorage(&state, &key, base + 13, 4, container[0..end], 1, &plaintext, &storage, &scratch, &output));
    try std.testing.expectEqualDeep(saved, state);
    container[push_offset + 5] &= ~@as(u8, 2);
    var packed_body: [768]u8 = undefined;
    const body = try compressedObject(container[0..end], &packed_body);
    try std.testing.expectError(error.DecompressionLimit, receiveWithStorage(&state, &key, base + 13, 4, body, 1, &plaintext, storage[0 .. end - 1], &scratch, &output));
    try std.testing.expectEqualDeep(saved, state);
    try std.testing.expectError(error.EventCapacity, receiveWithStorage(&state, &key, base + 13, 4, body, 1, &plaintext, &storage, &scratch, output[0..1]));
    try std.testing.expectEqualDeep(saved, state);
    _ = try receiveWithStorage(&state, &key, base + 13, 4, body, 1, &plaintext, &storage, &scratch, &output);
    try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
}

test "API updates accept both server message ID residues and require content sequence" {
    var key = keyBytes();
    var state = try RpcSession.init(9, 7, 1000, now);
    var plaintext: [1024]u8 = undefined;
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]rpc_session.Event = undefined;
    try std.testing.expectError(error.InvalidMessageId, receive(&state, &key, base + 2, 1, &short_push, 0, &plaintext, &scratch, &output));
    try std.testing.expectError(error.InvalidSequence, receive(&state, &key, base + 3, 0, &short_push, 0, &plaintext, &scratch, &output));
    try std.testing.expectEqual(@as(usize, 0), state.session.replay_len);
    try std.testing.expectEqual(@as(usize, 0), state.session.ackIds().len);
    _ = try receive(&state, &key, base + 1, 1, &short_push, 0, &plaintext, &scratch, &output);
    const events = try receive(&state, &key, base + 3, 1, &short_push, 0, &plaintext, &scratch, &output);
    try std.testing.expect(events[0].response == null);
    try std.testing.expectEqual(@as(i64, 100), events[0].message.message.updates.short_message.user_id);
    try std.testing.expectEqualSlices(u64, &.{ base + 1, base + 3 }, state.session.ackIds());
}

test "fragmented coalesced TCP frames decrypt and dispatch pushes without allocation" {
    var key = keyBytes();
    var state = try RpcSession.init(9, 7, 1000, now);
    var wire: [2048]u8 = undefined;
    var wire_len: usize = 0;
    for ([_]u64{ base + 3, base + 7 }, 0..) |id, index| {
        var ciphertext: [512]u8 = undefined;
        const encrypted_body = try encrypted.encode(.{
            .auth_key_id = zmt.crypto.kdf.authKeyId(&key),
            .header = .{ .server_salt = 7, .session_id = 9, .message_id = .{ .value = id }, .sequence_no = @intCast(index * 2 + 1) },
            .body = &short_push,
        }, &key, .server_to_client, &@as([32]u8, @splat(0x81)), &ciphertext);
        const frame = try zmt.transport.abridged.encodeFrame(encrypted_body, wire[wire_len..], 512);
        wire_len += frame.len;
    }
    // A buffer holds one maximum-size frame; feeding can stop short and resume.
    var storage: [516]u8 = undefined;
    var stream = try zmt.transport.receive.Stream.init(.abridged, &storage, 512);
    var plaintext: [512]u8 = undefined;
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]rpc_session.Event = undefined;
    var offset: usize = 0;
    var received: usize = 0;
    while (offset < wire_len) {
        const end = @min(wire_len, offset + if (offset < 4) @as(usize, 1) else @as(usize, 200));
        offset += try stream.feed(wire[offset..end]);
        while (try stream.next()) |event| {
            const view = try encrypted.decode(event.payload, &key, zmt.crypto.kdf.authKeyId(&key), &plaintext, .{ .direction = .server_to_client, .server_time = 1000, .expected_session = 9 });
            const got = try state.receiveAuthenticated(view, now, 1, &scratch, &output);
            try std.testing.expectEqualStrings("hi", got[0].message.message.updates.short_message.message);
            received += 1;
        }
    }
    try stream.finish();
    try std.testing.expectEqual(@as(usize, 2), received);
    try std.testing.expectEqualSlices(u64, &.{ base + 3, base + 7 }, state.session.ackIds());
}

test "compressed container depth and shared expansion budget fail atomically" {
    var key = keyBytes();
    var state = try definedState();
    var first: [128]u8 = undefined;
    var second: [128]u8 = undefined;
    const a = try compressedObject(&short_push, &first);
    const b = try compressedObject(&short_push, &second);
    var container: [512]u8 = undefined;
    std.mem.writeInt(u32, container[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, container[4..8], 2, .little);
    var end: usize = 8;
    end += entry(container[end..], base + 3, 1, a);
    end += entry(container[end..], base + 7, 3, b);
    var plaintext: [1024]u8 = undefined;
    var expansion: [1024]u8 = undefined;
    var scratch: [2]zmt.mtproto.client_session.Event = undefined;
    var output: [2]rpc_session.Event = undefined;
    state.session.incoming_options.max_decompressed_bytes = short_push.len * 2 - 1;
    const saved = state;
    try std.testing.expectError(error.DecompressionLimit, receiveWithStorage(&state, &key, base + 13, 4, container[0..end], 0, &plaintext, &expansion, &scratch, &output));
    try std.testing.expectEqualDeep(saved, state);
    state.session.incoming_options = .{ .max_gzip_depth = 1 };
    var packed_container: [768]u8 = undefined;
    const packed_body = try compressedObject(container[0..end], &packed_container);
    try std.testing.expectError(error.CompressionDepth, receiveWithStorage(&state, &key, base + 13, 4, packed_body, 0, &plaintext, &expansion, &scratch, &output));
    try std.testing.expectEqual(@as(usize, 0), state.session.replay_len);
    // An inner compressed container is still a nested container after expansion.
    const empty_container = [_]u8{ 0xdc, 0xf8, 0xf1, 0x73, 0, 0, 0, 0 };
    const hidden = try compressedObject(&empty_container, &first);
    std.mem.writeInt(i32, container[4..8], 1, .little);
    end = 8 + entry(container[8..], base + 3, 0, hidden);
    try std.testing.expectError(error.NestedContainer, receiveWithStorage(&state, &key, base + 13, 0, container[0..end], 0, &plaintext, &expansion, &scratch, &output));
    try std.testing.expectEqual(@as(usize, 0), state.session.replay_len);
    try std.testing.expectEqual(@as(usize, 0), state.session.ackIds().len);
}
