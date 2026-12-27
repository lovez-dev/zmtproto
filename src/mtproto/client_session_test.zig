const std = @import("std");
const ids = @import("message_id.zig");
const encrypted = @import("encrypted.zig");
const client = @import("client_session.zig");
const service = @import("service.zig");

fn pingBytes(out: *[12]u8, id: u64) []const u8 {
    std.mem.writeInt(u32, out[0..4], 0x7abe77ec, .little);
    std.mem.writeInt(u64, out[4..12], id, .little);
    return out;
}
fn view(message_id: u64, sequence_no: i32, salt: u64, body: []const u8) encrypted.View {
    return .{ .auth_key_id = 1, .header = .{ .server_salt = salt, .session_id = 9, .message_id = .{ .value = message_id }, .sequence_no = sequence_no }, .body = body };
}
const S = client.State(3, 4, 4);
const t0 = ids.Time{ .unix_seconds = 1000, .nanoseconds = 125_000_000 };

fn atSecond(seconds: u32) ids.Time {
    return .{ .unix_seconds = seconds, .nanoseconds = t0.nanoseconds };
}

fn scheduleReply(request_id: u64, output: *[52]u8) ![]const u8 {
    var entries: [32]u8 = undefined;
    std.mem.writeInt(u32, entries[0..4], 950, .little);
    std.mem.writeInt(u32, entries[4..8], 1100, .little);
    std.mem.writeInt(u64, entries[8..16], 7, .little);
    std.mem.writeInt(u32, entries[16..20], 1050, .little);
    std.mem.writeInt(u32, entries[20..24], 1500, .little);
    std.mem.writeInt(u64, entries[24..32], 8, .little);
    return service.encode(.{ .future_salts = .{
        .req_msg_id = request_id,
        .now = 1000,
        .bytes = &entries,
    } }, output, .{});
}

test "future salts rotate by server time and delayed packets never roll back the send salt" {
    var state = try S.init(9, 7, 1000, t0);
    const request = try state.allocateSaltRequest(t0);
    try std.testing.expectError(error.SaltRequestPending, state.allocateSaltRequest(t0));
    try std.testing.expect(!try state.needsSalts(t0));
    var wire: [52]u8 = undefined;
    const body = try scheduleReply(request.message_id.value, &wire);
    var events: [1]client.Event = undefined;
    const id = (@as(u64, 1000) << 32) | 1;
    _ = try state.receiveAuthenticated(view(id, 0, 7, body), t0, &events);
    try std.testing.expectEqual(0, state.ackIds().len);
    try std.testing.expectError(
        error.UncorrelatedRepair,
        state.receiveAuthenticated(view(id + 4, 0, 7, body), t0, &events),
    );
    @memset(&wire, 0);
    try std.testing.expectEqual(7, (try state.allocateSend(atSecond(1049), false)).server_salt);
    try std.testing.expectEqual(0, state.salt_rotations);
    try std.testing.expectEqual(8, (try state.allocateSend(atSecond(1050), true)).server_salt);
    try std.testing.expectEqual(1, state.salt_rotations);

    var ping: [12]u8 = undefined;
    const bytes = pingBytes(&ping, 5);
    const rollback = view((@as(u64, 1049) << 32) | 1, 0, 7, bytes);
    _ = try state.receiveAuthenticated(rollback, atSecond(1049), &events);
    try std.testing.expectEqual(8, (try state.allocateSend(atSecond(1049), false)).server_salt);
    try std.testing.expectEqual(1, state.salt_rotations);
    const early = view((@as(u64, 1049) << 32) | 5, 0, 8, bytes);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(early, atSecond(1100), &events),
    );
    const late = view((@as(u64, 1099) << 32) | 1, 0, 7, bytes);
    _ = try state.receiveAuthenticated(late, atSecond(1100), &events);
    try std.testing.expectEqual(8, state.salt);
    const expired = view((@as(u64, 1100) << 32) | 1, 0, 7, bytes);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(expired, atSecond(1100), &events),
    );
    try std.testing.expect(!try state.needsSalts(atSecond(1199)));
    try std.testing.expect(try state.needsSalts(atSecond(1200)));
    const last = try state.allocateSend(atSecond(1499), false);
    try std.testing.expectError(
        error.SaltScheduleExpired,
        state.allocateSend(atSecond(1500), true),
    );
    try std.testing.expectEqual(last.message_id.value, state.generator.last.?.value);
    try std.testing.expectEqual(1, state.sequence.content_count);
    try std.testing.expectEqual(1, state.salt_rotations);
}

fn refreshSchedule(first_salt: u64) !S {
    var state = try S.init(9, 7, 1000, t0);
    var events: [1]client.Event = undefined;
    var wire: [52]u8 = undefined;
    const request = try state.allocateSaltRequest(t0);
    const reply = try scheduleReply(request.message_id.value, &wire);
    const initial = view((@as(u64, 1000) << 32) | 1, 0, 7, reply);
    _ = try state.receiveAuthenticated(initial, t0, &events);

    const now = atSecond(1200);
    try std.testing.expect(try state.needsSalts(now));
    const refresh = try state.allocateSaltRequest(now);
    var entries: [32]u8 = undefined;
    std.mem.writeInt(u32, entries[0..4], 1050, .little);
    std.mem.writeInt(u32, entries[4..8], 1500, .little);
    std.mem.writeInt(u64, entries[8..16], first_salt, .little);
    std.mem.writeInt(u32, entries[16..20], 1450, .little);
    std.mem.writeInt(u32, entries[20..24], 1900, .little);
    std.mem.writeInt(u64, entries[24..32], 9, .little);
    const refreshed = try service.encode(.{ .future_salts = .{
        .req_msg_id = refresh.message_id.value,
        .now = 1200,
        .bytes = &entries,
    } }, &wire, .{});
    const packet = view((@as(u64, 1200) << 32) | 1, 0, 8, refreshed);
    _ = try state.receiveAuthenticated(packet, now, &events);
    return state;
}

test "salt refresh keeps the expired window for delayed frames only" {
    var state = try refreshSchedule(8);
    var events: [1]client.Event = undefined;
    var buffer: [20]u8 = undefined;
    const body = try service.encode(.{ .pong = .{
        .msg_id = (@as(u64, 1098) << 32) | 4,
        .ping_id = 5,
    } }, &buffer, .{});
    const delayed = view((@as(u64, 1099) << 32) | 1, 0, 7, body);
    const now = atSecond(1399);
    const result = try state.receiveAuthenticated(delayed, now, &events);
    try std.testing.expectEqual(5, result[0].message.pong.ping_id);
    try std.testing.expectEqual(8, state.salt);
    try std.testing.expectEqual(8, (try state.allocateSend(now, false)).server_salt);
    try std.testing.expectEqual(1, state.salt_rotations);
    try std.testing.expectError(error.Replay, state.receiveAuthenticated(delayed, now, &events));

    const expired = view((@as(u64, 1100) << 32) | 1, 0, 7, body);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(expired, now, &events),
    );
    const unknown = view(delayed.header.message_id.value + 4, 0, 6, body);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(unknown, now, &events),
    );
    const stale = view(delayed.header.message_id.value + 4, 0, 7, body);
    try std.testing.expectError(
        error.InvalidMessageId,
        state.receiveAuthenticated(stale, atSecond(1400), &events),
    );
    try std.testing.expectEqual(0, state.ackIds().len);
    try std.testing.expectEqual(9, (try state.allocateSend(atSecond(1450), true)).server_salt);
}

test "salt refresh does not retain old windows across conflicts or explicit corrections" {
    var events: [1]client.Event = undefined;
    var buffer: [12]u8 = undefined;
    const delayed = view((@as(u64, 1099) << 32) | 1, 0, 7, pingBytes(&buffer, 5));
    const now = atSecond(1201);

    // A replacement for the shared interval breaks continuity with the old schedule.
    var changed = try refreshSchedule(10);
    try std.testing.expectError(
        error.InvalidSalt,
        changed.receiveAuthenticated(delayed, now, &events),
    );
    try std.testing.expectEqual(10, (try changed.allocateSend(now, false)).server_salt);

    var state = try refreshSchedule(8);
    const sent = try state.allocateSend(now, false);
    var bytes: [28]u8 = undefined;
    const repair = try service.encode(.{ .bad_server_salt = .{
        .bad_msg_id = sent.message_id.value,
        .bad_msg_seqno = sent.sequence_no,
        .error_code = 48,
        .new_server_salt = 11,
    } }, &bytes, .{});
    const stale_repair = view(delayed.header.message_id.value, 0, 7, repair);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(stale_repair, now, &events),
    );
    try std.testing.expectEqual(8, state.salt);
    try std.testing.expectEqual(2, state.replay_len);

    const current = view((@as(u64, 1201) << 32) | 1, 0, 11, repair);
    _ = try state.receiveAuthenticated(current, now, &events);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(delayed, now, &events),
    );
    try std.testing.expectEqual(11, (try state.allocateSend(now, false)).server_salt);
    try std.testing.expect(try state.needsSalts(now));
}

test "a scheduled change first observed on receive counts once across later sends" {
    var state = try S.init(9, 6, 1000, t0);
    const request = try state.allocateSaltRequest(t0);
    var wire: [52]u8 = undefined;
    var events: [1]client.Event = undefined;
    const reply = try scheduleReply(request.message_id.value, &wire);
    const initial = view((@as(u64, 1000) << 32) | 1, 0, 6, reply);
    _ = try state.receiveAuthenticated(initial, t0, &events);
    try std.testing.expectEqual(7, state.salt);
    try std.testing.expectEqual(0, state.salt_rotations);

    var ping: [12]u8 = undefined;
    const next = view((@as(u64, 1051) << 32) | 1, 0, 8, pingBytes(&ping, 5));
    _ = try state.receiveAuthenticated(next, atSecond(1051), &events);
    try std.testing.expectEqual(1, state.salt_rotations);
    try std.testing.expectEqual(8, (try state.allocateSend(atSecond(1052), false)).server_salt);
    try std.testing.expectEqual(1, state.salt_rotations);
}

test "future salts reject malformed schedules without consuming the pending request" {
    var state = try S.init(9, 7, 1000, t0);
    const request = try state.allocateSaltRequest(t0);
    var wire: [52]u8 = undefined;
    var events: [1]client.Event = undefined;
    const id = (@as(u64, 1000) << 32) | 1;
    const body = try scheduleReply(request.message_id.value, &wire);
    try std.testing.expectError(
        error.InvalidSalt,
        state.receiveAuthenticated(view(id, 0, 8, body), t0, &events),
    );
    for ([_]struct { offset: usize, value: u32 }{
        .{ .offset = 12, .value = 1031 },
        .{ .offset = 20, .value = 1001 },
        .{ .offset = 24, .value = 950 },
        .{ .offset = 36, .value = 1101 },
        .{ .offset = 36, .value = 950 },
        .{ .offset = 40, .value = 1099 },
    }) |invalid| {
        var malformed = wire;
        std.mem.writeInt(u32, malformed[invalid.offset..][0..4], invalid.value, .little);
        try std.testing.expectError(
            error.InvalidRepair,
            state.receiveAuthenticated(view(id, 0, 7, &malformed), t0, &events),
        );
        try std.testing.expectEqual(0, state.replay_len);
        try std.testing.expectEqual(0, state.ackIds().len);
    }
    _ = try state.receiveAuthenticated(view(id, 0, 7, body), t0, &events);

    const sent = try state.allocateSend(t0, false);
    var buffer: [28]u8 = undefined;
    const repair = try service.encode(.{ .bad_server_salt = .{
        .bad_msg_id = sent.message_id.value,
        .bad_msg_seqno = sent.sequence_no,
        .error_code = 48,
        .new_server_salt = 9,
    } }, &buffer, .{});
    _ = try state.receiveAuthenticated(view(id + 4, 0, 9, repair), t0, &events);
    try std.testing.expect(try state.needsSalts(t0));
    try std.testing.expectEqual(9, (try state.allocateSend(atSecond(1050), false)).server_salt);
}

test "receive rejects overlapping expansion storage before modifying session state" {
    var state = try S.init(9, 7, 1000, t0);
    // Deep comparisons must not read unused undefined capacity slots.
    @memset(&state.replay, 0);
    @memset(&state.sent, .{ .message_id = 0, .sequence_no = 0 });
    @memset(&state.acks, 0);
    var body = [_]u8{ 0x7e, 0xaf, 0x17, 0xe3 };
    var events: [1]client.Event = undefined;
    const packet = view((@as(u64, 1000) << 32) | 3, 1, 7, &body);
    const saved = state;
    try std.testing.expectError(error.OverlappingBuffers, state.receiveAuthenticatedWithStorage(packet, t0, &body, &events));
    try std.testing.expectEqualDeep(saved, state);
}

test "send allocation uses nanoseconds, noncontent ping and atomic overflow" {
    var state = try S.init(9, 7, 1000, t0);
    const ping = try state.allocateSend(t0, false);
    try std.testing.expectEqual(@as(u32, 4), @as(u32, @truncate(ping.message_id.value)));
    try std.testing.expectEqual(@as(ids.Time, .{ .unix_seconds = 1000, .nanoseconds = 0 }), try state.serverNow(t0));
    try std.testing.expectEqual(@as(i32, 0), ping.sequence_no);
    const content = try state.allocateSend(t0, true);
    try std.testing.expectEqual(@as(i32, 1), content.sequence_no);
    const after = try state.allocateSend(t0, false);
    try std.testing.expectEqual(@as(i32, 2), after.sequence_no);
    try std.testing.expectEqual(@as(u32, 1), state.sequence.content_count);
    state.sequence.content_count = @as(u32, std.math.maxInt(i32)) / 2 + 1;
    const generator_before = state.generator;
    try std.testing.expectError(error.Overflow, state.allocateSend(t0, true));
    try std.testing.expectError(error.Overflow, state.allocateSend(t0, false));
    try std.testing.expectEqual(generator_before.last.?.value, state.generator.last.?.value);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(i32)) / 2 + 1, state.sequence.content_count);
    try std.testing.expectError(error.InvalidNanoseconds, state.serverNow(.{ .unix_seconds = 1, .nanoseconds = 1_000_000_000 }));
}

test "authenticated receive checks session, salt, parity, sequence and replay with out-of-order window" {
    var state = try S.init(9, 7, 1000, t0);
    var body_a: [12]u8 = undefined;
    var body_b: [12]u8 = undefined;
    var body_c: [12]u8 = undefined;
    var events: [1]client.Event = undefined;
    const a = view((@as(u64, 1000) << 32) | 1, 0, 7, pingBytes(&body_a, 1));
    _ = try state.receiveAuthenticated(a, t0, &events);
    const c = view((@as(u64, 1000) << 32) | 9, 0, 7, pingBytes(&body_c, 3));
    _ = try state.receiveAuthenticated(c, t0, &events);
    const b = view((@as(u64, 1000) << 32) | 5, 0, 7, pingBytes(&body_b, 2));
    _ = try state.receiveAuthenticated(b, t0, &events); // legitimate out-of-order within window
    try std.testing.expectError(error.Replay, state.receiveAuthenticated(b, t0, &events));
    try std.testing.expectError(error.InvalidSession, state.receiveAuthenticated(.{ .auth_key_id = 1, .header = .{ .server_salt = 7, .session_id = 10, .message_id = .{ .value = 0x000003e800000001 }, .sequence_no = 0 }, .body = pingBytes(&body_a, 1) }, t0, &events));
    try std.testing.expectError(error.InvalidSalt, state.receiveAuthenticated(view(0x000003e80000000d, 0, 8, pingBytes(&body_a, 1)), t0, &events));
    try std.testing.expectError(error.InvalidSequence, state.receiveAuthenticated(view(0x000003e800000011, 1, 7, pingBytes(&body_a, 1)), t0, &events));
    try std.testing.expectError(error.InvalidMessageId, state.receiveAuthenticated(view(0x000003e800000012, 0, 7, pingBytes(&body_a, 1)), t0, &events));
    try std.testing.expectEqual(@as(usize, 3), state.replay_len);
    // The replay window rejects IDs below its minimum; unseen newer IDs are accepted even out of order.
    try std.testing.expectError(error.Replay, state.receiveAuthenticated(view(0x000003e800000001, 0, 7, pingBytes(&body_a, 1)), t0, &events));
    _ = try state.receiveAuthenticated(view(0x000003e80000000b, 0, 7, pingBytes(&body_a, 1)), t0, &events);
    try std.testing.expectEqual(@as(u64, 0x000003e800000005), state.replay[0]);
}

test "content notifications queue acknowledgments with peek commit and exact correlations" {
    var state = try S.init(9, 7, 1000, t0);
    const sent = try state.allocateSend(t0, true);
    var body: [28]u8 = undefined;
    std.mem.writeInt(u32, body[0..4], 0xedab447b, .little);
    std.mem.writeInt(u64, body[4..12], sent.message_id.value, .little);
    std.mem.writeInt(i32, body[12..16], sent.sequence_no, .little);
    std.mem.writeInt(i32, body[16..20], 48, .little);
    std.mem.writeInt(u64, body[20..28], 11, .little);
    var events: [1]client.Event = undefined;
    const header = view(0x000003e800000001, 0, 11, &body);
    const got = try state.receiveAuthenticated(header, t0, &events);
    try std.testing.expectEqual(@as(usize, 1), got.len);
    try std.testing.expectEqual(@as(u64, 11), state.salt);
    try std.testing.expectEqual(@as(usize, 0), state.ackIds().len); // bad salt is non-content
    try std.testing.expectEqual(@as(u64, sent.message_id.value), got[0].action.?.salt.sent.message_id);
    try std.testing.expectError(error.InvalidAckCount, state.commitAcks(1));

    var session_body: [28]u8 = undefined;
    std.mem.writeInt(u32, session_body[0..4], 0x9ec20908, .little);
    std.mem.writeInt(u64, session_body[4..12], sent.message_id.value, .little);
    std.mem.writeInt(u64, session_body[12..20], 55, .little);
    std.mem.writeInt(u64, session_body[20..28], 11, .little);
    _ = try state.receiveAuthenticated(view(0x000003e800000005, 1, 11, &session_body), t0, &events);
    try std.testing.expectEqual(@as(usize, 1), state.ackIds().len);
    try std.testing.expectEqual(@as(u64, 0x000003e800000005), state.ackIds()[0]);
    try state.commitAcks(1);
    try std.testing.expectEqual(@as(usize, 0), state.ackIds().len);
}

test "container rejects outer ordering, seq ordering and all changes are transactional" {
    var state = try S.init(9, 7, 1000, t0);
    var wire: [36]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, wire[4..8], 1, .little);
    std.mem.writeInt(u64, wire[8..16], 0x000003e800000009, .little);
    std.mem.writeInt(i32, wire[16..20], 0, .little);
    std.mem.writeInt(i32, wire[20..24], 12, .little);
    std.mem.writeInt(u32, wire[24..28], 0x7abe77ec, .little);
    std.mem.writeInt(u64, wire[28..36], 99, .little);
    var events: [1]client.Event = undefined;
    const outer = view(0x000003e800000009, 2, 7, &wire);
    try std.testing.expectError(error.InvalidMessageId, state.receiveAuthenticated(outer, t0, &events));
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);
    std.mem.writeInt(i32, wire[16..20], 3, .little);
    std.mem.writeInt(u64, wire[8..16], 0x000003e800000005, .little);
    try std.testing.expectError(error.InvalidSequence, state.receiveAuthenticated(outer, t0, &events));
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);
    std.mem.writeInt(i32, wire[16..20], 0, .little);
    _ = try state.receiveAuthenticated(outer, t0, &events);
    try std.testing.expectEqual(@as(usize, 2), state.replay_len);
}

test "replay rejects lower-than-minimum IDs before the bounded set fills" {
    const Small = client.State(4, 2, 2);
    var state = try Small.init(9, 7, 1000, t0);
    var body: [12]u8 = undefined;
    var events: [1]client.Event = undefined;
    _ = try state.receiveAuthenticated(view(0x000003e800000005, 0, 7, pingBytes(&body, 1)), t0, &events);
    _ = try state.receiveAuthenticated(view(0x000003e800000009, 0, 7, pingBytes(&body, 2)), t0, &events);
    try std.testing.expectEqual(@as(usize, 2), state.replay_len);
    try std.testing.expectError(error.TooOld, state.receiveAuthenticated(view(0x000003e800000003, 0, 7, pingBytes(&body, 3)), t0, &events));
    _ = try state.receiveAuthenticated(view(0x000003e800000007, 0, 7, pingBytes(&body, 4)), t0, &events);
}

test "uncorrelated bad salt cannot update session and ack capacity is atomic" {
    var state = try S.init(9, 7, 1000, t0);
    var body: [28]u8 = undefined;
    std.mem.writeInt(u32, body[0..4], 0xedab447b, .little);
    std.mem.writeInt(u64, body[4..12], 0x123400, .little);
    std.mem.writeInt(i32, body[12..16], 0, .little);
    std.mem.writeInt(i32, body[16..20], 48, .little);
    std.mem.writeInt(u64, body[20..28], 99, .little);
    var events: [1]client.Event = undefined;
    try std.testing.expectError(error.UncorrelatedRepair, state.receiveAuthenticated(view(0x000003e800000001, 0, 99, &body), t0, &events));
    try std.testing.expectEqual(@as(u64, 7), state.salt);
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);

    const A = client.State(3, 4, 1);
    var bounded = try A.init(9, 7, 1000, t0);
    const tracked = try bounded.allocateSend(t0, true);
    var created: [28]u8 = undefined;
    std.mem.writeInt(u32, created[0..4], 0x9ec20908, .little);
    std.mem.writeInt(u64, created[4..12], tracked.message_id.value, .little);
    std.mem.writeInt(u64, created[12..20], 1, .little);
    std.mem.writeInt(u64, created[20..28], 7, .little);
    _ = try bounded.receiveAuthenticated(view(0x000003e800000001, 1, 7, &created), t0, &events);
    const before = bounded.replay_len;
    try std.testing.expectError(error.AckCapacity, bounded.receiveAuthenticated(view(0x000003e800000005, 1, 7, &created), t0, &events));
    try std.testing.expectEqual(before, bounded.replay_len);
}

fn appendEntry(output: []u8, id: u64, seq: i32, body: []const u8) usize {
    std.mem.writeInt(u64, output[0..8], id, .little);
    std.mem.writeInt(i32, output[8..12], seq, .little);
    std.mem.writeInt(i32, output[12..16], @intCast(body.len), .little);
    @memcpy(output[16..][0..body.len], body);
    return 16 + body.len;
}

test "future salts and an earlier ACK correction commit together only when consistent" {
    var state = try S.init(9, 6, 1000, t0);
    const ack = try state.allocateSend(t0, false);
    const request = try state.allocateSaltRequest(t0);
    var schedule: [52]u8 = undefined;
    const reply = try scheduleReply(request.message_id.value, &schedule);
    var repair: [28]u8 = undefined;
    _ = try service.encode(.{ .bad_server_salt = .{
        .bad_msg_id = ack.message_id.value,
        .bad_msg_seqno = ack.sequence_no,
        .error_code = 48,
        .new_server_salt = 7,
    } }, &repair, .{});
    var wire: [120]u8 = undefined;
    const base = @as(u64, 1000) << 32;
    std.mem.writeInt(u32, wire[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, wire[4..8], 2, .little);
    const second = 8 + appendEntry(wire[8..], base + 1, 0, reply);
    var events: [2]client.Event = undefined;
    const outer = view(base + 9, 0, 6, &wire);
    for ([_]u64{ request.message_id.value, ack.message_id.value }) |rejected| {
        std.mem.writeInt(u64, repair[4..12], rejected, .little);
        const replacement: u64 = if (rejected == ack.message_id.value) 9 else 7;
        std.mem.writeInt(u64, repair[20..28], replacement, .little);
        _ = appendEntry(wire[second..], base + 5, 0, &repair);
        try std.testing.expectError(
            error.InvalidRepair,
            state.receiveAuthenticated(outer, t0, &events),
        );
        try std.testing.expectEqual(0, state.replay_len);
        try std.testing.expectEqual(6, state.salt);
    }
    std.mem.writeInt(u64, repair[20..28], 7, .little);
    _ = appendEntry(wire[second..], base + 5, 0, &repair);
    _ = try state.receiveAuthenticated(outer, t0, &events);
    try std.testing.expectEqual(7, state.salt);
    try std.testing.expectEqual(8, (try state.allocateSend(atSecond(1050), true)).server_salt);
}

test "container replay checks use the same window for every sibling" {
    var state = try S.init(9, 7, 1000, t0);
    const base = @as(u64, 1000) << 32;
    var body: [12]u8 = undefined;
    const ping = pingBytes(&body, 1);
    var wire: [64]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, wire[4..8], 2, .little);
    const second = 8 + appendEntry(wire[8..], base + 9, 0, ping);
    _ = appendEntry(wire[second..], base + 9, 0, ping);
    var events: [2]client.Event = undefined;
    const outer = view(base + 13, 0, 7, &wire);
    try std.testing.expectError(error.Replay, state.receiveAuthenticated(outer, t0, &events));
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);
    _ = appendEntry(wire[second..], base + 5, 0, ping);
    const received = try state.receiveAuthenticated(outer, t0, &events);
    try std.testing.expectEqual(base + 9, received[0].message_id);
    try std.testing.expectEqual(base + 5, received[1].message_id);
    try std.testing.expectEqualSlices(u64, &.{ base + 5, base + 9, base + 13 }, &state.replay);
}

test "conflicting container salt proposals are rejected before commit" {
    var state = try S.init(9, 7, 1000, t0);
    const sent = try state.allocateSend(t0, false);
    var body: [28]u8 = undefined;
    const repair = try service.encode(.{ .bad_server_salt = .{
        .bad_msg_id = sent.message_id.value,
        .bad_msg_seqno = sent.sequence_no,
        .error_code = 48,
        .new_server_salt = 8,
    } }, &body, .{});
    const base = @as(u64, 1000) << 32;
    var wire: [96]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], 0x73f1f8dc, .little);
    std.mem.writeInt(i32, wire[4..8], 2, .little);
    const second = 8 + appendEntry(wire[8..], base + 1, 0, repair);
    _ = appendEntry(wire[second..], base + 5, 0, repair);
    const replacement = wire[second + 36 ..][0..8];
    std.mem.writeInt(u64, replacement, 9, .little);
    var events: [2]client.Event = undefined;
    const outer = view(base + 9, 0, 8, &wire);
    try std.testing.expectError(error.InvalidRepair, state.receiveAuthenticated(outer, t0, &events));
    try std.testing.expectEqual(@as(u64, 7), state.salt);
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);
    std.mem.writeInt(u64, replacement, 8, .little);
    _ = try state.receiveAuthenticated(outer, t0, &events);
    try std.testing.expectEqual(@as(u64, 8), state.salt);
}

test "RPC results require content sequence numbers and reply ID parity" {
    var state = try S.init(9, 7, 1000, t0);
    const sent = try state.allocateSend(t0, true);
    var body: [16]u8 = undefined;
    const result = try service.encode(.{ .rpc_result = .{
        .request_message_id = sent.message_id.value,
        .result = &.{ 0xb5, 0x75, 0x72, 0x99 },
    } }, &body, .{});
    const base = @as(u64, 1000) << 32;
    var events: [1]client.Event = undefined;
    try std.testing.expectError(error.InvalidSequence, state.receiveAuthenticated(view(base + 1, 0, 7, result), t0, &events));
    try std.testing.expectError(error.InvalidMessageId, state.receiveAuthenticated(view(base + 3, 1, 7, result), t0, &events));
    try std.testing.expectEqual(@as(usize, 0), state.replay_len);
    try std.testing.expectEqual(@as(usize, 0), state.ackIds().len);
    const received = try state.receiveAuthenticated(view(base + 1, 1, 7, result), t0, &events);
    try std.testing.expectEqual(sent.message_id.value, received[0].message.rpc_result.request_message_id);
    try std.testing.expectEqualSlices(u64, &.{base + 1}, state.ackIds());
}

test "correlated time correction cannot force a future outgoing ID" {
    var state = try S.init(9, 7, 1000, t0);
    const sent = try state.allocateSend(t0, false);
    var body: [20]u8 = undefined;
    const repair = try service.encode(.{ .bad_msg_notification = .{
        .bad_msg_id = sent.message_id.value,
        .bad_msg_seqno = sent.sequence_no,
        .error_code = 17,
    } }, &body, .{});
    var events: [1]client.Event = undefined;
    const got = try state.receiveAuthenticated(view((@as(u64, 900) << 32) | 1, 0, 7, repair), t0, &events);
    try std.testing.expectEqual(sent.message_id.value, got[0].action.?.time.sent.message_id);
    try std.testing.expectEqual(@as(u32, 900), (try state.serverNow(t0)).unix_seconds);
    try std.testing.expectError(error.ClockResetRequired, state.allocateSend(t0, true));
    try std.testing.expectEqual(sent.message_id.value, state.generator.last.?.value);
    try std.testing.expectEqual(@as(usize, 1), state.sent_len);
    try std.testing.expectEqual(@as(u32, 0), state.sequence.content_count);
}
