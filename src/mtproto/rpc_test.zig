const std = @import("std");
const rpc = @import("rpc.zig");

fn putInt(comptime T: type, buffer: []u8, value: T) void {
    std.mem.writeInt(T, buffer[0..@sizeOf(T)], value, .little);
}

fn makeRpcError(code: i32, message: []const u8, output: []u8) usize {
    const header_len: usize = if (message.len < 254) 1 else 4;
    const padding = (4 - (header_len + message.len) % 4) % 4;
    const total = 8 + header_len + message.len + padding;
    putInt(u32, output[0..4], rpc.rpc_error_constructor);
    putInt(i32, output[4..8], code);
    if (header_len == 1) {
        output[8] = @intCast(message.len);
    } else {
        output[8] = 254;
        std.mem.writeInt(u24, output[9..12], @intCast(message.len), .little);
    }
    const message_start = 8 + header_len;
    @memcpy(output[message_start .. message_start + message.len], message);
    @memset(output[message_start + message.len .. total], 0);
    return total;
}

test "completes out of order and borrows opaque results and rpc_error" {
    var tracker = try rpc.Tracker(3).init();
    try tracker.register(4, 100, 0);
    try tracker.register(8, 100, 0);

    const opaque_bytes = [_]u8{ 0x78, 0x56, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd };
    const first = try tracker.accept(8, &opaque_bytes, 1);
    switch (first) {
        .completed => |outcome| switch (outcome) {
            .success => |bytes| try std.testing.expectEqualSlices(u8, &opaque_bytes, bytes),
            .rpc_error => return error.TestUnexpectedResult,
        },
        .unmatched => return error.TestUnexpectedResult,
    }

    var error_payload: [32]u8 = undefined;
    const bytes_len = makeRpcError(420, "FLOOD_WAIT", &error_payload);
    const second = try tracker.accept(4, error_payload[0..bytes_len], 2);
    switch (second) {
        .completed => |outcome| switch (outcome) {
            .rpc_error => |value| {
                try std.testing.expectEqual(@as(i32, 420), value.code);
                try std.testing.expectEqualStrings("FLOOD_WAIT", value.message);
                try std.testing.expectEqualSlices(u8, "FLOOD_WAIT", value.message);
            },
            .success => return error.TestUnexpectedResult,
        },
        .unmatched => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
}

test "cancellation prevents a later response from matching" {
    var tracker = try rpc.Tracker(2).init();
    try tracker.register(4, 20, 0);
    try tracker.cancel(4, 19);
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
    const reply = [_]u8{ 1, 2, 3, 4 };
    try std.testing.expect((try tracker.accept(4, &reply, 19)) == .unmatched);
    try std.testing.expectError(error.NotPending, tracker.cancel(4, 19));
}

test "expiration boundary and late response are unmatched" {
    var tracker = try rpc.Tracker(2).init();
    try tracker.register(4, 10, 0);
    try tracker.register(8, 11, 0);
    var expired_ids: [2]u64 = undefined;
    const expired = try tracker.expire(10, &expired_ids);
    try std.testing.expectEqualSlices(u64, &.{4}, expired);
    try std.testing.expectEqual(@as(?u64, 11), tracker.nextDeadline());
    try std.testing.expectEqual(@as(usize, 1), tracker.pendingCount());
    const reply = [_]u8{ 1, 2, 3, 4 };
    try std.testing.expect((try tracker.accept(4, &reply, 10)) == .unmatched);
    try std.testing.expect((try tracker.accept(8, &reply, 11)) == .unmatched);
    try std.testing.expectEqual(@as(usize, 1), tracker.pendingCount());
    try std.testing.expectEqualSlices(u64, &.{8}, try tracker.expire(11, expired_ids[0..1]));
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
    try std.testing.expectEqual(@as(?u64, null), tracker.nextDeadline());
}

test "duplicate and unknown replies are unmatched without mutation" {
    var tracker = try rpc.Tracker(2).init();
    try tracker.register(4, 100, 0);
    const reply = [_]u8{ 1, 2, 3, 4 };
    try std.testing.expect((try tracker.accept(99, &reply, 1)) == .unmatched);
    try std.testing.expectEqual(@as(usize, 1), tracker.pendingCount());
    try std.testing.expect((try tracker.accept(4, &reply, 1)) == .completed);
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
    try std.testing.expect((try tracker.accept(4, &reply, 1)) == .unmatched);
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
}

test "capacity and registration validation failures do not mutate state" {
    try std.testing.expectError(error.InvalidCapacity, rpc.Tracker(0).init());
    var tracker = try rpc.Tracker(1).init();
    try tracker.register(4, 10, 0);
    const before = tracker;
    try std.testing.expectError(error.Full, tracker.register(8, 10, 0));
    try std.testing.expectEqualDeep(before, tracker);
    try std.testing.expectError(error.InvalidMessageId, tracker.register(5, 10, 0));
    try std.testing.expectEqualDeep(before, tracker);
    try std.testing.expectError(error.NonIncreasingMessageId, tracker.register(4, 10, 0));
    try std.testing.expectEqualDeep(before, tracker);
    try std.testing.expectError(error.InvalidDeadline, tracker.register(8, 0, 0));
    try std.testing.expectEqualDeep(before, tracker);
    try std.testing.expectError(error.InvalidDeadline, tracker.register(8, 9, 9));
    try std.testing.expectEqualDeep(before, tracker);
}

test "malformed rpc_error leaves pending state unchanged" {
    var tracker = try rpc.Tracker(2).init();
    try tracker.register(4, 100, 0);
    const before = tracker;

    var short: [4]u8 = undefined;
    putInt(u32, &short, rpc.rpc_error_constructor);
    try std.testing.expectError(error.MalformedRpcError, tracker.accept(4, &short, 1));
    try std.testing.expectEqualDeep(before, tracker);

    var bad_padding: [16]u8 = undefined;
    const valid = makeRpcError(500, "x", &bad_padding);
    bad_padding[valid - 1] = 1;
    try std.testing.expectError(error.MalformedRpcError, tracker.accept(4, bad_padding[0..valid], 1));
    try std.testing.expectEqualDeep(before, tracker);

    var trailing: [20]u8 = undefined;
    const valid_again = makeRpcError(500, "x", &trailing);
    @memset(trailing[valid_again..][0..4], 0xaa);
    try std.testing.expectError(error.MalformedRpcError, tracker.accept(4, trailing[0 .. valid_again + 4], 1));
    try std.testing.expectEqualDeep(before, tracker);

    var too_long: [max_error_payload_bytes]u8 = undefined;
    var too_long_message: [rpc.max_error_message_bytes + 1]u8 = undefined;
    @memset(&too_long_message, 'a');
    const too_long_len = makeRpcError(500, &too_long_message, &too_long);
    try std.testing.expectError(error.MalformedRpcError, tracker.accept(4, too_long[0..too_long_len], 1));
    try std.testing.expectEqualDeep(before, tracker);
}

const max_error_payload_bytes = 12 + rpc.max_error_message_bytes + 4;

test "expiration output capacity failure is transactional" {
    var tracker = try rpc.Tracker(3).init();
    try tracker.register(4, 10, 0);
    try tracker.register(8, 10, 0);
    try tracker.register(12, 20, 0);
    const before = tracker;
    var short_output: [1]u64 = undefined;
    try std.testing.expectError(error.NoSpace, tracker.expire(10, &short_output));
    try std.testing.expectEqualDeep(before, tracker);
    var output: [2]u64 = undefined;
    const expired = try tracker.expire(10, &output);
    try std.testing.expectEqualSlices(u64, &.{ 4, 8 }, expired);
    try std.testing.expectEqual(@as(?u64, 20), tracker.nextDeadline());
}

test "invalid result framing and configured size bound preserve pending request" {
    var tracker = try rpc.TrackerWithLimit(1, 4).init();
    try tracker.register(4, 100, 0);
    const before = tracker;
    const short: [3]u8 = .{ 1, 2, 3 };
    try std.testing.expectError(error.InvalidBodyLength, tracker.accept(4, &short, 1));
    try std.testing.expectEqualDeep(before, tracker);
    const unaligned: [5]u8 = .{ 1, 2, 3, 4, 5 };
    try std.testing.expectError(error.InvalidBodyLength, tracker.accept(4, &unaligned, 1));
    try std.testing.expectEqualDeep(before, tracker);
    const too_large: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectError(error.LengthLimit, tracker.accept(4, &too_large, 1));
    try std.testing.expectEqualDeep(before, tracker);
    const valid: [4]u8 = .{ 1, 2, 3, 4 };
    try std.testing.expect((try tracker.accept(4, &valid, 1)) == .completed);
}

test "a small success limit does not suppress a bounded RPC error" {
    var tracker = try rpc.TrackerWithLimit(1, 4).init();
    try tracker.register(4, 100, 0);
    var error_payload: [32]u8 = undefined;
    const n = makeRpcError(400, "BAD_REQUEST", &error_payload);
    const response = try tracker.accept(4, error_payload[0..n], 1);
    const failure = response.completed.rpc_error;
    try std.testing.expectEqual(@as(i32, 400), failure.code);
    try std.testing.expectEqualStrings("BAD_REQUEST", failure.message);
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
}

test "retired identifiers cannot be reused after cancellation" {
    var tracker = try rpc.Tracker(1).init();
    try tracker.register(4, 20, 0);
    try tracker.cancel(4, 1);
    try std.testing.expectError(error.NonIncreasingMessageId, tracker.register(4, 30, 1));
    try std.testing.expectEqual(@as(usize, 0), tracker.pendingCount());
}
