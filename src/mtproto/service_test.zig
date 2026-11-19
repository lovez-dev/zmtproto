const std = @import("std");
const service = @import("service.zig");

fn put(comptime T: type, out: []u8, at: usize, value: T) void {
    std.mem.writeInt(T, out[at..][0..@sizeOf(T)], value, .little);
}

test "ping and pong match independent TL wire bytes" {
    const expected_ping = [_]u8{ 0xec, 0x77, 0xbe, 0x7a, 8, 7, 6, 5, 4, 3, 2, 1 };
    var output: [12]u8 = undefined;
    const encoded = try service.encode(.{ .ping = 0x0102030405060708 }, &output, .{});
    try std.testing.expectEqualSlices(u8, &expected_ping, encoded);
    const decoded = try service.decode(&expected_ping, .{});
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), decoded.ping);

    const expected_pong = [_]u8{ 0xc5, 0x73, 0x77, 0x34, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0 };
    var pong_out: [20]u8 = undefined;
    const pong_wire = try service.encode(.{ .pong = .{ .msg_id = 1, .ping_id = 2 } }, &pong_out, .{});
    try std.testing.expectEqualSlices(u8, &expected_pong, pong_wire);
    const pong = try service.decode(&expected_pong, .{});
    try std.testing.expectEqual(@as(u64, 2), pong.pong.ping_id);
}

test "ack uses boxed vector while containers use bare count and bounded borrowed entries" {
    const ack_expected = [_]u8{ 0x59, 0xb4, 0xd6, 0x62, 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0 };
    var ack_out: [24]u8 = undefined;
    const ack = try service.encodeAck(&.{0x11223344}, &ack_out, .{});
    try std.testing.expectEqualSlices(u8, &ack_expected, ack);
    const decoded_ack = try service.decode(&ack_expected, .{});
    try std.testing.expectEqual(@as(u64, 0x11223344), decoded_ack.msgs_ack.at(0));

    var container_wire: [36]u8 = undefined;
    put(u32, &container_wire, 0, 0x73f1f8dc);
    put(i32, &container_wire, 4, 1); // bare count, deliberately no vector constructor
    put(u64, &container_wire, 8, 0x1234);
    put(i32, &container_wire, 16, 1);
    put(i32, &container_wire, 20, 12);
    put(u32, &container_wire, 24, 0x7abe77ec);
    put(u64, &container_wire, 28, 0x8877665544332211);
    const container = try service.decode(&container_wire, .{});
    var iterator = container.msg_container.iterator();
    const inner = (try iterator.next()).?;
    try std.testing.expectEqual(@as(u64, 0x1234), inner.message_id);
    try std.testing.expectEqual(@as(i32, 1), inner.sequence_no);
    try std.testing.expectEqualSlices(u8, container_wire[24..36], inner.body);
    try std.testing.expect((try iterator.next()) == null);
}

test "unsupported constructors and malformed lengths, nesting and trailing data reject" {
    const unsupported = [_]u8{ 0, 0, 0, 0 };
    try std.testing.expectError(error.UnsupportedConstructor, service.decode(&unsupported, .{}));
    const short_ping = [_]u8{ 0xec, 0x77, 0xbe, 0x7a, 0, 0, 0, 0 };
    try std.testing.expectError(error.EndOfInput, service.decode(&short_ping, .{}));
    const trailing_ping = [_]u8{ 0xec, 0x77, 0xbe, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expectError(error.TrailingData, service.decode(&trailing_ping, .{}));

    var malformed: [32]u8 = undefined;
    put(u32, &malformed, 0, 0x73f1f8dc);
    put(i32, &malformed, 4, 1);
    put(u64, &malformed, 8, 1);
    put(i32, &malformed, 16, 0);
    put(i32, &malformed, 20, 4);
    put(u32, &malformed, 24, 0x73f1f8dc);
    try std.testing.expectError(error.NestedContainer, service.decode(&malformed, .{}));

    put(i32, &malformed, 20, 3);
    try std.testing.expectError(error.InvalidBodyLength, service.decode(&malformed, .{}));
    put(i32, &malformed, 20, 12);
    put(u32, &malformed, 24, 0x7abe77ec);
    try std.testing.expectError(error.EndOfInput, service.decode(&malformed, .{}));

    var count_only: [8]u8 = undefined;
    put(u32, &count_only, 0, 0x73f1f8dc);
    put(i32, &count_only, 4, -1);
    try std.testing.expectError(error.InvalidLength, service.decode(&count_only, .{}));
}

test "rpc_result embeds an opaque object without a TL bytes header" {
    const golden = [_]u8{
        0x01, 0x6d, 0x5c, 0xf3, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0xb5, 0x75, 0x72, 0x99,
    };
    const decoded = (try service.decode(&golden, .{})).rpc_result;
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), decoded.request_message_id);
    try std.testing.expectEqual(@intFromPtr(golden[12..].ptr), @intFromPtr(decoded.result.ptr));
    var output: [16]u8 = @splat(0xa5);
    const encoded = try service.encode(.{ .rpc_result = decoded }, &output, .{});
    try std.testing.expectEqualSlices(u8, &golden, encoded);
    try std.testing.expectError(error.InvalidBodyLength, service.decode(golden[0..12], .{}));
    try std.testing.expectError(error.LengthLimit, service.decode(&golden, .{ .max_body_bytes = 15 }));

    @memset(&output, 0xa5);
    try std.testing.expectError(error.NoSpace, service.encode(.{ .rpc_result = decoded }, output[0..15], .{}));
    for (output) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
    try std.testing.expectError(error.InvalidBodyLength, service.encode(.{ .rpc_result = .{ .request_message_id = 4, .result = &.{} } }, &output, .{}));
    try std.testing.expectError(error.InvalidBodyLength, service.encode(.{ .rpc_result = .{ .request_message_id = 4, .result = &.{ 1, 2, 3, 4, 5 } } }, &output, .{}));
    try std.testing.expectError(error.OverlappingBuffers, service.encode(.{ .rpc_result = .{ .request_message_id = 4, .result = output[12..] } }, &output, .{}));
}
