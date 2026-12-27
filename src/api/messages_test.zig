const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const messages = @import("messages.zig");

test "text send request matches independent wire bytes including stable random ID" {
    var storage: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    const request: messages.SendMessage = .{
        .peer = .{ .user = .{ .id = 42, .access_hash = -1 } },
        .message = "Hi",
        .random_id = 0x0102030405060708,
        .no_webpage = true,
        .silent = true,
    };
    try request.encode(&writer);
    const expected = [_]u8{
        0x62, 0x8f, 0xf4, 0xfe, 34,  0,   0,   0,
        0x4c, 0xa5, 0xe8, 0xdd, 42,  0,   0,   0,
        0,    0,    0,    0,    255, 255, 255, 255,
        255,  255,  255,  255,  2,   'H', 'i', 0,
        8,    7,    6,    5,    4,   3,   2,   1,
    };
    try std.testing.expectEqualSlices(u8, &expected, try writer.written());
    writer.position = 0;
    try request.encode(&writer);
    try std.testing.expectEqualSlices(u8, &expected, try writer.written());
    writer.position = 0;
    var invalid = request;
    invalid.random_id = 0;
    try std.testing.expectError(error.InvalidLength, invalid.encode(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
    for ([_]messages.InputPeer{ .self, .{ .chat = 3 }, .{ .channel = .{ .id = 4, .access_hash = 5 } } }) |peer| {
        writer.position = 0;
        try peer.encode(&writer);
    }
}

test "reply query adds only the same-dialog target and preserves send options" {
    const text: messages.SendMessage = .{
        .peer = .{ .chat = 12 },
        .message = "reply",
        .random_id = -91,
        .silent = true,
        .no_webpage = true,
    };
    var storage: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try (try text.query(45)).encode(&writer);
    const decoded = try api.full.MessagesSendMessage.decode(try writer.written(), .{});
    try std.testing.expectEqual(@as(u32, 35), decoded.flags);
    try std.testing.expect(decoded.silent and decoded.no_webpage);
    try std.testing.expectEqual(@as(i64, 12), decoded.peer.inputPeerChat.chat_id);
    try std.testing.expectEqual(text.random_id, decoded.random_id);
    try std.testing.expectEqualStrings(text.message, decoded.message);
    const target = decoded.reply_to.?.inputReplyToMessage;
    try std.testing.expectEqual(@as(u32, 0), target.flags);
    try std.testing.expectEqual(@as(i32, 45), target.reply_to_msg_id);
    try std.testing.expect((try text.query(null)).reply_to == null);
    try std.testing.expectError(error.InvalidLength, text.query(0));
    try std.testing.expectError(error.InvalidLength, text.query(-1));
}

test "selected sent and incoming short updates validate fields and optional entities" {
    var storage: [128]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, api.constructor_ids.updateShortSentMessage);
    try w.writeInt(u32, 2 | 128 | (1 << 25));
    for ([_]i32{ 41, 10, 1, 1000 }) |value| try w.writeInt(i32, value);
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.messageEntityBold);
    try w.writeInt(i32, 0);
    try w.writeInt(i32, 2);
    try w.writeInt(i32, 60);
    const body = try w.written();
    const sent = (try messages.Updates.decode(body, .{})).short_sent_message;
    try std.testing.expect(sent.out);
    try std.testing.expectEqual(@as(i32, 41), sent.id);
    try std.testing.expectEqual(@as(i32, 10), sent.pts);
    try std.testing.expectEqual(@as(?i32, 60), sent.ttl_period);
    var entities = sent.entities.?.iterator();
    try std.testing.expectEqual(@as(i32, 2), (try entities.next()).?.messageEntityBold.length);
    for (0..body.len) |len| try std.testing.expectError(error.EndOfInput, messages.Updates.decode(body[0..len], .{}));
    try std.testing.expectError(error.LengthLimit, messages.Updates.decode(body, .{ .max_vector_items = 0 }));
    storage[4] |= 1 << 6; // Undefined short-sent flag; media bit 9 is supported.
    try std.testing.expectError(error.UnknownFlags, messages.Updates.decode(body, .{}));
    w.position = 0;
    try w.writeInt(u32, api.constructor_ids.updateShortMessage);
    try w.writeInt(u32, 2048 | 8192);
    try w.writeInt(i32, 42);
    try w.writeInt(i64, 123);
    try w.writeString("Hi");
    for ([_]i32{ 11, 1, 1001 }) |value| try w.writeInt(i32, value);
    try w.writeInt(i64, 456);
    const incoming = (try messages.Updates.decode(try w.written(), .{})).short_message;
    try std.testing.expect(!incoming.out and incoming.silent);
    try std.testing.expectEqual(@as(i64, 123), incoming.user_id);
    try std.testing.expectEqual(@as(?i64, 456), incoming.via_bot_id);
    try std.testing.expectEqualStrings("Hi", incoming.message);
    try std.testing.expect(messages.Updates.decode(&.{ 0x7e, 0xaf, 0x17, 0xe3 }, .{}) catch unreachable == .too_long);
}

test "message response limits raise only the UTF-8 string bound" {
    const expected: api.ResponseLimits = .{ .max_string_bytes = 16 * 1024 };
    try std.testing.expectEqualDeep(expected, messages.response_limits);

    const words: [1024][4]u8 = @splat("\u{20000}".*);
    const text = std.mem.asBytes(&words);
    var storage: [4096 + 64]u8 = undefined;
    for ([_][]const u8{ text, text ++ "x" }) |body| {
        var writer: tl.Writer = .{ .output = &storage };
        try writer.writeInt(u32, api.constructor_ids.updateShortMessage);
        try writer.writeInt(u32, 0);
        try writer.writeInt(i32, 42);
        try writer.writeInt(i64, 123);
        try writer.writeString(body);
        for ([_]i32{ 11, 1, 1001 }) |value| try writer.writeInt(i32, value);
        const wire = try writer.written();

        if (body.len == 4096) {
            const decoded = try messages.Updates.decode(wire, .{});
            try std.testing.expectEqualStrings(body, decoded.short_message.message);
        } else {
            try std.testing.expectError(error.LengthLimit, messages.Updates.decode(wire, .{}));
        }
        const decoded = try messages.Updates.decode(wire, messages.response_limits);
        try std.testing.expectEqualStrings(body, decoded.short_message.message);
    }
}

test "updates state and getState have exact wire contracts" {
    var storage: [32]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try (messages.GetState{}).encode(&w);
    try std.testing.expectEqualSlices(u8, &.{ 0x2a, 0x88, 0xd4, 0xed }, try w.written());
    w.position = 0;
    try w.writeInt(u32, api.constructor_ids.@"updates.state");
    for ([_]i32{ 10, 20, 1000, 30, 2 }) |v| try w.writeInt(i32, v);
    const state = try messages.State.decode(try w.written(), .{});
    try std.testing.expectEqual(@as(i32, 10), state.pts);
    try std.testing.expectEqual(@as(i32, 20), state.qts);
    try std.testing.expectEqual(@as(i32, 30), state.seq);
    for (0..24) |len| try std.testing.expectError(error.EndOfInput, messages.State.decode(storage[0..len], .{}));
    try w.writeInt(i32, 0);
    try std.testing.expectError(error.TrailingData, messages.State.decode(try w.written(), .{}));
}

test "text request keeps the 16KiB bound and generated encoding is transactional" {
    const text: [16384]u8 = @splat('a');
    var storage: [16448]u8 = undefined;
    const request: messages.SendMessage = .{ .peer = .{ .user = .{ .id = 42, .access_hash = 7 } }, .message = &text, .random_id = 11, .no_webpage = true, .silent = true };
    var writer: tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const decoded = try api.full.MessagesSendMessage.decode(try writer.written(), .{ .max_string_bytes = text.len });
    try std.testing.expectEqualStrings(&text, decoded.message);
    try std.testing.expectEqual(@as(i64, 42), decoded.peer.inputPeerUser.user_id);
    try std.testing.expect(decoded.no_webpage and decoded.silent);

    var oversized = request;
    oversized.message = &text ++ "x";
    const before = writer.position;
    try std.testing.expectError(error.LengthLimit, oversized.encode(&writer));
    try std.testing.expectEqual(before, writer.position);

    var short: [12]u8 = undefined;
    var limited: tl.Writer = .{ .output = &short };
    try limited.writeInt(u32, 17);
    try std.testing.expectError(error.NoSpace, request.encode(&limited));
    try std.testing.expectEqual(@as(usize, 4), limited.position);
    try std.testing.expectEqual(@as(u8, 17), short[0]);
}
