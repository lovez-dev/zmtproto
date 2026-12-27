const std = @import("std");
const history = @import("history.zig");
const api = @import("generated.zig");
const tl = @import("../tl/root.zig");
const response = @import("response_tl.zig");

const old: api.full.UpdatesState = .{
    .pts = 10,
    .qts = 0,
    .date = 1000,
    .seq = 2,
    .unread_count = 0,
};
const baseline: api.full.UpdatesState = .{
    .pts = 30,
    .qts = 0,
    .date = 1020,
    .seq = 5,
    .unread_count = 1,
};

fn empty(id: i32) api.full.Message {
    return .{ .messageEmpty = .{ .flags = 0, .id = id } };
}

fn page(items: []const api.full.Message) !history.Page {
    return .{
        .messages = try response.Vector(api.full.Message).fromSlice(items, .{}),
        .users = try response.Vector(api.full.User).fromSlice(&.{}, .{}),
    };
}

test "history requests match pinned layer 238 and remain atomic on short output" {
    var output: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try (history.Request{ .first_id = 41, .count = 2, .scope = .account }).encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    try std.testing.expectEqual(@as(u32, 0x63c66506), try reader.readInt(u32));
    try std.testing.expectEqual(@as(u32, 2), try reader.readVectorHeader(8));
    try std.testing.expectEqual(@as(u32, 0xa676a322), try reader.readInt(u32));
    try std.testing.expectEqual(@as(i32, 41), try reader.readInt(i32));
    try std.testing.expectEqual(@as(u32, 0xa676a322), try reader.readInt(u32));
    try std.testing.expectEqual(@as(i32, 42), try reader.readInt(i32));
    try reader.finish();

    writer.position = 0;
    try (history.Request{
        .first_id = 9,
        .count = 1,
        .scope = .{ .channel = .{ .id = 77, .access_hash = 88 } },
    }).encode(&writer);
    const channel = try api.full.ChannelsGetMessages.decode(try writer.written(), .{});
    try std.testing.expectEqual(@as(i64, 77), channel.channel.inputChannel.channel_id);
    try std.testing.expectEqual(@as(i64, 88), channel.channel.inputChannel.access_hash);
    var channel_ids = channel.id.iterator();
    try std.testing.expectEqual(@as(i32, 9), (try channel_ids.next()).?.inputMessageID.id);

    writer = .{ .output = output[0..8] };
    const request: history.Request = .{ .first_id = 1, .count = 1, .scope = .account };
    try std.testing.expectError(error.NoSpace, request.encode(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
}

test "history wire distinguishes real text and deleted placeholders from missing IDs" {
    var output: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    // Independent layer-238 messages.messages, message and messageEmpty words.
    for ([_]u32{
        0x1d73e7ea, 0x1cb5c415, 2, 0x7600b9d3, 0, 0, 42,
        0x59511722, 100,        0, 1001,
    }) |word| {
        try writer.writeInt(u32, word);
    }
    try writer.writeString("restored text");
    for ([_]u32{ 0x90a6ca84, 0, 43, 0x1cb5c415, 0, 0x1cb5c415, 0, 0x1cb5c415, 0 }) |word| {
        try writer.writeInt(u32, word);
    }
    const body = try writer.written();
    const decoded = try history.Page.decode(body, .{});
    var iterator = decoded.messages.iterator();
    try std.testing.expectEqualStrings("restored text", (try iterator.next()).?.message.message);
    try std.testing.expectEqual(@as(i32, 43), (try iterator.next()).?.messageEmpty.id);
    var state: history.State = .{};
    try state.begin(old, baseline, .{ .from_id = 42, .through_id = 43 });
    try std.testing.expect(try state.advance(decoded));
    for (0..body.len) |end| {
        try std.testing.expectError(error.EndOfInput, history.Page.decode(body[0..end], .{}));
    }
}

test "history update conversion bounds multibyte text at 16 KiB" {
    const words: [4096][4]u8 = @splat("\u{20000}".*);
    const text = std.mem.asBytes(&words);
    var message: api.full.Message = .{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .id = 42,
        .peer_id = .{ .peerUser = .{ .user_id = 100 } },
        .date = 1001,
        .message = text,
    } };
    var storage: [16 * 1024 + 64]u8 = undefined;
    const update = try history.updateMessage(message, &storage);
    try std.testing.expectEqualStrings(text, update.text.message);

    for ([_][]const u8{ text ++ "x", text ++ "\u{20000}" }) |oversized| {
        message.message.message = oversized;
        try std.testing.expectError(error.LengthLimit, history.updateMessage(message, &storage));
    }
}

test "history resumes page boundaries and rejects missing duplicate and unrelated IDs" {
    var state: history.State = .{};
    try state.begin(old, baseline, .{ .from_id = 40, .through_id = 44, .page_size = 2 });
    const first = try page(&.{ empty(41), empty(40) });
    try std.testing.expect(!try state.advance(first));
    try std.testing.expectEqual(@as(i32, 42), (try state.next()).?.first_id);
    var output: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    var restored = try history.State.decodePrefix(&reader);
    try reader.finish();
    try std.testing.expectEqualDeep(state, restored);
    const before = restored;
    try std.testing.expectError(
        error.IncompleteHistoryPage,
        restored.advance(try page(&.{empty(42)})),
    );
    try std.testing.expectError(
        error.DuplicateHistoryMessage,
        restored.advance(try page(&.{ empty(42), empty(42) })),
    );
    try std.testing.expectError(
        error.UnexpectedHistoryMessage,
        restored.advance(try page(&.{ empty(42), empty(44) })),
    );
    try std.testing.expectEqualDeep(before, restored);
    try std.testing.expect(!try restored.advance(try page(&.{ empty(42), empty(43) })));
    const last = (try restored.next()).?;
    try std.testing.expectEqual(@as(i32, 44), last.first_id);
    try std.testing.expectEqual(@as(u8, 1), last.count);
    try std.testing.expect(try restored.advance(try page(&.{empty(44)})));
    try std.testing.expect((try restored.next()) == null);
    try std.testing.expectEqualDeep(old, restored.old);
    try std.testing.expectEqualDeep(baseline, restored.baseline);

    const wire = try writer.written();
    for (0..wire.len) |end| {
        reader = .{ .input = wire[0..end] };
        try std.testing.expectError(error.EndOfInput, history.State.decodePrefix(&reader));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
}

test "history accepts a larger qts target and roundtrips the finished v1 checkpoint" {
    var target = baseline;
    target.qts = 9;
    var state: history.State = .{};
    try state.begin(old, target, .{ .from_id = 1, .through_id = 1 });
    try std.testing.expectEqualDeep(old, state.old);
    try std.testing.expect(try state.advance(try page(&.{empty(1)})));
    try std.testing.expect(state.active);
    try std.testing.expectEqual(@as(i32, 0), state.old.qts);
    var output: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try state.encode(&writer);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, output[0..4], .little));
    var reader: tl.Reader = .{ .input = try writer.written() };
    const restored = try history.State.decodePrefix(&reader);
    try reader.finish();
    try std.testing.expectEqualDeep(state, restored);
    try std.testing.expect((try restored.next()) == null);
}

test "history refuses regressing qts and pts baselines invalid bounds and cross-channel pages" {
    var state: history.State = .{};
    var changed = baseline;
    var previous = old;
    previous.qts = 1;
    try std.testing.expectError(
        error.RegressingHistoryBaseline,
        state.begin(previous, changed, .{ .from_id = 1, .through_id = 1 }),
    );
    changed = baseline;
    changed.pts = 9;
    try std.testing.expectError(
        error.RegressingHistoryBaseline,
        state.begin(old, changed, .{ .from_id = 1, .through_id = 1 }),
    );
    try std.testing.expectError(
        error.InvalidHistoryBounds,
        state.begin(old, baseline, .{ .from_id = 0, .through_id = 1 }),
    );
    try std.testing.expectError(
        error.InvalidHistoryBounds,
        state.begin(old, baseline, .{ .from_id = 1, .through_id = 1_000_001 }),
    );
    try std.testing.expectError(
        error.InvalidHistoryBounds,
        state.begin(old, baseline, .{ .from_id = 1, .through_id = 1, .page_size = 9 }),
    );
    try std.testing.expect(!state.active);
    try state.begin(old, baseline, .{
        .from_id = 1,
        .through_id = 1,
        .scope = .{ .channel = .{ .id = 99, .access_hash = 12 } },
    });
    try std.testing.expectError(
        error.HistoryRecoveryActive,
        state.begin(old, baseline, .{ .from_id = 1, .through_id = 1 }),
    );
    const wrong = api.full.Message{ .messageEmpty = .{
        .flags = 1,
        .id = 1,
        .peer_id = .{ .peerChannel = .{ .channel_id = 100 } },
    } };
    try std.testing.expectError(error.UnexpectedHistoryPeer, state.advance(try page(&.{wrong})));
    try std.testing.expect(try state.advance(try page(&.{empty(1)})));
    state.clear();
    try std.testing.expect(!state.active);
    try std.testing.expect((try state.next()) == null);
}

test "user-only history pagination sends exclusive bounds and a descending offset" {
    var output: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try (history.GetHistory{
        .peer = .{ .chat = 99 },
        .before_id = 42,
        .min_id = 5,
        .max_id = 50,
        .limit = 8,
    }).encode(&writer);
    const request = try api.full.MessagesGetHistory.decode(try writer.written(), .{});
    try std.testing.expectEqual(@as(i32, 42), request.offset_id);
    try std.testing.expectEqual(@as(i32, 5), request.min_id);
    try std.testing.expectEqual(@as(i32, 50), request.max_id);
    try std.testing.expectEqual(@as(i32, 8), request.limit);
    try std.testing.expectEqual(@as(i32, 0), request.add_offset);
    try std.testing.expectEqual(@as(i64, 0), request.hash);
}

test "user history pager advances descending pages but rejects repeated IDs and enforces budget" {
    var pager: history.UserPager = .{
        .peer = .{ .chat = 99 },
        .min_id = 5,
        .max_id = 50,
        .page_size = 2,
        .max_pages = 3,
    };
    try std.testing.expect(!try pager.advance(try page(&.{ empty(49), empty(42) })));
    try std.testing.expectEqual(@as(i32, 42), (try pager.next()).?.before_id);
    const previous = pager;
    try std.testing.expectError(
        error.UnexpectedHistoryMessage,
        pager.advance(try page(&.{ empty(42), empty(41) })),
    );
    try std.testing.expectEqualDeep(previous, pager);
    try std.testing.expect(!try pager.advance(try page(&.{ empty(40), empty(30) })));
    try std.testing.expect(!try pager.advance(try page(&.{empty(20)})));
    try std.testing.expectError(error.HistoryPageBudgetExceeded, pager.next());

    var ending: history.UserPager = .{ .peer = .{ .chat = 99 }, .min_id = 5 };
    try std.testing.expect(try ending.advance(try page(&.{empty(6)})));
    try std.testing.expect((try ending.next()) == null);
    var empty_pager: history.UserPager = .{ .peer = .{ .chat = 99 } };
    try std.testing.expect(try empty_pager.advance(try page(&.{})));
}

test "history complete scan at maximum message ID does not overflow its durable cursor" {
    var state: history.State = .{};
    const last = std.math.maxInt(i32);
    try state.begin(old, baseline, .{ .from_id = last, .through_id = last });
    try std.testing.expect(try state.advance(try page(&.{empty(last)})));
    try std.testing.expectEqual(@as(i64, last) + 1, state.next_id);
    var output: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    const restored = try history.State.decodePrefix(&reader);
    try std.testing.expect(restored.finished());
    try std.testing.expect((try restored.next()) == null);
}

test "channel history wire retains pts and explicit placeholder identity" {
    var output: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    for ([_]u32{
        0xc776ba4e, 0, 77,         1,          0x1cb5c415, 1,
        0x90a6ca84, 1, 9,          0xa2a5371e, 99,         0,
        0x1cb5c415, 0, 0x1cb5c415, 0,          0x1cb5c415, 0,
    }) |word| {
        try writer.writeInt(u32, word);
    }
    const body = try writer.written();
    const decoded = try history.Page.decode(body, .{});
    try std.testing.expectEqual(@as(?i32, 77), decoded.channel_pts);
    var state: history.State = .{};
    try state.begin(old, baseline, .{
        .from_id = 9,
        .through_id = 9,
        .scope = .{ .channel = .{ .id = 99, .access_hash = 12 } },
    });
    try std.testing.expect(try state.advance(decoded));
    @memset(output[8..12], 0xff);
    try std.testing.expectError(error.InvalidHistoryChannelPts, history.Page.decode(body, .{}));
}
