const std = @import("std");
const zmt = @import("zmtproto");
const channels = @import("channels.zig");
const flow_module = @import("flow.zig");
const recovery = @import("recovery.zig");
const store = @import("store.zig");
const api = zmt.api;

fn messageWire(writer: *zmt.tl.Writer, channel_id: i64, id: i32, text: []const u8) !void {
    try writer.writeInt(u32, api.constructor_ids.message);
    try writer.writeInt(u32, 0);
    try writer.writeInt(u32, 0);
    try writer.writeInt(i32, id);
    try writer.writeInt(u32, api.constructor_ids.peerChannel);
    try writer.writeInt(i64, channel_id);
    try writer.writeInt(i32, 1001);
    try writer.writeString(text);
}

fn channelMessage(output: []u8, channel_id: i64, id: i32) !api.updates.Message {
    var writer: zmt.tl.Writer = .{ .output = output };
    try messageWire(&writer, channel_id, id, "channel text");
    var reader: zmt.tl.Reader = .{ .input = try writer.written() };
    return api.updates.Message.decodePrefix(&reader, .{});
}

fn snapshot(echo: bool) !recovery.Snapshot {
    return .{
        .flow = try flow_module.Flow.init(echo, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 3, .unread_count = 0 },
    };
}

fn page(
    output: []u8,
    id: i64,
    pts: i32,
    final: bool,
    message_id: ?i32,
) !api.channel_sync.Difference {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, api.constructor_ids.@"updates.channelDifference");
    try writer.writeInt(u32, @intFromBool(final));
    try writer.writeInt(i32, pts);
    try writer.writeVectorHeader(@intFromBool(message_id != null));
    if (message_id) |msg_id| try messageWire(&writer, id, msg_id, "channel text");
    for (0..3) |_| try writer.writeVectorHeader(0);
    return api.channel_sync.Difference.decode(try writer.written(), .{});
}

test "independent channel cursors paginate and recover a gap without touching global pts" {
    var value = try snapshot(true);
    defer value.clear();
    try value.configurePeers(
        .{ .channels = &.{ .{ .id = 11, .access_hash = 111 }, .{ .id = 12, .access_hash = 112 } } },
    );
    const global = value.updates.?;
    try std.testing.expectEqual(@as(i64, 11), value.channels.pending().?.id);
    const query = value.channels.pending().?.query();
    try std.testing.expectEqual(@as(i32, 1), query.pts);
    try std.testing.expectEqual(@as(i32, 8), query.limit);

    var bytes: [1024]u8 = undefined;
    try std.testing.expect(
        !try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 3, false, 42)),
    );
    try std.testing.expectEqual(@as(i32, 3), value.channels.pending().?.pts);
    try std.testing.expect(
        try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 4, true, 43)),
    );
    try std.testing.expectEqual(@as(i64, 12), value.channels.pending().?.id);
    try std.testing.expect(
        try value.channelDifference(std.testing.io, 12, try page(&bytes, 12, 90, true, 42)),
    );
    try std.testing.expectEqual(@as(usize, 3), value.flow.len);
    try std.testing.expectEqualDeep(global, value.updates.?);
    try std.testing.expect(value.channels.pending() == null);

    const message = try channelMessage(&bytes, 11, 44);
    try std.testing.expect(try value.ingest(std.testing.io, .{ .short = .{
        .date = 1002,
        .update = .{ .new_channel_message = .{ .message = message, .pts = 6, .pts_count = 1 } },
    } }));
    try std.testing.expectEqual(@as(i32, 4), value.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(i32, 90), value.channels.get(12).?.pts);
    try std.testing.expectEqual(@as(i64, 11), value.channels.pending().?.id);
    try std.testing.expectEqual(@as(usize, 3), value.flow.len);
    try std.testing.expect(
        try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 6, true, 44)),
    );
    try std.testing.expectEqual(@as(usize, 4), value.flow.len);
    try std.testing.expect(
        try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 6, true, 44)),
    );
    try std.testing.expectEqual(@as(usize, 4), value.flow.len);
    try std.testing.expectEqual(@as(i32, 10), value.updates.?.pts);
}

test "whitelists route groups and channels and reject stale permissions after restart" {
    var flow = try flow_module.Flow.initWithConfig(true, 100, 200, .{
        .groups = &.{ 7, 8 },
        .channels = &.{.{ .id = 11, .access_hash = 111 }},
    });
    defer flow.clear();
    var bytes: [256]u8 = undefined;
    var message = try channelMessage(&bytes, 11, 42);
    try flow.message(std.testing.io, message);
    try std.testing.expectEqual(@as(i64, 11), (try flow.next()).?.peer.channel.id);
    message.text.peer_id = .{ .chat = 7 };
    try flow.message(std.testing.io, message);
    message.text.peer_id = .{ .chat = 8 };
    try flow.message(std.testing.io, message);
    message.text.peer_id = .{ .chat = 9 };
    try flow.message(std.testing.io, message);
    try std.testing.expectEqual(@as(usize, 3), flow.len);
    try std.testing.expectEqual(@as(usize, 1), flow.ignored);
    try std.testing.expectError(error.PendingPeerRemoved, flow.configure(.{}));
    try std.testing.expectEqual(@as(usize, 3), flow.targets_len);

    var private_only = try flow_module.Flow.init(true, 100, 200);
    defer private_only.clear();
    try private_only.message(std.testing.io, message);
    try std.testing.expectEqual(@as(usize, 0), private_only.len);
    try private_only.allowGroup(9);
    try std.testing.expectError(error.DuplicatePeer, private_only.allowGroup(9));
    try private_only.message(std.testing.io, message);
    try std.testing.expectEqual(@as(i64, 9), (try private_only.next()).?.peer.chat);
    message.text.flags = 1 << 1;
    message.text.id = 43;
    try private_only.message(std.testing.io, message);
    try std.testing.expectEqual(@as(usize, 1), private_only.len);
}

test "channel pages and copied effects survive restart and backpressure preserves the committed snapshot" {
    var value = try snapshot(true);
    defer value.clear();
    const config: flow_module.Config = .{ .channels = &.{.{ .id = 11, .access_hash = 111 }} };
    try value.configurePeers(config);
    var bytes: [1024]u8 = undefined;
    try std.testing.expect(
        !try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 2, false, 1)),
    );
    @memset(&bytes, 0xa5);
    var encoded: [65536]u8 = undefined;
    var restored = try store.decode(try store.encode(&value, &encoded));
    defer restored.clear();
    try std.testing.expectEqualStrings(
        "channel text",
        restored.flow.queue[0].text[0..restored.flow.queue[0].len],
    );
    try std.testing.expectEqual(@as(i32, 2), restored.channels.pending().?.pts);
    try std.testing.expectError(error.PendingPeerRemoved, restored.configurePeers(.{}));
    try restored.configurePeers(config);
    try std.testing.expectEqual(@as(i32, 2), restored.channels.pending().?.pts);
    for (2..9) |id| {
        _ = try restored.channelDifference(
            std.testing.io,
            11,
            try page(&bytes, 11, @intCast(id + 1), false, @intCast(id)),
        );
    }
    var candidate = restored;
    defer candidate.clear();
    try std.testing.expectError(
        error.ReplyQueueFull,
        candidate.channelDifference(std.testing.io, 11, try page(&bytes, 11, 10, true, 9)),
    );
    try std.testing.expectEqual(@as(i32, 9), restored.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(usize, 8), restored.flow.len);
    try std.testing.expectEqual(@as(i32, 8), restored.channels.get(11).?.last_message_id);
}

test "fresh qts and pts are consumed inside duplicate seq while sequence-only effects stay suppressed" {
    var value = try snapshot(true);
    defer value.clear();
    var bytes: [4096]u8 = undefined;
    const fixtures = recovery.MediaFixture;
    const body = try fixtures.envelope(&bytes, &.{
        .{ .kind = .text, .id = 42, .text = "hello" },
        .{ .kind = .vote, .id = 43, .qts = 1 },
    }, 11, 3);
    try std.testing.expect(
        try value.ingest(std.testing.io, try api.updates.Updates.decode(body, .{})),
    );
    try std.testing.expectEqual(@as(i32, 11), value.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 1), value.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 3), value.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
}

test "channel learning is whitelist bounded and rejects regressing duplicate and stalled recovery state" {
    var state: channels.State = .{};
    try state.watch(11, 0);
    state.learn(
        .{
            .channel = .{
                .flags = 0,
                .flags2 = 0,
                .id = 12,
                .access_hash = 99,
                .title = "other",
                .date = 1000,
                .participants_count = null,
            },
        },
    );
    try std.testing.expect(state.pending() == null);
    state.learn(
        .{
            .channel = .{
                .flags = 0,
                .flags2 = 0,
                .id = 11,
                .access_hash = 111,
                .title = "subscribed",
                .date = 1000,
                .participants_count = null,
            },
        },
    );
    try std.testing.expectEqual(@as(i64, 111), state.pending().?.access_hash);
    try std.testing.expect(
        try state.applyDifference(11, .{ .empty = .{ .final = true, .pts = 10, .timeout = 30 } }),
    );
    try std.testing.expectError(
        error.RegressingChannelState,
        state.applyDifference(11, .{ .empty = .{ .final = true, .pts = 9, .timeout = null } }),
    );
    try std.testing.expectError(
        error.StalledChannelDifference,
        state.applyDifference(11, .{ .empty = .{ .final = false, .pts = 10, .timeout = null } }),
    );
    state.entries[1] = state.entries[0];
    state.len = 2;
    try std.testing.expectError(error.DuplicateChannel, state.validate());
    state.len = 1;
    state.entries[0].pts = -1;
    try std.testing.expectError(error.InvalidChannelState, state.validate());
}

test "v1 checkpoints migrate private queue and counters without losing saved cursor" {
    var bytes: [1024]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 1);
    const key_bytes: [256]u8 = @splat(9);
    const authorization: zmt.auth.saved.Authorization = .{
        .key = .{
            .bytes = key_bytes,
            .id = zmt.crypto.kdf.authKeyId(&key_bytes),
            .server_salt = 17,
            .dc = 2,
            .server_time = 1000,
        },
        .clock_offset_ns = 99,
    };
    try writer.writeInt(u32, 1);
    try writer.writeBytes(&authorization.key.bytes);
    try writer.writeInt(u64, authorization.key.id);
    try writer.writeInt(u64, authorization.key.server_salt);
    try writer.writeInt(i32, authorization.key.dc);
    try writer.writeInt(i32, authorization.key.server_time);
    try writer.writeInt(i64, authorization.clock_offset_ns);
    try writer.writeInt(u32, 1);
    for ([_]i32{ 10, 2, 1000, 3, 0 }) |word| try writer.writeInt(i32, word);
    try writer.writeInt(i64, 200);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i64, 100);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i64, 100);
    try writer.writeInt(i64, 7);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i32, 0);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i32, 42);
    try writer.writeInt(i64, 100);
    try writer.writeInt(i64, 77);
    try writer.writeBytes("hello");
    try writer.writeInt(u32, 1);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i32, 42);
    for ([_]u64{ 1, 2, 3 }) |count| try writer.writeInt(u64, count);
    var restored = try store.decode(try writer.written());
    defer restored.clear();
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), restored.updates.?.qts);
    try std.testing.expectEqual(@as(usize, 0), restored.channels.len);
    try std.testing.expectEqual(@as(usize, 0), restored.flow.targets_len);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("hello", restored.flow.queue[0].text[0..5]);
    try std.testing.expectError(error.SendOutcomeUnknown, restored.flow.next());
    var migrated: [4096]u8 = undefined;
    var again = try store.decode(try store.encode(&restored, &migrated));
    defer again.clear();
    try std.testing.expectEqualDeep(authorization, again.authorization.?);
    try std.testing.expectEqual(@as(i64, 77), again.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 3), again.flow.confirmed);
}

fn historyPage(
    output: []u8,
    channel_id: i64,
    first: i32,
    count: u8,
    missing: bool,
) !zmt.history.Page {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, api.constructor_ids.@"messages.channelMessages");
    try writer.writeInt(u32, 0);
    try writer.writeInt(i32, 99);
    try writer.writeInt(i32, count);
    try writer.writeVectorHeader(count - @as(u8, @intFromBool(missing)));
    for (0..count - @as(u8, @intFromBool(missing))) |index| {
        try messageWire(&writer, channel_id, first + @as(i32, @intCast(index)), "history text");
    }
    for (0..3) |_| try writer.writeVectorHeader(0);
    return zmt.history.Page.decode(try writer.written(), .{});
}

fn tooLong(
    blank: api.channel_sync.Difference.Page,
    id: i64,
    top: i32,
    pts: i32,
) api.channel_sync.Difference {
    return .{ .too_long = .{
        .final = true,
        .timeout = null,
        .dialog = .{
            .peer = .{ .channel = id },
            .top_message = top,
            .pts = pts,
            .read_inbox_max_id = 0,
            .read_outbox_max_id = 0,
            .unread_count = 0,
        },
        .messages = blank.new_messages,
        .chats = blank.chats,
        .users = blank.users,
    } };
}

test "too-long channel pages rescan exact ID ranges and never adopt missing or unbounded history" {
    var value = try snapshot(false);
    defer value.clear();
    try value.configurePeers(.{ .channels = &.{.{ .id = 11, .access_hash = 111 }} });
    var bytes: [8192]u8 = undefined;
    const blank = (try page(&bytes, 11, 10, true, null)).complete;
    value.channels.get(11).?.initialized = true;
    try std.testing.expectError(
        error.ChannelHistoryBaselineRequired,
        value.channelDifference(std.testing.io, 11, tooLong(blank, 11, 19, 30)),
    );
    value.channels.get(11).?.last_message_id = 10;
    try std.testing.expectError(
        error.ChannelHistoryRangeLimit,
        value.channelDifference(std.testing.io, 11, tooLong(blank, 11, 5000, 30)),
    );
    try std.testing.expect(
        !try value.channelDifference(std.testing.io, 11, tooLong(blank, 11, 19, 30)),
    );
    try std.testing.expectEqual(@as(i32, 1), value.channels.get(11).?.pts);
    try std.testing.expect(value.channels.pending() == null);
    const query = value.channels.pendingHistory().?.query();
    try std.testing.expectEqual(@as(i32, 11), query.first_id);
    try std.testing.expectEqual(@as(u8, 8), query.count);
    try std.testing.expectEqual(@as(i64, 11), query.scope.channel.id);
    try std.testing.expectError(
        error.IncompleteHistoryPage,
        value.channelHistory(std.testing.io, 11, try historyPage(&bytes, 11, 11, 8, true)),
    );
    try std.testing.expectEqual(@as(i32, 11), value.channels.pendingHistory().?.first_id);
    try std.testing.expect(
        !try value.channelHistory(std.testing.io, 11, try historyPage(&bytes, 11, 11, 8, false)),
    );
    try std.testing.expectEqual(@as(i32, 1), value.channels.get(11).?.pts);
    var saved: [65536]u8 = undefined;
    var restored = try store.decode(try store.encode(&value, &saved));
    defer restored.clear();
    try std.testing.expectEqual(@as(i32, 19), restored.channels.pendingHistory().?.first_id);
    try std.testing.expectEqual(@as(u8, 1), restored.channels.pendingHistory().?.count);
    try std.testing.expect(
        try restored.channelHistory(std.testing.io, 11, try historyPage(&bytes, 11, 19, 1, false)),
    );
    try std.testing.expectEqual(@as(i32, 30), restored.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(i32, 19), restored.channels.get(11).?.last_message_id);
    try std.testing.expectEqual(@as(usize, 9), restored.flow.received);
    try std.testing.expectEqual(@as(i64, 11), restored.channels.pending().?.id);
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
}

test "group-only echo does not accept private peers without explicit private permission" {
    var flow = try flow_module.Flow.initWithConfig(true, null, 200, .{ .groups = &.{7} });
    defer flow.clear();
    var bytes: [256]u8 = undefined;
    var message = try channelMessage(&bytes, 11, 42);
    message.text.peer_id = .{ .user = 100 };
    try flow.message(std.testing.io, message);
    try std.testing.expectEqual(@as(usize, 0), flow.len);
    try std.testing.expectEqual(@as(usize, 1), flow.ignored);
}

test "channel page budget and malformed checkpoint entries fail closed" {
    var state: channels.State = .{};
    try state.watch(11, 111);
    state.get(11).?.pages = channels.max_pages;
    try std.testing.expectError(
        error.ChannelPageLimit,
        state.applyDifference(11, .{ .empty = .{ .final = true, .pts = 10, .timeout = null } }),
    );
    var value = try snapshot(false);
    defer value.clear();
    try value.configurePeers(.{ .channels = &.{.{ .id = 11, .access_hash = 111 }} });
    value.channels.entries[1] = value.channels.entries[0];
    value.channels.len = 2;
    var bytes: [65536]u8 = undefined;
    try std.testing.expectError(error.DuplicateChannel, store.encode(&value, &bytes));
    value.channels.len = 1;
    value.channels.entries[0].rescan_pts = 20;
    value.channels.entries[0].rescan_top = 10;
    value.channels.entries[0].last_message_id = 10;
    try std.testing.expectError(error.InvalidChannelState, store.encode(&value, &bytes));
}

fn inlineQuery(id: i64, actor: i64, text: []const u8) api.full.Update {
    return .{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = id,
        .user_id = actor,
        .query = text,
        .offset = "",
    } };
}

fn actionEnvelope(output: []u8, action: api.full.Update, seq: i32) !api.updates.Updates {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, api.constructor_ids.updates);
    try writer.writeVectorHeader(1);
    try action.encode(&writer);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 1001);
    try writer.writeInt(i32, seq);
    return api.updates.Updates.decode(try writer.written(), .{});
}

fn actionDifference(output: []u8, action: api.full.Update, channel: bool) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    if (channel) {
        try writer.writeInt(u32, api.constructor_ids.@"updates.channelDifference");
        try writer.writeInt(u32, 1);
        try writer.writeInt(i32, 2);
        try writer.writeVectorHeader(0);
    } else {
        try writer.writeInt(u32, api.constructor_ids.@"updates.difference");
        try writer.writeInt(u32, 0); // flags: no topics
        try writer.writeVectorHeader(0);
        try writer.writeVectorHeader(0);
    }
    try writer.writeVectorHeader(1);
    try action.encode(&writer);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    if (!channel) {
        try writer.writeInt(u32, api.constructor_ids.@"updates.state");
        for ([_]i32{ 11, 0, 1001, 5, 0 }) |word| try writer.writeInt(i32, word);
    }
    return writer.written();
}

test "interactive actions collect only applied sequence events and authoritative difference pages" {
    var value = try snapshot(false);
    defer value.clear();
    var bytes: [2048]u8 = undefined;
    try std.testing.expect(
        try value.ingest(
            std.testing.io,
            try actionEnvelope(&bytes, inlineQuery(1, 100, "default disabled"), 4),
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), value.actions.len);
    value.actions_enabled = true;
    try std.testing.expect(
        try value.ingest(
            std.testing.io,
            try actionEnvelope(&bytes, inlineQuery(1, 100, "duplicate seq"), 4),
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), value.actions.len);
    try std.testing.expect(
        try value.ingest(
            std.testing.io,
            try actionEnvelope(&bytes, inlineQuery(1, 100, "owned live"), 5),
        ),
    );
    try std.testing.expectEqual(@as(usize, 1), value.actions.len);
    try std.testing.expect(
        !try value.ingest(
            std.testing.io,
            try actionEnvelope(&bytes, inlineQuery(2, 100, "seq gap"), 7),
        ),
    );
    try std.testing.expectEqual(@as(usize, 1), value.actions.len);
    const global_page = try api.update_sync.Difference.decode(
        try actionDifference(&bytes, inlineQuery(2, 100, "owned difference"), false),
        .{},
    );
    try std.testing.expect(try value.difference(std.testing.io, global_page));
    try std.testing.expectEqual(@as(usize, 2), value.actions.len);
    try value.configurePeers(.{ .channels = &.{.{ .id = 11, .access_hash = 111 }} });
    const channel_page = try api.channel_sync.Difference.decode(
        try actionDifference(&bytes, inlineQuery(3, 100, "owned channel"), true),
        .{},
    );
    try std.testing.expect(try value.channelDifference(std.testing.io, 11, channel_page));
    try std.testing.expectEqual(@as(usize, 3), value.actions.len);
    @memset(&bytes, 0xa5);
    try std.testing.expectEqualStrings(
        "owned live",
        value.actions.queue[0].request.text[0..value.actions.queue[0].request.len],
    );
    try std.testing.expectEqualStrings(
        "owned difference",
        value.actions.queue[1].request.text[0..value.actions.queue[1].request.len],
    );
    try std.testing.expectEqualStrings(
        "owned channel",
        value.actions.queue[2].request.text[0..value.actions.queue[2].request.len],
    );
}

test "checkpoint owns actions and history but restores interactive mode and RPC IDs as transient" {
    var value = try snapshot(false);
    defer value.clear();
    value.actions_enabled = true;
    var incoming: [2048]u8 = undefined;
    try std.testing.expect(
        try value.ingest(
            std.testing.io,
            try actionEnvelope(&incoming, inlineQuery(1, 100, "saved query"), 4),
        ),
    );
    try value.actions.sent(4);
    var baseline = value.updates.?;
    baseline.pts = 20;
    baseline.seq = 5;
    try value.history.begin(value.updates.?, baseline, .{
        .from_id = 11,
        .through_id = 19,
        .scope = .{ .channel = .{ .id = 11, .access_hash = 111 } },
    });
    @memset(&incoming, 0);
    var bytes: [65536]u8 = undefined;
    var restored = try store.decode(try store.encode(&value, &bytes));
    defer restored.clear();
    @memset(&bytes, 0xa5);
    try std.testing.expect(!restored.actions_enabled);
    try std.testing.expect(restored.actions.pending_id == null);
    try std.testing.expectEqual(@as(u64, 0), restored.actions.last_id);
    try std.testing.expectEqual(@as(usize, 1), restored.actions.len);
    try std.testing.expectEqualStrings(
        "saved query",
        restored.actions.pending().?.text[0..restored.actions.pending().?.len],
    );
    try std.testing.expectEqualDeep(value.history, restored.history);
    try std.testing.expectEqual(@as(i32, 11), (try restored.history.next()).?.first_id);
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    try std.testing.expectEqual(
        @as(i64, 111),
        (try restored.history.next()).?.scope.channel.access_hash,
    );
}

test "v2 checkpoints migrate with empty actions and history without enabling saved group permissions" {
    var value = try snapshot(false);
    defer value.clear();
    try value.configurePeers(.{ .groups = &.{7} });
    var bytes: [65536]u8 = undefined;
    const current = try store.encode(&value, &bytes);
    var extensions: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &extensions };
    try value.actions.encode(&writer);
    try value.history.encode(&writer);
    // With no channels, v4 has the same trailing sections as v3.
    bytes[0] = 2;
    var restored = try store.decode(bytes[0 .. current.len - (try writer.written()).len]);
    defer restored.clear();
    try std.testing.expectEqual(@as(usize, 0), restored.actions.len);
    try std.testing.expect(!restored.history.active and !restored.actions_enabled);
    try restored.configurePeers(.{});
    try std.testing.expect(!restored.flow.permits(.{ .kind = .group, .id = 7 }));
    try std.testing.expectEqual(@as(usize, 0), restored.flow.targets_len);
}

test "first explicit subscription starts now on too-long while established cursors cannot bootstrap again" {
    var value = try snapshot(true);
    defer value.clear();
    try value.configurePeers(.{ .channels = &.{.{ .id = 11, .access_hash = 111 }} });
    var saved: [65536]u8 = undefined;
    var restored = try store.decode(try store.encode(&value, &saved));
    defer restored.clear();
    try std.testing.expect(!restored.channels.get(11).?.initialized);
    var bytes: [1024]u8 = undefined;
    const old_messages = (try page(&bytes, 11, 30, true, 18)).complete;
    try std.testing.expect(
        try restored.channelDifference(std.testing.io, 11, tooLong(old_messages, 11, 19, 30)),
    );
    try std.testing.expect(restored.channels.get(11).?.initialized);
    try std.testing.expectEqual(@as(i32, 30), restored.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(i32, 19), restored.channels.get(11).?.last_message_id);
    try std.testing.expectEqual(@as(usize, 0), restored.flow.len);
    try std.testing.expectEqual(@as(usize, 0), restored.flow.received);
    try std.testing.expect(restored.channels.pendingHistory() == null);
    const next = try channelMessage(&bytes, 11, 20);
    try std.testing.expect(try restored.ingest(std.testing.io, .{ .short = .{
        .date = 1002,
        .update = .{ .new_channel_message = .{ .message = next, .pts = 31, .pts_count = 1 } },
    } }));
    try std.testing.expectEqual(@as(usize, 1), restored.flow.len);
    const blank = (try page(&bytes, 11, 31, true, null)).complete;
    try std.testing.expect(
        !try restored.channelDifference(std.testing.io, 11, tooLong(blank, 11, 25, 40)),
    );
    try std.testing.expectEqual(@as(i32, 31), restored.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(i32, 21), restored.channels.pendingHistory().?.first_id);
}

test "legacy v3 channel cursors are conservatively established and cannot silently start now" {
    var value = try snapshot(false);
    defer value.clear();
    try value.configurePeers(.{ .channels = &.{.{ .id = 11, .access_hash = 111 }} });
    var bytes: [65536]u8 = undefined;
    const current = try store.encode(&value, &bytes);
    bytes[0] = 3;
    // v4 appends one initialized word for each channel after the v3 sections.
    var restored = try store.decode(bytes[0 .. current.len - 4]);
    defer restored.clear();
    try std.testing.expect(restored.channels.get(11).?.initialized);
    try std.testing.expect(!restored.history.active and !restored.actions_enabled);
    var page_bytes: [1024]u8 = undefined;
    const blank = (try page(&page_bytes, 11, 30, true, null)).complete;
    try std.testing.expectError(
        error.ChannelHistoryBaselineRequired,
        restored.channelDifference(std.testing.io, 11, tooLong(blank, 11, 19, 30)),
    );
    try std.testing.expectEqual(@as(i32, 1), restored.channels.get(11).?.pts);
}

fn shortGroup(output: []u8, chat_id: i64, id: i32, pts: i32) !api.updates.Updates {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, api.constructor_ids.updateShortChatMessage);
    try writer.writeInt(u32, 0);
    try writer.writeInt(i32, id);
    try writer.writeInt(i64, 100);
    try writer.writeInt(i64, chat_id);
    try writer.writeString("group text");
    for ([_]i32{ pts, 1, 1001 }) |word| try writer.writeInt(i32, word);
    return api.updates.Updates.decode(try writer.written(), .{});
}

test "short group messages require the configured peer while their global pts stay contiguous" {
    var value = try snapshot(true);
    defer value.clear();
    try value.configurePeers(.{ .groups = &.{7} });
    var bytes: [256]u8 = undefined;
    try std.testing.expect(try value.ingest(std.testing.io, try shortGroup(&bytes, 7, 42, 11)));
    try std.testing.expectEqual(@as(i64, 7), (try value.flow.next()).?.peer.chat);
    try std.testing.expect(try value.ingest(std.testing.io, try shortGroup(&bytes, 8, 43, 12)));
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(@as(i32, 12), value.updates.?.pts);
    try std.testing.expect(try value.ingest(std.testing.io, try shortGroup(&bytes, 7, 43, 12)));
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    try std.testing.expectEqual(@as(usize, 1), value.flow.ignored);
}

test "live channel duplicates and too-long signals leave other channel and global cursors independent" {
    var value = try snapshot(true);
    defer value.clear();
    try value.configurePeers(.{ .channels = &.{
        .{ .id = 11, .access_hash = 111 },
        .{ .id = 12, .access_hash = 112 },
    } });
    var bytes: [1024]u8 = undefined;
    _ = try value.channelDifference(std.testing.io, 11, try page(&bytes, 11, 10, true, null));
    _ = try value.channelDifference(std.testing.io, 12, try page(&bytes, 12, 20, true, null));
    const message = try channelMessage(&bytes, 11, 42);
    var envelope: api.updates.Updates = .{ .short = .{
        .date = 1002,
        .update = .{ .new_channel_message = .{ .message = message, .pts = 11, .pts_count = 1 } },
    } };
    try std.testing.expect(try value.ingest(std.testing.io, envelope));
    try std.testing.expect(try value.ingest(std.testing.io, envelope));
    try std.testing.expectEqual(@as(usize, 1), value.flow.len);
    envelope.short.update.new_channel_message.message.text.peer_id = .{ .channel = 12 };
    envelope.short.update.new_channel_message.pts = 21;
    try std.testing.expect(try value.ingest(std.testing.io, envelope));
    try std.testing.expectEqual(@as(usize, 2), value.flow.len);
    envelope.short.update = .{ .channel_too_long = .{ .channel_id = 11, .pts = 100 } };
    try std.testing.expect(try value.ingest(std.testing.io, envelope));
    try std.testing.expectEqual(@as(i64, 11), value.channels.pending().?.id);
    try std.testing.expectEqual(@as(i32, 11), value.channels.get(11).?.pts);
    try std.testing.expectEqual(@as(i32, 21), value.channels.get(12).?.pts);
    try std.testing.expectEqual(@as(i32, 10), value.updates.?.pts);
    try std.testing.expectEqual(@as(usize, 2), value.flow.len);
}
