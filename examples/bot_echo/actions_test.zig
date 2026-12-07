const std = @import("std");
const zmt = @import("zmtproto");
const actions = @import("actions.zig");
const tl = zmt.tl;
const full = zmt.api.full;
const testing = std.testing;
const accepted = zmt.mtproto.rpc.Outcome{ .success = &.{ 0xb5, 0x75, 0x72, 0x99 } };

fn collect(state: *actions.State, storage: []u8, value: full.Update, allowed: i64) !void {
    var writer: tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    try state.collect(.{ .other = .{ .bytes = try writer.written(), .limits = .{} } }, allowed);
}

fn inlineQuery(id: i64, actor: i64, query: []const u8) full.Update {
    return .{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = id,
        .user_id = actor,
        .query = query,
        .offset = "",
    } };
}

fn callback(id: i64, actor: i64) full.Update {
    return .{ .updateBotCallbackQuery = .{
        .flags = 1,
        .query_id = id,
        .user_id = actor,
        .peer = .{ .peerUser = .{ .user_id = actor } },
        .msg_id = 1,
        .chat_instance = 8,
        .data = "opaque-untrusted-command",
    } };
}

fn encoded(request: actions.Request, storage: []u8) ![]const u8 {
    var writer: tl.Writer = .{ .output = storage };
    try request.encode(&writer);
    return writer.written();
}

test "failed transport submissions consume the same process retry budget" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    try collect(&state, &incoming, callback(1, 7), 7);
    for (0..3) |index| {
        // This is the actual runtime order: checkpoint, attempt, preserve.
        var checkpoint: [4096]u8 = undefined;
        var writer: tl.Writer = .{ .output = &checkpoint };
        try state.encode(&writer);
        try state.submissionFailed();
        state.disconnected();
        try testing.expectEqual(@as(u32, @intCast(index + 1)), state.queue[0].attempts);
    }
    try testing.expect(state.blocked);
    try testing.expect(state.pending() == null);
    try testing.expectEqual(@as(usize, 1), state.len);
    try testing.expectError(error.InvalidSendState, state.submissionFailed());
}

test "default queue filters actors and ignores unrelated updates" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    try testing.expect(state.pending() == null);
    try collect(&state, &incoming, callback(1, 8), 7);
    try collect(&state, &incoming, inlineQuery(2, 8, "private"), 7);
    try state.collect(.{ .message_id = .{ .id = 1, .random_id = 2 } }, 7);
    try testing.expectEqual(@as(usize, 0), state.len);
    const unrelated: zmt.api.updates.Update = .{ .message_id = .{ .id = 1, .random_id = 2 } };
    try testing.expectError(error.InvalidActor, state.collect(unrelated, 0));
}

test "inline answers own query bytes and produce private results with stable IDs" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var wire: [2048]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(0xabc, 7, "hello"), 7);
    @memset(&incoming, 0);
    const request = state.pending().?;
    const bytes = try encoded(request, &wire);
    const result = try full.MessagesSetInlineBotResults.decode(bytes, .{});
    try testing.expect(result.private);
    try testing.expectEqual(@as(i64, 0xabc), result.query_id);
    try testing.expectEqual(@as(i32, 0), result.cache_time);
    var results = result.results.iterator();
    const article = (try results.next()).?.inputBotInlineResult;
    try testing.expectEqualStrings("echo-abc", article.id);
    try testing.expectEqualStrings("hello", article.send_message.inputBotInlineMessageText.message);
    try testing.expect(article.send_message.inputBotInlineMessageText.no_webpage);
    state.clear();
    // Request values do not retain pointers into State either.
    const second = try encoded(request, &wire);
    const second_result = try full.MessagesSetInlineBotResults.decode(second, .{});
    try testing.expectEqual(@as(i64, 0xabc), second_result.query_id);
}

test "both callback constructors acknowledge without interpreting payloads" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var wire: [2048]u8 = undefined;
    try collect(&state, &incoming, callback(5, 7), 7);
    const bytes = try encoded(state.pending().?, &wire);
    const ack = try full.MessagesSetBotCallbackAnswer.decode(bytes, .{});
    try testing.expectEqual(@as(i64, 5), ack.query_id);
    try testing.expect(ack.message == null and ack.url == null and !ack.alert);
    try state.sent(4);
    try testing.expect(try state.complete(4, accepted));
    try collect(&state, &incoming, .{ .updateInlineBotCallbackQuery = .{
        .flags = 0,
        .query_id = 6,
        .user_id = 7,
        .msg_id = .{ .inputBotInlineMessageID = .{ .dc_id = 2, .id = 9, .access_hash = 10 } },
        .chat_instance = 8,
    } }, 7);
    const inline_bytes = try encoded(state.pending().?, &wire);
    const inline_ack = try full.MessagesSetBotCallbackAnswer.decode(inline_bytes, .{});
    try testing.expectEqual(@as(i64, 6), inline_ack.query_id);
}

test "duplicate queries are ignored before submission and after confirmed checkpoint restore" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(1, 7, "first"), 7);
    try collect(&state, &incoming, inlineQuery(1, 7, "different duplicate"), 7);
    try testing.expectEqual(@as(usize, 1), state.len);
    try state.sent(4);
    try testing.expect(try state.complete(4, accepted));
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    var restored = try actions.decodePrefix(&reader);
    defer restored.clear();
    try reader.finish();
    @memset(&storage, 0);
    try collect(&restored, &incoming, inlineQuery(1, 7, "duplicate"), 7);
    try testing.expect(restored.pending() == null);
}

test "full queue does not consume a rejected event or poison duplicate detection" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    for (0..actions.capacity) |index| {
        try collect(&state, &incoming, callback(@intCast(index + 1), 7), 7);
    }
    try collect(&state, &incoming, callback(1, 7), 7);
    try testing.expectError(error.ActionQueueFull, collect(&state, &incoming, callback(99, 7), 7));
    try testing.expectEqual(actions.capacity, state.len);
    try state.sent(4);
    try testing.expect(try state.complete(4, accepted));
    try collect(&state, &incoming, callback(99, 7), 7);
    try testing.expectEqual(actions.capacity, state.len);
}

test "invalid query bounds fail atomically and empty inline queries have a usable answer" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    const long: [actions.max_query_bytes + 1]u8 = @splat('a');
    try testing.expectError(
        error.QueryTooLong,
        collect(&state, &incoming, inlineQuery(1, 7, &long), 7),
    );
    try testing.expectError(
        error.InvalidText,
        collect(&state, &incoming, inlineQuery(1, 7, &.{0xff}), 7),
    );
    try testing.expectError(error.InvalidAction, collect(&state, &incoming, callback(0, 7), 7));
    try testing.expectEqual(@as(usize, 0), state.len);
    try collect(&state, &incoming, inlineQuery(1, 7, ""), 7);
    var wire: [2048]u8 = undefined;
    const bytes = try encoded(state.pending().?, &wire);
    const result = try full.MessagesSetInlineBotResults.decode(bytes, .{});
    var values = result.results.iterator();
    const article = (try values.next()).?.inputBotInlineResult;
    try testing.expectEqualStrings("Echo", article.send_message.inputBotInlineMessageText.message);
}

test "only matching BoolTrue removes the head and stale replies never advance the queue" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    try collect(&state, &incoming, callback(1, 7), 7);
    try collect(&state, &incoming, callback(2, 7), 7);
    try state.sent(4);
    try testing.expect(!try state.complete(8, .{ .success = &.{} }));
    try testing.expectError(
        error.UnexpectedConstructor,
        state.complete(4, .{ .success = &.{ 0, 0, 0, 0 } }),
    );
    try testing.expectError(
        error.TrailingData,
        state.complete(4, .{ .success = &.{ 0xb5, 0x75, 0x72, 0x99, 0, 0, 0, 0 } }),
    );
    try testing.expectEqual(@as(usize, 2), state.len);
    try testing.expect(state.pending() == null);
    try testing.expect(try state.complete(4, accepted));
    try testing.expect(!try state.complete(4, accepted));
    try testing.expectEqual(@as(i64, 2), state.pending().?.query_id);
}

test "RPC rejection copies its diagnostic and remains blocked across disconnect and restore" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var diagnostic = [_]u8{ 'D', 'E', 'N', 'I', 'E', 'D' };
    try collect(&state, &incoming, callback(1, 7), 7);
    try state.sent(4);
    try testing.expectError(error.ActionRejected, state.complete(4, .{ .rpc_error = .{
        .code = 400,
        .message = &diagnostic,
    } }));
    @memset(&diagnostic, 0);
    state.disconnected();
    try testing.expectEqual(@as(usize, 1), state.len);
    try testing.expectEqual(@as(?i32, 400), state.rejected);
    try testing.expectEqualStrings("DENIED", state.error_message[0..state.error_message_len]);
    try testing.expect(state.pending() == null);
    var storage: [8192]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    var restored = try actions.decodePrefix(&reader);
    defer restored.clear();
    try testing.expect(restored.pending() == null);
    try testing.expectEqual(@as(?i32, 400), restored.rejected);
    try testing.expectEqualStrings("DENIED", restored.error_message[0..restored.error_message_len]);
}

test "BoolFalse retains rejected action without claiming confirmation" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    try collect(&state, &incoming, callback(1, 7), 7);
    try state.sent(4);
    try testing.expectError(
        error.ActionRejected,
        state.complete(4, .{ .success = &.{ 0x37, 0x97, 0x79, 0xbc } }),
    );
    try testing.expectEqual(@as(usize, 1), state.len);
    try testing.expect(state.pending() == null);
}

test "disconnect retries only query answers with three total submissions and unique RPC IDs" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    try collect(&state, &incoming, callback(1, 7), 7);
    try testing.expectError(error.InvalidSendState, state.sent(0));
    try testing.expectError(error.InvalidSendState, state.sent(1));
    try state.sent(4);
    try testing.expectError(error.InvalidSendState, state.sent(8));
    state.disconnected();
    try testing.expect(state.pending() != null);
    try testing.expect(!try state.complete(4, accepted));
    try testing.expectError(error.InvalidSendState, state.sent(4));
    try state.sent(8);
    state.disconnected();
    try state.sent(12);
    state.disconnected();
    try testing.expect(state.pending() == null);
    try testing.expectEqual(@as(usize, 1), state.len);
    try testing.expectError(error.InvalidSendState, state.sent(16));
}

test "write ahead checkpoint reservations bound repeated crashes before sent" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(1, 7, "durable"), 7);
    for (0..actions.max_attempts) |_| {
        try testing.expect(state.pending() != null);
        var writer: tl.Writer = .{ .output = &storage };
        try state.encode(&writer);
        var reader: tl.Reader = .{ .input = try writer.written() };
        const restored = try actions.decodePrefix(&reader);
        state.clear();
        state = restored;
    }
    try testing.expect(state.pending() == null);
    try testing.expectEqual(@as(usize, 1), state.len);
}

test "in flight checkpoint clears transient ID and copied query survives restored storage reuse" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    var wire: [2048]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(-1, 7, "restored"), 7);
    try state.sent(4);
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    var restored = try actions.decodePrefix(&reader);
    defer restored.clear();
    @memset(&storage, 0);
    try testing.expect(restored.pending_id == null);
    const bytes = try encoded(restored.pending().?, &wire);
    const result = try full.MessagesSetInlineBotResults.decode(bytes, .{});
    var values = result.results.iterator();
    const article = (try values.next()).?.inputBotInlineResult;
    try testing.expectEqualStrings("echo-ffffffffffffffff", article.id);
    const message = article.send_message.inputBotInlineMessageText.message;
    try testing.expectEqualStrings("restored", message);
}

test "checkpoint truncation and writer capacity failures preserve positions" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(1, 7, "checkpoint"), 7);
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    const bytes = try writer.written();
    for (0..bytes.len) |length| {
        var reader: tl.Reader = .{ .input = bytes[0..length] };
        try testing.expectError(error.EndOfInput, actions.decodePrefix(&reader));
        try testing.expectEqual(@as(usize, 0), reader.position);
    }
    var short: tl.Writer = .{ .output = storage[0..4] };
    try testing.expectError(error.NoSpace, state.encode(&short));
    try testing.expectEqual(@as(usize, 0), short.position);
}

test "checkpoint rejects unknown versions and excessive retry budgets" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    try collect(&state, &incoming, callback(1, 7), 7);
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    storage[0] = 0;
    try testing.expectError(error.InvalidActionCheckpoint, actions.decodePrefix(&reader));
    try testing.expectEqual(@as(usize, 0), reader.position);
    writer.position = 0;
    try state.encode(&writer);
    // Fixed header (20), vector header (8), kind (4), query ID (8), attempts (4).
    std.mem.writeInt(u32, storage[40..44], actions.max_attempts + 1, .little);
    try testing.expectError(error.InvalidActionCheckpoint, actions.decodePrefix(&reader));
    try testing.expectEqual(@as(usize, 0), reader.position);
}

test "applied event checkpoint drives a correlated RPC through a fake Client" {
    const Client = struct {
        wire: [2048]u8 = undefined,
        wire_len: usize = 0,
        deadline: u64 = 0,

        fn request(self: *@This(), query: anytype, deadline: u64) !u64 {
            self.deadline = deadline;
            var writer: tl.Writer = .{ .output = &self.wire };
            try query.encode(&writer);
            self.wire_len = writer.position;
            return 44;
        }
    };
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var checkpoint: [8192]u8 = undefined;
    var client: Client = .{};
    try collect(&state, &incoming, inlineQuery(19, 7, "workflow"), 7);
    var writer: tl.Writer = .{ .output = &checkpoint };
    try state.encode(&writer);
    const id = try client.request(state.pending().?, 1000);
    try state.sent(id);
    @memset(&incoming, 0);

    const request = try full.MessagesSetInlineBotResults.decode(
        client.wire[0..client.wire_len],
        .{},
    );
    try testing.expectEqual(@as(i64, 19), request.query_id);
    try testing.expect(request.private);
    try testing.expectEqual(@as(u64, 1000), client.deadline);
    try testing.expect(try state.complete(id, accepted));
    try testing.expect(state.pending() == null);
}

test "bounded completed history keeps chronological eviction after checkpoint restore" {
    var state: actions.State = .{};
    defer state.clear();
    var incoming: [2048]u8 = undefined;
    var storage: [8192]u8 = undefined;
    for (1..67) |index| {
        try collect(&state, &incoming, callback(@intCast(index), 7), 7);
        const id: u64 = @intCast(index * 4);
        try state.sent(id);
        try testing.expect(try state.complete(id, accepted));
    }
    var writer: tl.Writer = .{ .output = &storage };
    try state.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    var restored = try actions.State.decodePrefix(&reader);
    defer restored.clear();
    try collect(&restored, &incoming, callback(3, 7), 7);
    try testing.expect(restored.pending() == null);
    try collect(&restored, &incoming, callback(67, 7), 7);
    try restored.sent(1000);
    try testing.expect(try restored.complete(1000, accepted));
    try collect(&restored, &incoming, callback(3, 7), 7);
    try testing.expectEqual(@as(i64, 3), restored.pending().?.query_id);
}

test "clear wipes query text and diagnostics and resets the queue" {
    var state: actions.State = .{};
    var incoming: [2048]u8 = undefined;
    try collect(&state, &incoming, inlineQuery(1, 7, "private"), 7);
    state.clear();
    try testing.expect(state.pending() == null);
    try testing.expectEqual(@as(usize, 0), state.len);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&state), 0));
}
