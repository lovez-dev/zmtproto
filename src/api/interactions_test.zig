const std = @import("std");
const interactions = @import("interactions.zig");
const full = @import("generated.zig").full;
const tl = @import("../tl/root.zig");
const testing = std.testing;

const FakeClient = struct {
    wire: [16384]u8 = undefined,
    wire_len: usize = 0,
    calls: usize = 0,
    deadline: u64 = 0,
    failure: ?error{ Timeout, Canceled, RpcError } = null,
    reply: ?[]const u8 = null,

    pub fn call(self: *FakeClient, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        self.calls += 1;
        self.deadline = deadline;
        var writer: tl.Writer = .{ .output = &self.wire };
        try query.encode(&writer);
        self.wire_len = writer.position;
        if (self.failure) |failure| return failure;
        var result: tl.Writer = .{ .output = output };
        if (self.reply) |reply| {
            if (output.len < reply.len) return error.NoSpace;
            @memcpy(output[0..reply.len], reply);
            return output[0..reply.len];
        }
        try result.writeInt(u32, if (@TypeOf(query).Result == bool) 0x997275b5 else 0xe317af7e);
        return result.written();
    }

    fn request(self: *const FakeClient, comptime T: type) !T {
        return T.decode(self.wire[0..self.wire_len], .{});
    }
};

fn text(value: []const u8) full.TextWithEntities {
    return .{ .text = value, .entities = .{ .count = 0, .limits = .{} } };
}

const answers = [_]full.PollAnswer{
    .{ .pollAnswer = .{ .flags = 0, .text = text("Yes"), .option = "y" } },
    .{ .pollAnswer = .{ .flags = 0, .text = text("No"), .option = "n" } },
};

fn poll() interactions.Poll {
    return .{
        .id = 77,
        .flags = 0,
        .question = text("Continue?"),
        .answers = .{ .count = 2, .limits = .{}, .values = &answers },
        .hash = 123456,
    };
}

test "poll creation executes sendMedia retaining random id and layer 238 poll hash" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    const query: interactions.CreatePoll = .{
        .peer = .self,
        .poll = poll(),
        .random_id = 998,
        .silent = true,
    };
    try testing.expect((try query.execute(&client, &output, 900)) == .updatesTooLong);
    const request = try client.request(full.MessagesSendMedia);
    try testing.expectEqual(@as(i64, 998), request.random_id);
    try testing.expect(request.silent);
    try testing.expectEqual(@as(i64, 123456), request.media.inputMediaPoll.poll.hash);
    try testing.expectEqualStrings("Continue?", request.media.inputMediaPoll.poll.question.text);
    try testing.expectEqual(@as(u64, 900), client.deadline);
    try testing.expectEqual(@as(usize, 1), client.calls);
}

test "quiz creation executes with correct answer indexes and solution" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    var quiz = poll();
    quiz.quiz = true;
    quiz.flags |= 8;
    const indexes = [_]i32{0};
    const query: interactions.CreatePoll = .{
        .peer = .self,
        .poll = quiz,
        .random_id = 9,
        .correct_answers = try interactions.Vector(i32).fromSlice(&indexes, .{}),
        .solution = "Yes",
        .solution_entities = .{ .count = 0, .limits = .{} },
    };
    _ = try query.execute(&client, &output, 100);
    const request = (try client.request(full.MessagesSendMedia)).media.inputMediaPoll;
    try testing.expect(request.poll.quiz);
    try testing.expectEqualStrings("Yes", request.solution.?);
    var values = request.correct_answers.?.iterator();
    try testing.expectEqual(@as(i32, 0), (try values.next()).?);
}

test "vote and withdrawal execute opaque options with exact message id" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    var option = [_]u8{ 0, 255 };
    var query: interactions.Vote = .{
        .peer = .{ .chat = 42 },
        .message_id = 80,
        .options = &.{&option},
    };
    _ = try query.execute(&client, &output, 300);
    const vote = try client.request(full.MessagesSendVote);
    try testing.expectEqual(@as(i32, 80), vote.msg_id);
    try testing.expectEqual(@as(i64, 42), vote.peer.inputPeerChat.chat_id);
    var options = vote.options.iterator();
    try testing.expectEqualSlices(u8, &option, (try options.next()).?);
    query.options = &.{};
    _ = try query.execute(&client, &output, 301);
    try testing.expectEqual(@as(u32, 0), (try client.request(full.MessagesSendVote)).options.count);
}

test "closing poll executes editMessage without changing original poll" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    const original = poll();
    const query: interactions.ClosePoll = .{ .peer = .self, .message_id = 7, .poll = original };
    _ = try query.execute(&client, &output, 200);
    const edit = try client.request(full.MessagesEditMessage);
    try testing.expectEqual(@as(i32, 7), edit.id);
    try testing.expect(edit.media.?.inputMediaPoll.poll.closed);
    try testing.expectEqual(@as(i64, 77), edit.media.?.inputMediaPoll.poll.id);
    try testing.expectEqual(@as(i64, 123456), edit.media.?.inputMediaPoll.poll.hash);
    try testing.expect(!original.closed);
}

test "poll results executes the pinned poll_hash field" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    const query: interactions.GetPollResults = .{
        .peer = .self,
        .message_id = 2,
        .poll_hash = -123,
    };
    _ = try query.execute(&client, &output, 400);
    const request = try client.request(full.MessagesGetPollResults);
    try testing.expectEqual(@as(i64, -123), request.poll_hash);
    try testing.expectEqual(@as(i32, 2), request.msg_id);
}

test "reaction add and remove execute complete reaction lists" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    var query: interactions.SetReactions = .{
        .peer = .self,
        .message_id = 3,
        .big = true,
        .reactions = &.{.{ .reactionEmoji = .{ .emoticon = "ok" } }},
    };
    _ = try query.execute(&client, &output, 500);
    const added = try client.request(full.MessagesSendReaction);
    try testing.expect(added.big);
    var values = added.reaction.?.iterator();
    try testing.expectEqualStrings("ok", (try values.next()).?.reactionEmoji.emoticon);
    query.reactions = &.{};
    query.big = false;
    _ = try query.execute(&client, &output, 501);
    const removed = try client.request(full.MessagesSendReaction);
    try testing.expectEqual(@as(u32, 0), removed.reaction.?.count);
}

test "interaction results retain multibyte text in updates" {
    const words: [1500][3]u8 = @splat("文".*);
    const update: full.Updates = .{ .updateShortMessage = .{
        .flags = 0,
        .id = 7,
        .user_id = 11,
        .message = std.mem.asBytes(&words),
        .pts = 2,
        .pts_count = 1,
        .date = 100,
    } };
    var wire: [5000]u8 = undefined;
    var writer: tl.Writer = .{ .output = &wire };
    try update.encode(&writer);
    var client: FakeClient = .{ .reply = try writer.written() };
    var output: [5000]u8 = undefined;
    const query: interactions.GetPollResults = .{ .peer = .self, .message_id = 2, .poll_hash = 1 };
    const result = try query.execute(&client, &output, 400);
    try testing.expectEqualStrings(std.mem.asBytes(&words), result.updateShortMessage.message);
}

test "callback and private inline answers execute and decode Bool" {
    var client: FakeClient = .{};
    var output: [128]u8 = undefined;
    const callback: interactions.AnswerCallback = .{ .query_id = -15, .message = "Done" };
    try testing.expect(try callback.execute(&client, &output, 600));
    const ack = try client.request(full.MessagesSetBotCallbackAnswer);
    try testing.expectEqual(@as(i64, -15), ack.query_id);
    try testing.expectEqualStrings("Done", ack.message.?);
    const inline_query: interactions.AnswerInline = .{ .query_id = 25, .results = &.{} };
    try testing.expect(try inline_query.execute(&client, &output, 601));
    const results = try client.request(full.MessagesSetInlineBotResults);
    try testing.expect(results.private);
    try testing.expectEqual(@as(i64, 25), results.query_id);
    try testing.expectEqual(@as(i32, 0), results.cache_time);
}

test "execute propagates timeout cancellation and RPC rejection without retry" {
    var client: FakeClient = .{ .failure = error.Timeout };
    var output: [128]u8 = undefined;
    const query: interactions.AnswerCallback = .{ .query_id = 10 };
    try testing.expectError(error.Timeout, query.execute(&client, &output, 700));
    try testing.expectEqual(@as(usize, 1), client.calls);
    client.failure = error.Canceled;
    try testing.expectError(error.Canceled, query.execute(&client, &output, 701));
    client.failure = error.RpcError;
    try testing.expectError(error.RpcError, query.execute(&client, &output, 702));
    try testing.expectEqual(@as(usize, 3), client.calls);
    try testing.expectError(error.InvalidDeadline, query.execute(&client, &output, 0));
    try testing.expectEqual(@as(usize, 3), client.calls);
}

test "execute rejects malformed responses and preserves BoolFalse" {
    var client: FakeClient = .{ .reply = &.{ 0x37, 0x97, 0x79, 0xbc } };
    var output: [128]u8 = undefined;
    const callback: interactions.AnswerCallback = .{ .query_id = 10 };
    try testing.expect(!try callback.execute(&client, &output, 100));
    client.reply = &.{ 0, 0, 0, 0 };
    try testing.expectError(error.UnexpectedConstructor, callback.execute(&client, &output, 100));
    client.reply = &.{ 0xb5, 0x75, 0x72, 0x99, 0, 0, 0, 0 };
    try testing.expectError(error.TrailingData, callback.execute(&client, &output, 100));
}

test "invalid operation and insufficient storage leave writer position unchanged" {
    var storage: [16]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    const invalid: interactions.CreatePoll = .{ .peer = .self, .poll = poll(), .random_id = 0 };
    try testing.expectError(error.InvalidLength, invalid.encode(&writer));
    const valid: interactions.CreatePoll = .{ .peer = .self, .poll = poll(), .random_id = 1 };
    try testing.expectError(error.NoSpace, valid.encode(&writer));
    try testing.expectEqual(@as(usize, 0), writer.position);
}
