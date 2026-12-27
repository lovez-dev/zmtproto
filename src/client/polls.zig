//! Text polls and quizzes. Layer 238 assigns opaque option bytes on the server.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const peers = @import("peers.zig");

fn plain(text: []const u8, limit: usize) !full.TextWithEntities {
    if (text.len == 0 or text.len > limit * 4 or std.mem.indexOfScalar(u8, text, 0) != null)
        return error.InvalidPollText;
    if (try std.unicode.utf8CountCodepoints(text) > limit) return error.InvalidPollText;
    return .{ .text = text, .entities = try full.Vector(full.MessageEntity).fromSlice(&.{}, .{}) };
}

pub const Send = struct {
    peer: zmt.api.messages.InputPeer,
    random_id: i64,
    question: []const u8,
    answers: []const []const u8,
    public_voters: bool = false,
    multiple_choice: bool = false,
    silent: bool = false,
    /// Nonempty zero-based indexes select quiz mode.
    correct_answers: []const i32 = &.{},
    solution: ?[]const u8 = null,

    pub fn encode(self: Send, writer: *zmt.tl.Writer) !void {
        try peers.validate(self.peer);
        if (self.random_id == 0) return error.InvalidRandomId;
        var answers: [12]full.PollAnswer = undefined;
        if (self.answers.len < 2 or self.answers.len > answers.len)
            return error.InvalidPollAnswers;
        const quiz = self.correct_answers.len != 0;
        if (self.correct_answers.len > self.answers.len or
            (!self.multiple_choice and self.correct_answers.len > 1))
            return error.InvalidQuiz;
        for (self.correct_answers, 0..) |index, i| {
            if (index < 0 or index >= self.answers.len or
                std.mem.indexOfScalar(i32, self.correct_answers[0..i], index) != null)
                return error.InvalidQuiz;
        }
        if (self.solution) |solution| {
            if (!quiz) return error.InvalidQuiz;
            _ = try plain(solution, 200);
        }
        for (self.answers, 0..) |answer, i| {
            answers[i] = .{ .inputPollAnswer = .{
                .flags = 0,
                .text = try plain(answer, 100),
            } };
        }

        var flags: u32 = 0;
        if (self.public_voters) flags |= 2;
        if (self.multiple_choice) flags |= 4;
        if (quiz) flags |= 8;
        const request: zmt.interactions.CreatePoll = .{
            .peer = self.peer,
            .random_id = self.random_id,
            .silent = self.silent,
            .poll = .{
                .id = 0,
                .hash = 0,
                .flags = flags,
                .public_voters = self.public_voters,
                .multiple_choice = self.multiple_choice,
                .quiz = quiz,
                .question = try plain(self.question, 300),
                .answers = try full.Vector(full.PollAnswer).fromSlice(
                    answers[0..self.answers.len],
                    .{},
                ),
            },
            .correct_answers = if (quiz)
                try full.Vector(i32).fromSlice(self.correct_answers, .{})
            else
                null,
            .solution = self.solution,
            .solution_entities = if (self.solution != null)
                try full.Vector(full.MessageEntity).fromSlice(&.{}, .{})
            else
                null,
        };
        try request.encode(writer);
    }
};

test "quiz uses input answers, zero-based indexes and explicit solution entities" {
    const request: Send = .{
        .peer = .self,
        .random_id = 76,
        .question = "Continue?",
        .answers = &.{ "Yes", "No" },
        .correct_answers = &.{0},
        .solution = "Yes",
    };
    var storage: [1024]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const query = try full.MessagesSendMedia.decode(try writer.written(), .{});
    const media = query.media.inputMediaPoll;
    try std.testing.expect(media.poll.quiz and media.poll.flags == 8);
    try std.testing.expectEqual(0, media.solution_entities.?.count);
    var answers = media.poll.answers.iterator();
    try std.testing.expectEqualStrings("Yes", (try answers.next()).?.inputPollAnswer.text.text);
    var correct = media.correct_answers.?.iterator();
    try std.testing.expectEqual(0, (try correct.next()).?);
}

test "poll validation rejects invalid answers before encoding" {
    var request: Send = .{
        .peer = .self,
        .random_id = 1,
        .question = "Choose",
        .answers = &.{"A"},
    };
    var storage: [512]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try std.testing.expectError(error.InvalidPollAnswers, request.encode(&writer));
    request.answers = &.{ "A", "B" };
    request.multiple_choice = true;
    for ([_][]const i32{ &.{-1}, &.{2}, &.{ 1, 1 } }) |indexes| {
        request.correct_answers = indexes;
        try std.testing.expectError(error.InvalidQuiz, request.encode(&writer));
    }
    try std.testing.expectEqual(0, writer.position);
}
