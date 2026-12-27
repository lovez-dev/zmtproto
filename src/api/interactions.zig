//! Layer-238 poll, reaction and Bot answer operations. Input slices and nested
//! schema views must remain valid through encode/execute. Results borrow output.
//! Serialize access to the Client; its deadline/cancellation policy applies.
//! Each execute performs exactly one call and never retries an ambiguous mutation.
const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");

pub const InputPeer = @import("messages.zig").InputPeer;
pub const Poll = api.full.Poll;
pub const PollAnswer = api.full.PollAnswer;
pub const Reaction = api.full.Reaction;
pub const InlineResult = api.full.InputBotInlineResult;
pub const Vector = response.Vector;

/// The caller generates and durably retains random_id before the first call.
/// Rich questions/answers and quiz solutions use the pinned schema types.
pub const CreatePoll = struct {
    peer: InputPeer,
    poll: Poll,
    random_id: i64,
    correct_answers: ?Vector(i32) = null,
    solution: ?[]const u8 = null,
    solution_entities: ?Vector(api.full.MessageEntity) = null,
    silent: bool = false,

    pub const Result = api.full.Updates;
    pub const execute = run;

    pub fn encode(self: CreatePoll, writer: *tl.Writer) response.Error!void {
        if (self.random_id == 0 or self.poll.closed) return error.InvalidLength;
        if (self.poll.question.text.len == 0 or self.poll.answers.count < 2) {
            return error.InvalidLength;
        }
        if (self.poll.answers.count > 12) return error.LengthLimit;
        if ((self.solution == null) != (self.solution_entities == null)) {
            return error.InvalidFlags;
        }
        try (api.full.MessagesSendMedia{
            .flags = if (self.silent) 1 << 5 else 0,
            .silent = self.silent,
            .peer = self.peer.toTl(),
            .media = .{ .inputMediaPoll = .{
                .flags = (if (self.correct_answers != null) @as(u32, 1) else 0) |
                    (if (self.solution != null) @as(u32, 2) else 0),
                .poll = self.poll,
                .correct_answers = self.correct_answers,
                .solution = self.solution,
                .solution_entities = self.solution_entities,
            } },
            .message = "",
            .random_id = self.random_id,
        }).encode(writer);
    }
};

/// Empty options withdraw the caller's vote. Options are opaque answer bytes.
pub const Vote = struct {
    peer: InputPeer,
    message_id: i32,
    options: []const []const u8,

    pub const Result = api.full.Updates;
    pub const execute = run;

    pub fn encode(self: Vote, writer: *tl.Writer) response.Error!void {
        if (self.message_id <= 0) return error.InvalidLength;
        if (self.options.len > 12) return error.LengthLimit;
        for (self.options) |option| {
            if (option.len == 0 or option.len > 100) return error.InvalidLength;
        }
        try (api.full.MessagesSendVote{
            .peer = self.peer.toTl(),
            .msg_id = self.message_id,
            .options = try Vector([]const u8).fromSlice(self.options, .{}),
        }).encode(writer);
    }
};

/// Pass the original poll from the message; its id/hash and rich fields survive.
pub const ClosePoll = struct {
    peer: InputPeer,
    message_id: i32,
    poll: Poll,

    pub const Result = api.full.Updates;
    pub const execute = run;

    pub fn encode(self: ClosePoll, writer: *tl.Writer) response.Error!void {
        if (self.message_id <= 0) return error.InvalidLength;
        var closed = self.poll;
        closed.closed = true;
        closed.flags |= 1;
        try (api.full.MessagesEditMessage{
            .flags = 1 << 14,
            .peer = self.peer.toTl(),
            .id = self.message_id,
            .media = .{ .inputMediaPoll = .{ .flags = 0, .poll = closed } },
        }).encode(writer);
    }
};

pub const GetPollResults = struct {
    peer: InputPeer,
    message_id: i32,
    poll_hash: i64,

    pub const Result = api.full.Updates;
    pub const execute = run;

    pub fn encode(self: GetPollResults, writer: *tl.Writer) response.Error!void {
        if (self.message_id <= 0) return error.InvalidLength;
        try (api.full.MessagesGetPollResults{
            .peer = self.peer.toTl(),
            .msg_id = self.message_id,
            .poll_hash = self.poll_hash,
        }).encode(writer);
    }
};

/// Sets the complete list of the caller's reactions, retaining any reactions the
/// application wants to keep. An empty list removes all of the caller's reactions.
/// Supports emoji and custom emoji via the generated Reaction union.
pub const SetReactions = struct {
    peer: InputPeer,
    message_id: i32,
    reactions: []const Reaction = &.{},
    big: bool = false,
    add_to_recent: bool = false,

    pub const Result = api.full.Updates;
    pub const execute = run;

    pub fn encode(self: SetReactions, writer: *tl.Writer) response.Error!void {
        if (self.message_id <= 0) return error.InvalidLength;
        if (self.reactions.len > 11) return error.LengthLimit;
        try (api.full.MessagesSendReaction{
            .flags = 1 | (if (self.big) @as(u32, 2) else 0) |
                (if (self.add_to_recent) @as(u32, 4) else 0),
            .big = self.big,
            .add_to_recent = self.add_to_recent,
            .peer = self.peer.toTl(),
            .msg_id = self.message_id,
            .reaction = try Vector(Reaction).fromSlice(self.reactions, .{}),
        }).encode(writer);
    }
};

/// With no message/url this acknowledges the query without a notification.
pub const AnswerCallback = struct {
    query_id: i64,
    message: ?[]const u8 = null,
    url: ?[]const u8 = null,
    alert: bool = false,
    cache_time: i32 = 0,

    pub const Result = bool;
    pub const execute = run;

    pub fn encode(self: AnswerCallback, writer: *tl.Writer) response.Error!void {
        if (self.query_id == 0 or self.cache_time < 0) return error.InvalidLength;
        if (self.message) |message| {
            if (message.len > 800) return error.LengthLimit;
            if (!std.unicode.utf8ValidateSlice(message)) return error.InvalidLength;
        }
        try (api.full.MessagesSetBotCallbackAnswer{
            .flags = (if (self.message != null) @as(u32, 1) else 0) |
                (if (self.alert) @as(u32, 2) else 0) |
                (if (self.url != null) @as(u32, 4) else 0),
            .query_id = self.query_id,
            .message = self.message,
            .url = self.url,
            .alert = self.alert,
            .cache_time = self.cache_time,
        }).encode(writer);
    }
};

pub const AnswerInline = struct {
    query_id: i64,
    results: []const InlineResult,
    private: bool = true,
    cache_time: i32 = 0,
    next_offset: ?[]const u8 = null,

    pub const Result = bool;
    pub const execute = run;

    pub fn encode(self: AnswerInline, writer: *tl.Writer) response.Error!void {
        if (self.query_id == 0 or self.cache_time < 0) return error.InvalidLength;
        if (self.results.len > 50) return error.LengthLimit;
        try (api.full.MessagesSetInlineBotResults{
            .flags = (if (self.private) @as(u32, 2) else 0) |
                (if (self.next_offset != null) @as(u32, 4) else 0),
            .private = self.private,
            .query_id = self.query_id,
            .results = try Vector(InlineResult).fromSlice(self.results, .{}),
            .cache_time = self.cache_time,
            .next_offset = self.next_offset,
        }).encode(writer);
    }
};

fn Value(comptime T: type) type {
    return switch (@typeInfo(T)) {
        .pointer => |pointer| pointer.child,
        else => T,
    };
}

fn run(self: anytype, client: anytype, output: []u8, deadline: u64) !Value(@TypeOf(self)).Result {
    if (deadline == 0) return error.InvalidDeadline;
    const query = if (@typeInfo(@TypeOf(self)) == .pointer) self.* else self;
    const bytes = try client.call(query, output, deadline);
    if (Value(@TypeOf(self)).Result == bool) {
        var reader: tl.Reader = .{ .input = bytes };
        const accepted = try response.readItem(bool, &reader, .{});
        try reader.finish();
        return accepted;
    }
    return api.full.Updates.decode(bytes, @import("messages.zig").response_limits);
}

test {
    _ = @import("interactions_test.zig");
}
