//! Global private-message update sequencing and bounded difference codecs.

const std = @import("std");
const tl = @import("../tl/root.zig");
const response = @import("response_tl.zig");
const api = @import("generated.zig");
pub const State = @import("messages.zig").State;
const Vector = response.Vector;
pub const Error = response.Error || error{ InvalidUpdateState, UpdateGap };
pub const Decision = enum { apply, duplicate, gap };

pub fn validate(state: State) Error!void {
    if (state.pts < 0 or state.qts < 0 or state.date <= 0 or state.seq < 0 or state.unread_count < 0) return error.InvalidUpdateState;
}

pub const GetDifference = struct {
    state: State,
    pts_limit: i32 = 8,

    pub fn encode(self: GetDifference, writer: *tl.Writer) tl.Error!void {
        validate(self.state) catch return error.InvalidLength;
        if (self.pts_limit <= 0 or self.pts_limit > 1024) return error.LengthLimit;
        try writer.writeInt(u32, api.constructor_ids.@"updates.getDifference");
        try writer.writeInt(u32, 2);
        try writer.writeInt(i32, self.state.pts);
        try writer.writeInt(i32, self.pts_limit);
        try writer.writeInt(i32, self.state.date);
        try writer.writeInt(i32, self.state.qts);
    }
};

const EncryptedMessage = struct {
    pub fn decodePrefix(_: *tl.Reader, _: response.Limits) response.Error!EncryptedMessage {
        return error.UnexpectedConstructor;
    }
};

pub const Difference = union(enum) {
    empty: struct { date: i32, seq: i32 },
    complete: Page,
    slice: Page,
    too_long: i32,

    pub const Page = struct {
        new_messages: Vector(api.updates.Message),
        new_encrypted_messages: Vector(EncryptedMessage),
        other_updates: Vector(api.updates.Update),
        chats: Vector(api.updates.Chat),
        users: Vector(api.User),
        state: State,
    };

    pub fn decode(body: []const u8, limits: response.Limits) Error!Difference {
        var r: tl.Reader = .{ .input = body };
        const value: Difference = switch (try r.readInt(u32)) {
            api.constructor_ids.@"updates.differenceEmpty" => .{ .empty = .{ .date = try r.readInt(i32), .seq = try r.readInt(i32) } },
            api.constructor_ids.@"updates.differenceTooLong" => .{ .too_long = try r.readInt(i32) },
            api.constructor_ids.@"updates.difference", api.constructor_ids.@"updates.differenceSlice" => |tag| blk: {
                const page: Page = .{
                    .new_messages = try Vector(api.updates.Message).decodePrefix(&r, limits),
                    .new_encrypted_messages = try Vector(EncryptedMessage).decodePrefix(&r, limits),
                    .other_updates = try Vector(api.updates.Update).decodePrefix(&r, limits),
                    .chats = try Vector(api.updates.Chat).decodePrefix(&r, limits),
                    .users = try Vector(api.User).decodePrefix(&r, limits),
                    .state = try State.decodePrefix(&r),
                };
                try validate(page.state);
                break :blk if (tag == api.constructor_ids.@"updates.difference") .{ .complete = page } else .{ .slice = page };
            },
            else => return error.UnexpectedConstructor,
        };
        try r.finish();
        switch (value) {
            .empty => |state| if (state.date <= 0 or state.seq < 0) return error.InvalidUpdateState,
            .too_long => |pts| if (pts < 0) return error.InvalidUpdateState,
            else => {},
        }
        return value;
    }
};

/// Computes sequencing changes on a caller's candidate state. Commit that
/// candidate only with the application's durable effects for the whole envelope.
pub fn advancePts(state: *State, pts: i32, count: i32) Error!Decision {
    if (pts < 0 or count < 0) return error.InvalidUpdateState;
    if (pts < state.pts or (pts == state.pts and count != 0)) return .duplicate;
    const expected = std.math.add(i32, state.pts, count) catch return error.InvalidUpdateState;
    if (expected != pts) return .gap;
    state.pts = pts;
    return .apply;
}

pub fn advanceUpdate(state: *State, update: api.updates.Update) Error!Decision {
    return switch (update) {
        .new_message, .edit_message => |value| advancePts(state, value.pts, value.pts_count),
        .delete_messages => |value| advancePts(state, value.pts, value.pts_count),
        .read_history_inbox => |value| advancePts(state, value.pts, value.pts_count),
        .read_history_outbox => |value| advancePts(state, value.pts, value.pts_count),
        .read_messages_contents => |value| advancePts(state, value.pts, value.pts_count),
        else => .apply,
    };
}

pub fn beginEnvelope(state: State, value: api.updates.Updates) Error!Decision {
    try validate(state);
    return switch (value) {
        .too_long => .gap,
        .updates, .combined => |container| blk: {
            const first = container.seq_start orelse container.seq;
            if (first < 0 or container.seq < first or container.date <= 0) return error.InvalidUpdateState;
            if (first == 0) break :blk .apply;
            if (container.seq <= state.seq) break :blk .duplicate;
            if (state.seq == std.math.maxInt(i32) or first != state.seq + 1) break :blk .gap;
            break :blk .apply;
        },
        else => .apply,
    };
}

pub fn finishEnvelope(state: *State, value: api.updates.Updates) void {
    switch (value) {
        .updates, .combined => |container| {
            if (container.seq != 0) state.seq = container.seq;
            state.date = @max(state.date, container.date);
        },
        .short_message, .short_chat_message => |short| state.date = @max(state.date, short.date),
        .short_sent_message => |short| state.date = @max(state.date, short.date),
        .short => |short| state.date = @max(state.date, short.date),
        else => {},
    }
}

test "pts handles duplicates gaps zero-count events and overflow without advancing gaps" {
    var state: State = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 3, .unread_count = 0 };
    try std.testing.expectEqual(Decision.duplicate, try advancePts(&state, 10, 1));
    try std.testing.expectEqual(Decision.gap, try advancePts(&state, 12, 1));
    try std.testing.expectEqual(@as(i32, 10), state.pts);
    try std.testing.expectEqual(Decision.apply, try advancePts(&state, 10, 0));
    try std.testing.expectEqual(Decision.apply, try advancePts(&state, 11, 1));
    try std.testing.expectEqual(Decision.duplicate, try advancePts(&state, 9, 1));
    try std.testing.expectError(error.InvalidUpdateState, advancePts(&state, 12, -1));
    state.pts = std.math.maxInt(i32) - 1;
    try std.testing.expectError(error.InvalidUpdateState, advancePts(&state, std.math.maxInt(i32), std.math.maxInt(i32)));
}

test "difference request wire encoding and empty/sliced responses are bounded" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    const state: State = .{ .pts = 10, .qts = 2, .date = 1000, .seq = 3, .unread_count = 0 };
    try (GetDifference{ .state = state }).encode(&w);
    const expected = [_]u8{ 0x63, 0xf7, 0xc2, 0x19, 2, 0, 0, 0, 10, 0, 0, 0, 8, 0, 0, 0, 0xe8, 3, 0, 0, 2, 0, 0, 0 };
    try std.testing.expectEqualSlices(u8, &expected, try w.written());
    w.position = 0;
    try w.writeInt(u32, api.constructor_ids.@"updates.differenceSlice");
    for (0..5) |_| try w.writeVectorHeader(0);
    try w.writeInt(u32, api.constructor_ids.@"updates.state");
    for ([_]i32{ 11, 2, 1001, 4, 0 }) |item| try w.writeInt(i32, item);
    const bytes = try w.written();
    try std.testing.expectEqual(@as(i32, 11), (try Difference.decode(bytes, .{})).slice.state.pts);
    for (0..bytes.len) |end| try std.testing.expectError(error.EndOfInput, Difference.decode(bytes[0..end], .{}));
    try std.testing.expectEqual(@as(i32, 4), (try Difference.decode(&.{ 0x38, 0xa1, 0x75, 0x5d, 0xe8, 3, 0, 0, 4, 0, 0, 0 }, .{})).empty.seq);
    try std.testing.expectEqual(@as(i32, 99), (try Difference.decode(&.{ 0x6d, 0x8f, 0xfe, 0x4a, 99, 0, 0, 0 }, .{})).too_long);
}

test "sequence boundaries reject gaps and overlapping containers without skipping pts" {
    var bytes: [64]u8 = undefined;
    const state: State = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 3, .unread_count = 0 };
    for ([_][2]i32{ .{ 4, 4 }, .{ 3, 3 }, .{ 5, 5 }, .{ 3, 5 }, .{ 0, 0 } }, 0..) |range, index| {
        var writer: tl.Writer = .{ .output = &bytes };
        try writer.writeInt(u32, api.constructor_ids.updatesCombined);
        for (0..3) |_| try writer.writeVectorHeader(0);
        try writer.writeInt(i32, 1001);
        try writer.writeInt(i32, range[0]);
        try writer.writeInt(i32, range[1]);
        const value = try api.updates.Updates.decode(try writer.written(), .{});
        const expected: Decision = switch (index) {
            0, 4 => .apply,
            1 => .duplicate,
            else => .gap,
        };
        try std.testing.expectEqual(expected, try beginEnvelope(state, value));
    }
    try std.testing.expectEqual(Decision.gap, try beginEnvelope(state, .too_long));
}
