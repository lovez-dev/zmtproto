//! Bounded layer-234 channel difference requests and responses. Channel
//! cursors advance per channel; the global pts/seq state is untouched.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const updates = @import("updates.zig");
const response = @import("response_tl.zig");
const Vector = response.Vector;
pub const Error = response.Error || error{ InvalidChannelPts, ChannelDifferenceTooLong };
pub const Peer = updates.Peer;
pub const Chat = updates.Chat;
pub const Message = updates.Message;
pub const Update = updates.Update;
pub const Limits = response.Limits;

/// A channel reference. The access hash is required for private channels and
/// for requesting a difference; broadcast channels may expose it publicly.
pub const InputChannel = union(enum) {
    empty,
    channel: struct { channel_id: i64, access_hash: i64 },

    pub fn toTl(self: InputChannel) api.full.InputChannel {
        return switch (self) {
            .empty => .{ .inputChannelEmpty = .{} },
            .channel => |value| .{ .inputChannel = .{ .channel_id = value.channel_id, .access_hash = value.access_hash } },
        };
    }

    pub fn encode(self: InputChannel, writer: *tl.Writer) response.Error!void {
        try self.toTl().encode(writer);
    }
};

pub const MessageRange = api.full.MessageRange;
pub const Ranges = Vector(MessageRange);

/// Channel-message filter. Ranges borrow wire bytes or a caller-owned typed slice.
pub const Filter = union(enum) {
    empty,
    range: Ranges,

    fn validateRanges(ranges: Ranges) Error!void {
        var iterator = ranges.iterator();
        var previous: ?i32 = null;
        while (try iterator.next()) |range| {
            if (range.min_id > range.max_id) return error.InvalidChannelPts;
            if (previous) |last| if (range.min_id > last) return error.InvalidChannelPts;
            previous = range.max_id;
        }
    }

    pub fn toTl(self: Filter) Error!api.full.ChannelMessagesFilter {
        return switch (self) {
            .empty => .{ .channelMessagesFilterEmpty = .{} },
            .range => |ranges| blk: {
                try validateRanges(ranges);
                break :blk .{ .channelMessagesFilter = .{ .flags = 0, .ranges = ranges } };
            },
        };
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Filter {
        var next = reader.*;
        const decoded = try api.full.ChannelMessagesFilter.decodePrefix(&next, limits);
        const value: Filter = switch (decoded) {
            .channelMessagesFilterEmpty => .empty,
            .channelMessagesFilter => |filter| blk: {
                try validateRanges(filter.ranges);
                break :blk .{ .range = filter.ranges };
            },
        };
        reader.* = next;
        return value;
    }
};

/// `updates.getChannelDifference`. `force` bypasses the server's limit shortcut.
pub const GetChannelDifference = struct {
    channel: InputChannel,
    filter: Filter = .empty,
    pts: i32,
    limit: i32 = 10,
    force: bool = false,

    pub fn encode(self: GetChannelDifference, writer: *tl.Writer) Error!void {
        if (self.pts < 0) return error.InvalidLength;
        if (self.limit <= 0 or self.limit > 1024) return error.LengthLimit;
        try (api.full.UpdatesGetChannelDifference{
            .flags = if (self.force) 1 else 0,
            .force = self.force,
            .channel = self.channel.toTl(),
            .filter = try self.filter.toTl(),
            .pts = self.pts,
            .limit = self.limit,
        }).encode(writer);
    }
};

/// Compact dialog header carried by `channelDifferenceTooLong`. Only the
/// counters the example needs are retained; nested notify settings and drafts
/// are validated and discarded.
pub const Dialog = struct {
    peer: Peer,
    top_message: i32,
    read_inbox_max_id: i32,
    read_outbox_max_id: i32,
    unread_count: i32,
    pts: ?i32,

    fn fromTl(value: api.full.Dialog) Error!Dialog {
        return switch (value) {
            .dialog => |dialog| .{
                .peer = Peer.fromTl(dialog.peer),
                .top_message = dialog.top_message,
                .read_inbox_max_id = dialog.read_inbox_max_id,
                .read_outbox_max_id = dialog.read_outbox_max_id,
                .unread_count = dialog.unread_count,
                .pts = dialog.pts,
            },
            .dialogFolder, .dialogCommunity => error.UnexpectedConstructor,
        };
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Dialog {
        var next = reader.*;
        const value = try fromTl(try api.full.Dialog.decodePrefix(&next, limits));
        reader.* = next;
        return value;
    }
};

pub const Difference = union(enum) {
    empty: struct { final: bool, pts: i32, timeout: ?i32 },
    complete: Page,
    slice: Page,
    too_long: struct {
        final: bool,
        timeout: ?i32,
        topics: ?Vector(api.full.ForumTopic) = null,
        dialog: Dialog,
        messages: Vector(Message),
        chats: Vector(Chat),
        users: Vector(api.full.User),
    },

    pub const Page = struct {
        final: bool,
        pts: i32,
        timeout: ?i32,
        topics: ?Vector(api.full.ForumTopic) = null,
        new_messages: Vector(Message),
        other_updates: Vector(Update),
        chats: Vector(Chat),
        users: Vector(api.full.User),
    };

    pub fn decode(body: []const u8, limits: Limits) Error!Difference {
        var r: tl.Reader = .{ .input = body };
        const value = try decodePrefix(&r, limits);
        try r.finish();
        return value;
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Difference {
        var r = reader.*;
        const value: Difference = switch (try api.full.UpdatesChannelDifference.decodePrefix(&r, limits)) {
            .channelDifferenceEmpty => |page| .{ .empty = .{ .final = page.final, .pts = page.pts, .timeout = page.timeout } },
            .channelDifferenceTooLong => |page| .{ .too_long = .{
                .final = page.final,
                .timeout = page.timeout,
                .topics = page.topics,
                .dialog = try Dialog.fromTl(page.dialog),
                .messages = try Vector(Message).fromBytes(page.messages.bytes, page.messages.count, page.messages.limits),
                .chats = try Vector(Chat).fromBytes(page.chats.bytes, page.chats.count, page.chats.limits),
                .users = try Vector(api.full.User).fromBytes(page.users.bytes, page.users.count, page.users.limits),
            } },
            .channelDifference => |page| .{ .complete = .{
                .final = page.final,
                .pts = page.pts,
                .timeout = page.timeout,
                .topics = page.topics,
                .new_messages = try Vector(Message).fromBytes(page.new_messages.bytes, page.new_messages.count, page.new_messages.limits),
                .other_updates = try Vector(Update).fromBytes(page.other_updates.bytes, page.other_updates.count, page.other_updates.limits),
                .chats = try Vector(Chat).fromBytes(page.chats.bytes, page.chats.count, page.chats.limits),
                .users = try Vector(api.full.User).fromBytes(page.users.bytes, page.users.count, page.users.limits),
            } },
        };
        switch (value) {
            .empty => |v| if (v.pts < 0) return error.InvalidChannelPts,
            .complete => |v| if (v.pts < 0) return error.InvalidChannelPts,
            else => {},
        }
        reader.* = r;
        return value;
    }
};

/// Per-channel monotonic pts cursor. Channel differences use a single pts
/// counter per channel (no seq), so a gap is any non-contiguous advance.
pub const Cursor = struct { pts: i32 = 0 };

pub const Decision = enum { apply, duplicate, gap };

/// Validate an incoming channel update against the cursor without mutating it.
/// `count` is the update's `pts_count`; channel updates always carry one.
pub fn checkPts(cursor: Cursor, pts: i32, count: i32) Error!Decision {
    if (pts < 0 or count < 0) return error.InvalidChannelPts;
    if (pts < cursor.pts or (pts == cursor.pts and count != 0)) return .duplicate;
    const expected = std.math.add(i32, cursor.pts, count) catch return error.InvalidChannelPts;
    if (expected != pts) return .gap;
    return .apply;
}

/// Apply an `updateNewChannelMessage`/edit/delete envelope. Returns the decision
/// only; the caller commits the candidate cursor together with its effects.
pub fn advancePts(cursor: *Cursor, pts: i32, count: i32) Error!Decision {
    switch (try checkPts(cursor.*, pts, count)) {
        .apply => cursor.pts = pts,
        else => |decision| return decision,
    }
    return .apply;
}

test "channel difference request encodes input channel, filter and limit bounds" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try (GetChannelDifference{ .channel = .{ .channel = .{ .channel_id = 7, .access_hash = 9 } }, .pts = 10, .limit = 8, .force = true }).encode(&w);
    const expected = [_]u8{ 0x78, 0x3d, 0x17, 0x03, 1, 0, 0, 0, 0x28, 0xec, 0x5a, 0xf3, 7, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0xe7, 0x2e, 0xd4, 0x94, 10, 0, 0, 0, 8, 0, 0, 0 };
    try std.testing.expectEqualSlices(u8, &expected, try w.written());
    w.position = 0;
    try std.testing.expectError(error.InvalidLength, (GetChannelDifference{ .channel = .empty, .pts = -1 }).encode(&w));
    try std.testing.expectError(error.LengthLimit, (GetChannelDifference{ .channel = .empty, .pts = 1, .limit = 0 }).encode(&w));
}

test "empty, complete and too-long channel differences decode with final flags" {
    var storage: [512]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    // channelDifferenceEmpty#3e11affb flags=0b11 pts=11 timeout=60
    for ([_]u32{ api.constructor_ids.@"updates.channelDifferenceEmpty", 3, 11, 60 }) |word| try w.writeInt(u32, word);
    const empty = (try Difference.decode(try w.written(), .{})).empty;
    try std.testing.expect(empty.final);
    try std.testing.expectEqual(@as(i32, 11), empty.pts);
    try std.testing.expectEqual(@as(?i32, 60), empty.timeout);

    // channelDifference#d29de13d final, pts=12, empty vectors.
    w.position = 0;
    for ([_]u32{ api.constructor_ids.@"updates.channelDifference", 1, 12 }) |word| try w.writeInt(u32, word);
    for (0..4) |_| try w.writeVectorHeader(0);
    const page = (try Difference.decode(try w.written(), .{})).complete;
    try std.testing.expect(page.final);
    try std.testing.expectEqual(@as(i32, 12), page.pts);
    try std.testing.expectEqual(@as(u32, 0), page.new_messages.count);
}

test "per-channel pts cursor rejects gaps and duplicates without advancing" {
    var cursor: Cursor = .{ .pts = 10 };
    try std.testing.expectEqual(Decision.duplicate, try checkPts(cursor, 10, 1));
    try std.testing.expectEqual(Decision.gap, try checkPts(cursor, 12, 1));
    try std.testing.expectEqual(Decision.apply, try advancePts(&cursor, 11, 1));
    try std.testing.expectEqual(@as(i32, 11), cursor.pts);
    try std.testing.expectEqual(Decision.apply, try advancePts(&cursor, 11, 0));
    try std.testing.expectError(error.InvalidChannelPts, checkPts(cursor, 12, -1));
}

test "range filters encode boxed MessageRange objects and preserve ordering checks" {
    const ranges = [_]MessageRange{ .{ .min_id = 90, .max_id = 100 }, .{ .min_id = 70, .max_id = 80 } };
    const request: GetChannelDifference = .{ .channel = .empty, .pts = 10, .filter = .{ .range = try Ranges.fromSlice(&ranges, .{}) } };
    var bytes: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const decoded = try api.full.UpdatesGetChannelDifference.decode(try writer.written(), .{});
    var iterator = decoded.filter.channelMessagesFilter.ranges.iterator();
    for (ranges) |range| {
        const actual = (try iterator.next()).?;
        try std.testing.expectEqual(range.min_id, actual.min_id);
        try std.testing.expectEqual(range.max_id, actual.max_id);
    }
    try std.testing.expect((try iterator.next()) == null);
    const invalid = [_]MessageRange{.{ .min_id = 10, .max_id = 5 }};
    const bad: GetChannelDifference = .{ .channel = .empty, .pts = 10, .filter = .{ .range = try Ranges.fromSlice(&invalid, .{}) } };
    writer.position = 0;
    try std.testing.expectError(error.InvalidChannelPts, bad.encode(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
}
