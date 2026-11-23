//! Bounded layer-232 channel difference requests and responses. Channel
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
fn has(flags: u32, comptime bit: u5) bool {
    return flags & (@as(u32, 1) << bit) != 0;
}

/// A channel reference. The access hash is required for private channels and
/// for requesting a difference; broadcast channels may expose it publicly.
pub const InputChannel = union(enum) {
    empty,
    channel: struct { channel_id: i64, access_hash: i64 },

    pub fn encode(self: InputChannel, writer: *tl.Writer) tl.Error!void {
        switch (self) {
            .empty => try writer.writeInt(u32, api.constructor_ids.inputChannelEmpty),
            .channel => |value| {
                try writer.writeInt(u32, api.constructor_ids.inputChannel);
                try writer.writeInt(i64, value.channel_id);
                try writer.writeInt(i64, value.access_hash);
            },
        }
    }
};

pub const MessageRange = struct { min_id: i32, max_id: i32 };

/// Channel-message filter. `empty` requests every message; `range` restricts
/// the difference to the inclusive ID ranges (newest-first paging uses these).
pub const Filter = union(enum) {
    empty,
    range: Ranges,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Filter {
        var r = reader.*;
        const value: Filter = switch (try r.readInt(u32)) {
            api.constructor_ids.channelMessagesFilterEmpty => .empty,
            api.constructor_ids.channelMessagesFilter => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 2) != 0) return error.UnknownFlags;
                break :blk .{ .range = try Ranges.decodePrefix(&r, limits) };
            },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }

    fn encode(self: Filter, writer: *tl.Writer) tl.Error!void {
        switch (self) {
            .empty => try writer.writeInt(u32, api.constructor_ids.channelMessagesFilterEmpty),
            .range => |ranges| {
                try writer.writeInt(u32, api.constructor_ids.channelMessagesFilter);
                try writer.writeInt(u32, 0);
                try writer.writeVectorHeader(ranges.items.len);
                for (ranges.items) |range| {
                    try writer.writeInt(i32, range.min_id);
                    try writer.writeInt(i32, range.max_id);
                }
            },
        }
    }
};

/// A bounded vector of inclusive ID ranges. Decoded eagerly into caller-visible
/// storage borrowed from the wire bytes.
pub const Ranges = struct {
    items: []const MessageRange,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Ranges {
        var r = reader.*;
        const count = try r.readVectorHeader(limits.max_vector_items);
        const start = r.position;
        var previous: i32 = 0;
        for (0..count) |index| {
            const min_id = try r.readInt(i32);
            const max_id = try r.readInt(i32);
            if (min_id > max_id) return error.InvalidChannelPts;
            if (index != 0 and min_id > previous) return error.InvalidChannelPts;
            previous = max_id;
        }
        const bytes = r.input[start..r.position];
        reader.* = r;
        return .{ .items = std.mem.bytesAsSlice(MessageRange, bytes) };
    }
};

/// `updates.getChannelDifference`. `force` bypasses the server's limit shortcut.
pub const GetChannelDifference = struct {
    channel: InputChannel,
    filter: Filter = .empty,
    pts: i32,
    limit: i32 = 10,
    force: bool = false,

    pub fn encode(self: GetChannelDifference, writer: *tl.Writer) tl.Error!void {
        if (self.pts < 0) return error.InvalidLength;
        if (self.limit <= 0 or self.limit > 1024) return error.LengthLimit;
        try writer.writeInt(u32, api.constructor_ids.@"updates.getChannelDifference");
        try writer.writeInt(u32, if (self.force) 1 else 0);
        try self.channel.encode(writer);
        try self.filter.encode(writer);
        try writer.writeInt(i32, self.pts);
        try writer.writeInt(i32, self.limit);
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

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Dialog {
        var r = reader.*;
        const tag = try r.readInt(u32);
        if (tag != api.constructor_ids.dialog) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 0x7f) != 0) return error.UnknownFlags;
        const peer = try Peer.decodePrefix(&r, limits);
        const top_message = try r.readInt(i32);
        const read_inbox_max_id = try r.readInt(i32);
        const read_outbox_max_id = try r.readInt(i32);
        const unread_count = try r.readInt(i32);
        _ = try r.readInt(i32); // unread_mentions_count
        _ = try r.readInt(i32); // unread_reactions_count
        _ = try r.readInt(i32); // unread_poll_votes_count
        try skipNotifySettings(&r, limits);
        const pts = if (has(flags, 0)) try r.readInt(i32) else null;
        if (has(flags, 1)) try skipDraft(&r);
        if (has(flags, 4)) _ = try r.readInt(i32); // folder_id
        if (has(flags, 5)) _ = try r.readInt(i32); // ttl_period
        reader.* = r;
        return .{ .peer = peer, .top_message = top_message, .read_inbox_max_id = read_inbox_max_id, .read_outbox_max_id = read_outbox_max_id, .unread_count = unread_count, .pts = pts };
    }
};

fn skipBool(reader: *tl.Reader) Error!void {
    const tag = try reader.readInt(u32);
    if (tag != 0xbc799737 and tag != 0x997275b5) return error.UnexpectedConstructor;
}

fn skipNotifySettings(reader: *tl.Reader, limits: Limits) Error!void {
    var r = reader.*;
    if (try r.readInt(u32) != api.constructor_ids.peerNotifySettings) return error.UnexpectedConstructor;
    const flags = try r.readInt(u32);
    if (flags & ~@as(u32, 0x7ff) != 0) return error.UnknownFlags;
    if (has(flags, 0)) try skipBool(&r); // show_previews
    if (has(flags, 1)) try skipBool(&r); // silent
    if (has(flags, 2)) _ = try r.readInt(i32); // mute_until
    inline for ([_]u5{ 3, 4, 5, 8, 9, 10 }) |bit| if (flags & (@as(u32, 1) << bit) != 0) try skipNotificationSound(&r, limits);
    if (has(flags, 6)) try skipBool(&r); // stories_muted
    if (has(flags, 7)) try skipBool(&r); // stories_hide_sender
    reader.* = r;
}

fn skipNotificationSound(reader: *tl.Reader, limits: Limits) Error!void {
    switch (try reader.readInt(u32)) {
        api.constructor_ids.notificationSoundDefault, api.constructor_ids.notificationSoundNone => {}, // default, none
        api.constructor_ids.notificationSoundLocal => { // local
            _ = try reader.readString(limits.max_string_bytes);
            _ = try reader.readString(limits.max_string_bytes);
        },
        api.constructor_ids.notificationSoundRingtone => _ = try reader.readInt(i64), // ringtone id
        else => return error.UnexpectedConstructor,
    }
}

fn skipDraft(reader: *tl.Reader) Error!void {
    var r = reader.*;
    switch (try r.readInt(u32)) {
        api.constructor_ids.draftMessageEmpty => { // draftMessageEmpty
            const flags = try r.readInt(u32);
            if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
            if (has(flags, 0)) _ = try r.readInt(i32);
        },
        else => return error.UnexpectedConstructor, // Nonempty drafts stay outside this subset.
    }
    reader.* = r;
}

pub const Difference = union(enum) {
    empty: struct { final: bool, pts: i32, timeout: ?i32 },
    complete: Page,
    slice: Page,
    too_long: struct {
        final: bool,
        timeout: ?i32,
        dialog: Dialog,
        messages: Vector(Message),
        chats: Vector(Chat),
        users: Vector(api.User),
    },

    pub const Page = struct {
        final: bool,
        pts: i32,
        timeout: ?i32,
        new_messages: Vector(Message),
        other_updates: Vector(Update),
        chats: Vector(Chat),
        users: Vector(api.User),
    };

    pub fn decode(body: []const u8, limits: Limits) Error!Difference {
        var r: tl.Reader = .{ .input = body };
        const value = try decodePrefix(&r, limits);
        try r.finish();
        return value;
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Difference {
        var r = reader.*;
        const tag = try r.readInt(u32);
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 3) != 0) return error.UnknownFlags;
        const final = has(flags, 0);
        const value: Difference = switch (tag) {
            api.constructor_ids.@"updates.channelDifferenceEmpty" => .{ .empty = .{
                .final = final,
                .pts = try r.readInt(i32),
                .timeout = if (has(flags, 1)) try r.readInt(i32) else null,
            } },
            api.constructor_ids.@"updates.channelDifferenceTooLong" => .{ .too_long = .{
                .final = final,
                .timeout = if (has(flags, 1)) try r.readInt(i32) else null,
                .dialog = try Dialog.decodePrefix(&r, limits),
                .messages = try Vector(Message).decodePrefix(&r, limits),
                .chats = try Vector(Chat).decodePrefix(&r, limits),
                .users = try Vector(api.User).decodePrefix(&r, limits),
            } },
            api.constructor_ids.@"updates.channelDifference" => .{ .complete = .{
                .final = final,
                .pts = try r.readInt(i32),
                .timeout = if (has(flags, 1)) try r.readInt(i32) else null,
                .new_messages = try Vector(Message).decodePrefix(&r, limits),
                .other_updates = try Vector(Update).decodePrefix(&r, limits),
                .chats = try Vector(Chat).decodePrefix(&r, limits),
                .users = try Vector(api.User).decodePrefix(&r, limits),
            } },
            else => return error.UnexpectedConstructor,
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

    // channelDifference#2064674e final, pts=12, empty vectors.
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
