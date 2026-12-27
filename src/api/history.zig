//! Explicit, bounded history reads. Bots cannot call messages.getHistory or
//! messages.getDialogs (https://core.telegram.org/method/messages.getHistory).
//! Bots may rescan an operator-selected ID range with messages.getMessages or
//! channels.getMessages. This cannot discover the end of a bot's history, restore
//! secret chats, reconstruct deleted content, or replay all lost update kinds.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const sync = @import("update_sync.zig");
const messages = @import("messages.zig");
const updates = @import("updates.zig");

pub const max_page_ids = 8;
pub const max_range_ids = 1_000_000;
pub const Scope = union(enum) {
    /// Account-wide non-channel message IDs, including private and basic groups.
    account,
    channel: struct { id: i64, access_hash: i64 },
};
pub const Bounds = struct {
    from_id: i32,
    through_id: i32,
    page_size: u8 = max_page_ids,
    scope: Scope = .account,
};

/// Value-owned request: safe to retain between nonblocking RPC polls. Its encode
/// is atomic; no borrowed ID array escapes this object. Caller supplies RPC
/// deadlines/cancellation and may retry this read without retrying any sends.
pub const Request = struct {
    first_id: i32,
    count: u8,
    scope: Scope,

    pub const Result = Page;

    pub fn encode(self: Request, writer: *tl.Writer) !void {
        if (self.first_id <= 0 or self.count == 0 or self.count > max_page_ids or
            @as(i64, self.first_id) + self.count - 1 > std.math.maxInt(i32))
        {
            return error.InvalidHistoryBounds;
        }
        try validateScope(self.scope);
        var ids: [max_page_ids]api.full.InputMessage = undefined;
        for (ids[0..self.count], 0..) |*id, index| {
            id.* = .{ .inputMessageID = .{ .id = self.first_id + @as(i32, @intCast(index)) } };
        }
        var next = writer.*;
        const vector = try response.Vector(api.full.InputMessage).fromSlice(
            ids[0..self.count],
            .{},
        );
        switch (self.scope) {
            .account => try (api.full.MessagesGetMessages{ .id = vector }).encode(&next),
            .channel => |peer| try (api.full.ChannelsGetMessages{
                .channel = .{ .inputChannel = .{
                    .channel_id = peer.id,
                    .access_hash = peer.access_hash,
                } },
                .id = vector,
            }).encode(&next),
        }
        writer.* = next;
    }
};

/// All fields borrow the response body until it is reused. Decode validates the
/// entire pinned-schema response. Applications must copy effects before reuse.
pub const Page = struct {
    messages: response.Vector(api.full.Message),
    users: response.Vector(api.full.User),
    channel_pts: ?i32 = null,

    pub fn decode(body: []const u8, limits: response.Limits) !Page {
        var reader: tl.Reader = .{ .input = body };
        const page = try decodePrefix(&reader, limits);
        try reader.finish();
        return page;
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: response.Limits) !Page {
        var next = reader.*;
        const result = try api.full.MessagesMessages.decodePrefix(&next, limits);
        const page: Page = switch (result) {
            .messages => |value| .{ .messages = value.messages, .users = value.users },
            .messagesSlice => |value| .{ .messages = value.messages, .users = value.users },
            .channelMessages => |value| .{
                .messages = value.messages,
                .users = value.users,
                .channel_pts = value.pts,
            },
            .messagesNotModified => return error.IncompleteHistoryPage,
        };
        if (page.messages.count > max_page_ids) return error.HistoryPageTooLarge;
        if (page.channel_pts) |pts| {
            if (pts < 0) return error.InvalidHistoryChannelPts;
        }
        reader.* = next;
        return page;
    }
};

fn validateScope(scope: Scope) !void {
    switch (scope) {
        .account => {},
        .channel => |peer| if (peer.id <= 0) return error.InvalidHistoryBounds,
    }
}

fn identity(message: api.full.Message) struct { id: i32, peer: ?api.full.Peer } {
    return switch (message) {
        .messageEmpty => |value| .{ .id = value.id, .peer = value.peer_id },
        .message => |value| .{ .id = value.id, .peer = value.peer_id },
        .messageService => |value| .{ .id = value.id, .peer = value.peer_id },
    };
}

/// Durable scan cursor. Keep this in the same atomic checkpoint as copied
/// application effects and dedup state. begin never adopts the new baseline.
/// Only a completed explicit range is eligible for baseline adoption; the caller
/// acknowledges that other update types cannot be reconstructed by history.
/// A larger qts baseline is only a recovery target. After the scan retain this
/// active, finished marker until authoritative difference catchup completes.
pub const State = struct {
    active: bool = false,
    old: sync.State = .{ .pts = 0, .qts = 0, .date = 0, .seq = 0, .unread_count = 0 },
    baseline: sync.State = .{ .pts = 0, .qts = 0, .date = 0, .seq = 0, .unread_count = 0 },
    bounds: Bounds = .{ .from_id = 0, .through_id = 0 },
    /// i64 permits completing a range ending at maxInt(i32).
    next_id: i64 = 0,

    pub fn clear(self: *State) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = .{};
    }

    pub fn begin(self: *State, old: sync.State, baseline: sync.State, bounds: Bounds) !void {
        if (self.active) return error.HistoryRecoveryActive;
        const proposed: State = .{
            .active = true,
            .old = old,
            .baseline = baseline,
            .bounds = bounds,
            .next_id = bounds.from_id,
        };
        try proposed.validate();
        self.* = proposed;
    }

    fn validate(self: State) !void {
        if (!self.active) return;
        try sync.validate(self.old);
        try sync.validate(self.baseline);
        if (self.baseline.pts < self.old.pts or self.baseline.date < self.old.date or
            self.baseline.seq < self.old.seq) return error.RegressingHistoryBaseline;
        // A finished scan retains its original qts target even if a slice
        // advances past it; only a final authoritative state clears recovery.
        if (!self.finished() and self.baseline.qts < self.old.qts)
            return error.RegressingHistoryBaseline;
        const bounds = self.bounds;
        try validateScope(bounds.scope);
        if (bounds.from_id <= 0 or bounds.through_id < bounds.from_id or
            @as(i64, bounds.through_id) - bounds.from_id + 1 > max_range_ids or
            bounds.page_size == 0 or bounds.page_size > max_page_ids or
            self.next_id < bounds.from_id or self.next_id > @as(i64, bounds.through_id) + 1)
        {
            return error.InvalidHistoryBounds;
        }
        if (self.next_id <= bounds.through_id and
            @mod(self.next_id - bounds.from_id, bounds.page_size) != 0)
        {
            return error.InvalidHistoryCheckpoint;
        }
    }

    pub fn finished(self: State) bool {
        return self.active and self.next_id > self.bounds.through_id;
    }

    pub fn next(self: State) !?Request {
        try self.validate();
        if (!self.active or self.finished()) return null;
        const remaining = @as(i64, self.bounds.through_id) - self.next_id + 1;
        return .{
            .first_id = @intCast(self.next_id),
            .count = @intCast(@min(self.bounds.page_size, remaining)),
            .scope = self.bounds.scope,
        };
    }

    /// Validate every requested ID exactly once before any application callback.
    /// Missing IDs are not deletion evidence: only messageEmpty is authoritative.
    pub fn advance(self: *State, page: Page) !bool {
        const request = (try self.next()) orelse return error.NoHistoryRequest;
        if (page.messages.count != request.count) return error.IncompleteHistoryPage;
        var found: [max_page_ids]bool = @splat(false);
        var iterator = page.messages.iterator();
        while (try iterator.next()) |message| {
            const value = identity(message);
            const offset = @as(i64, value.id) - request.first_id;
            if (offset < 0 or offset >= request.count) return error.UnexpectedHistoryMessage;
            const index: usize = @intCast(offset);
            if (found[index]) return error.DuplicateHistoryMessage;
            if (value.peer) |peer| switch (request.scope) {
                .account => if (peer == .peerChannel) return error.UnexpectedHistoryPeer,
                .channel => |channel| {
                    if (peer != .peerChannel or peer.peerChannel.channel_id != channel.id)
                        return error.UnexpectedHistoryPeer;
                },
            };
            found[index] = true;
        }
        for (found[0..request.count]) |present| {
            if (!present) return error.IncompleteHistoryPage;
        }
        self.next_id += request.count;
        return self.finished();
    }

    /// Versioned prefix encoding; no TL input/output slices are retained.
    pub fn encode(self: State, writer: *tl.Writer) !void {
        try self.validate();
        var next_writer = writer.*;
        try next_writer.writeInt(u32, 1);
        try next_writer.writeInt(u32, @intFromBool(self.active));
        if (self.active) {
            for ([_]sync.State{ self.old, self.baseline }) |state| {
                const fields = [_]i32{
                    state.pts, state.qts, state.date, state.seq, state.unread_count,
                };
                for (fields) |item| {
                    try next_writer.writeInt(i32, item);
                }
            }
            try next_writer.writeInt(i32, self.bounds.from_id);
            try next_writer.writeInt(i32, self.bounds.through_id);
            try next_writer.writeInt(u32, self.bounds.page_size);
            try next_writer.writeInt(i64, self.next_id);
            switch (self.bounds.scope) {
                .account => try next_writer.writeInt(u32, 0),
                .channel => |peer| {
                    try next_writer.writeInt(u32, 1);
                    try next_writer.writeInt(i64, peer.id);
                    try next_writer.writeInt(i64, peer.access_hash);
                },
            }
        }
        writer.* = next_writer;
    }

    pub fn decodePrefix(reader: *tl.Reader) !State {
        var cursor = reader.*;
        if (try cursor.readInt(u32) != 1) return error.InvalidHistoryCheckpoint;
        const active = try cursor.readInt(u32);
        if (active > 1) return error.InvalidHistoryCheckpoint;
        var value: State = .{};
        errdefer value.clear();
        if (active == 1) {
            value.active = true;
            for ([_]*sync.State{ &value.old, &value.baseline }) |state| {
                state.* = .{
                    .pts = try cursor.readInt(i32),
                    .qts = try cursor.readInt(i32),
                    .date = try cursor.readInt(i32),
                    .seq = try cursor.readInt(i32),
                    .unread_count = try cursor.readInt(i32),
                };
            }
            value.bounds.from_id = try cursor.readInt(i32);
            value.bounds.through_id = try cursor.readInt(i32);
            value.bounds.page_size = std.math.cast(u8, try cursor.readInt(u32)) orelse
                return error.InvalidHistoryCheckpoint;
            value.next_id = try cursor.readInt(i64);
            value.bounds.scope = switch (try cursor.readInt(u32)) {
                0 => .account,
                1 => .{ .channel = .{
                    .id = try cursor.readInt(i64),
                    .access_hash = try cursor.readInt(i64),
                } },
                else => return error.InvalidHistoryCheckpoint,
            };
            try value.validate();
        }
        reader.* = cursor;
        return value;
    }
};

/// User-only descending history traversal. This discovers existing messages,
/// not deleted-ID coverage; do not use an empty page as an ID-scan checkpoint.
/// Supply the last returned ID as before_id for the next page. Bots must use
/// Request instead. Bounds are exclusive, matching the pinned Telegram method.
pub const GetHistory = struct {
    peer: messages.InputPeer,
    before_id: i32 = 0,
    min_id: i32 = 0,
    max_id: i32 = 0,
    limit: u8 = max_page_ids,

    pub const Result = Page;

    pub fn encode(self: GetHistory, writer: *tl.Writer) !void {
        if (self.limit == 0 or self.limit > max_page_ids or self.before_id < 0 or
            self.min_id < 0 or self.max_id < 0 or
            (self.max_id != 0 and self.max_id <= self.min_id)) return error.InvalidHistoryBounds;
        try (api.full.MessagesGetHistory{
            .peer = self.peer.toTl(),
            .offset_id = self.before_id,
            .offset_date = 0,
            .add_offset = 0,
            .limit = self.limit,
            .max_id = self.max_id,
            .min_id = self.min_id,
            .hash = 0,
        }).encode(writer);
    }
};

/// Existing-message pagination for authenticated USERS only. This traversal
/// does not prove deleted-ID coverage and never authorizes baseline replacement.
/// All fields are value-owned. Commit an advanced copy together with its effects.
/// A finite page budget prevents stalled/unbounded remote traversals.
pub const UserPager = struct {
    peer: messages.InputPeer,
    min_id: i32 = 0,
    max_id: i32 = 0,
    before_id: i32 = 0,
    page_size: u8 = max_page_ids,
    max_pages: u32 = 1024,
    pages: u32 = 0,
    done: bool = false,

    pub fn next(self: UserPager) !?GetHistory {
        if (self.page_size == 0 or self.page_size > max_page_ids or self.min_id < 0 or
            self.max_id < 0 or self.before_id < 0 or self.max_pages == 0 or
            self.max_pages > max_range_ids or self.pages > self.max_pages or
            (self.max_id != 0 and self.max_id <= self.min_id))
        {
            return error.InvalidHistoryBounds;
        }
        if (self.done) return null;
        if (self.pages == self.max_pages) return error.HistoryPageBudgetExceeded;
        return .{
            .peer = self.peer,
            .before_id = self.before_id,
            .min_id = self.min_id,
            .max_id = self.max_id,
            .limit = self.page_size,
        };
    }

    /// The server may omit deleted IDs in getHistory; only existing-message
    /// traversal progresses here. ID recovery must use State and explicit IDs.
    pub fn advance(self: *UserPager, page: Page) !bool {
        _ = (try self.next()) orelse return error.NoHistoryRequest;
        if (page.messages.count > self.page_size) return error.HistoryPageTooLarge;
        const exclusive_end = @as(i64, std.math.maxInt(i32)) + 1;
        var previous: i64 = if (self.before_id == 0) exclusive_end else self.before_id;
        var iterator = page.messages.iterator();
        while (try iterator.next()) |message| {
            const value = identity(message);
            if (value.id <= self.min_id or value.id >= previous or
                (self.max_id != 0 and value.id >= self.max_id))
            {
                return error.UnexpectedHistoryMessage;
            }
            if (value.peer) |peer| {
                const matches = switch (self.peer) {
                    .self => peer == .peerUser,
                    .user => |target| peer == .peerUser and peer.peerUser.user_id == target.id,
                    .chat => |id| peer == .peerChat and peer.peerChat.chat_id == id,
                    .channel => |target| peer == .peerChannel and
                        peer.peerChannel.channel_id == target.id,
                };
                if (!matches) return error.UnexpectedHistoryPeer;
            }
            previous = value.id;
        }
        self.pages += 1;
        self.done = page.messages.count == 0 or previous == @as(i64, self.min_id) + 1;
        if (page.messages.count != 0) self.before_id = @intCast(previous);
        return self.done;
    }
};

/// Decode an individual full-schema message as the application's bounded update
/// view. Used only for non-service messages; unsupported fields fail closed.
pub fn updateMessage(value: api.full.Message, output: []u8) !updates.Message {
    var writer: tl.Writer = .{ .output = output };
    try value.encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    const message = try updates.Message.decodePrefix(&reader, messages.response_limits);
    try reader.finish();
    return message;
}

test {
    _ = @import("history_test.zig");
}
