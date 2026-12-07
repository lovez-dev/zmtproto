//! Bounded durable channel subscriptions. All fields are owned scalars; callers
//! publish a candidate together with message effects in the same checkpoint.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;

/// Extracts only reusable channel references, including basic-group migration
/// targets. The caller must still check its explicit channel whitelist.
pub fn reference(chat: api.updates.Chat) ?struct { id: i64, access_hash: i64 } {
    return switch (chat) {
        .channel => |value| if (value.flags & (1 << 12) == 0)
            .{ .id = value.id, .access_hash = value.access_hash }
        else
            null,
        .channel_forbidden => |value| .{ .id = value.id, .access_hash = 0 },
        .group => |value| blk: {
            const migrated = value.migrated_to orelse break :blk null;
            if (migrated != .inputChannel) break :blk null;
            break :blk .{
                .id = migrated.inputChannel.channel_id,
                .access_hash = migrated.inputChannel.access_hash,
            };
        },
        else => null,
    };
}

pub const capacity = 16;
pub const max_pages = 128;
pub const Decision = enum { apply, duplicate, gap, ignored };
pub const Entry = struct {
    id: i64,
    access_hash: i64 = 0,
    pts: i32 = 1,
    /// False only for an explicit subscription with no established cursor.
    initialized: bool = false,
    needs_difference: bool = true,
    pages: u16 = 0,
    /// Established too-long cursors advance only after an exact-ID scan covers
    /// every message ID between this durable boundary and the captured top.
    last_message_id: i32 = 0,
    rescan_top: i32 = 0,
    rescan_pts: i32 = 0,
    rescan_offset: i32 = 0,
};

pub const Pending = struct {
    id: i64,
    access_hash: i64,
    pts: i32,

    pub fn query(self: Pending) api.channel_sync.GetChannelDifference {
        return .{
            .channel = .{ .channel = .{ .channel_id = self.id, .access_hash = self.access_hash } },
            .pts = self.pts,
            .limit = 8,
            .force = true,
        };
    }
};

pub const HistoryPending = struct {
    id: i64,
    access_hash: i64,
    first_id: i32,
    count: u8,

    pub fn query(self: HistoryPending) zmt.history.Request {
        return .{
            .first_id = self.first_id,
            .count = self.count,
            .scope = .{ .channel = .{ .id = self.id, .access_hash = self.access_hash } },
        };
    }
};

pub const State = struct {
    entries: [capacity]Entry = undefined,
    len: usize = 0,

    pub fn get(self: *State, id: i64) ?*Entry {
        for (self.entries[0..self.len]) |*entry| {
            if (entry.id == id) return entry;
        }
        return null;
    }

    /// Idempotently enables one explicitly configured channel. Learning does
    /// not implicitly subscribe to arbitrary peers appearing in server vectors.
    pub fn watch(self: *State, id: i64, access_hash: i64) !void {
        if (id <= 0) return error.InvalidChannel;
        if (self.get(id)) |entry| {
            if (access_hash != 0) entry.access_hash = access_hash;
            return;
        }
        if (self.len == capacity) return error.ChannelCapacity;
        self.entries[self.len] = .{ .id = id, .access_hash = access_hash };
        self.len += 1;
    }

    pub fn learn(self: *State, chat: api.updates.Chat) void {
        const ref = reference(chat) orelse return;
        const entry = self.get(ref.id) orelse return;
        if (ref.access_hash != 0 or chat == .channel_forbidden) entry.access_hash = ref.access_hash;
    }

    /// Marks subscriptions for a fresh difference after reconnect. Also usable
    /// for periodic server-timeout polling; no cursor is reset.
    pub fn subscribe(self: *State) void {
        for (self.entries[0..self.len]) |*entry| entry.needs_difference = true;
    }

    pub fn pending(self: *const State) ?Pending {
        for (self.entries[0..self.len]) |entry| {
            if (entry.needs_difference and entry.access_hash != 0 and entry.rescan_pts == 0) {
                return .{ .id = entry.id, .access_hash = entry.access_hash, .pts = entry.pts };
            }
        }
        return null;
    }

    pub fn observe(self: *State, update: api.updates.Update) !Decision {
        switch (update) {
            .channel_too_long => |value| {
                const entry = self.get(value.channel_id) orelse return .ignored;
                if (value.pts) |pts| {
                    if (pts < 0) return error.InvalidChannelPts;
                    if (pts <= entry.pts) return .duplicate;
                }
                entry.needs_difference = true;
                return .gap;
            },
            .channel => |value| {
                const entry = self.get(value.channel_id) orelse return .ignored;
                entry.needs_difference = true;
                return .apply;
            },
            else => {},
        }
        const cursor = try update.cursor();
        if (cursor != .channel) return .ignored;
        const value = cursor.channel;
        const entry = self.get(value.id) orelse return .ignored;
        // A difference is a durable barrier: do not deliver subsequent live
        // events until its pages (or a proven history rescan) close the gap.
        if (entry.needs_difference) return .gap;
        var next: api.channel_sync.Cursor = .{ .pts = entry.pts };
        const decision = try api.channel_sync.advancePts(&next, value.pts, value.count);
        switch (decision) {
            .apply => {
                entry.pts = next.pts;
                switch (update) {
                    .new_channel_message => |message| {
                        entry.last_message_id = @max(
                            entry.last_message_id,
                            messageId(message.message),
                        );
                    },
                    else => {},
                }
            },
            .gap => entry.needs_difference = true,
            .duplicate => {},
        }
        return switch (decision) {
            .apply => .apply,
            .duplicate => .duplicate,
            .gap => .gap,
        };
    }

    /// Validates a server page before the caller publishes message effects.
    /// Established cursors require a history barrier; first subscriptions start now.
    pub fn applyDifference(self: *State, id: i64, value: api.channel_sync.Difference) !bool {
        const entry = self.get(id) orelse return error.UnconfiguredChannel;
        if (entry.rescan_pts != 0) return error.ChannelHistoryRequired;
        if (entry.pages == max_pages) return error.ChannelPageLimit;
        switch (value) {
            .too_long => |page| {
                if (page.dialog.peer != .channel or page.dialog.peer.channel != id) {
                    return error.WrongChannel;
                }
                const pts = page.dialog.pts orelse return error.InvalidChannelPts;
                if (pts < entry.pts or page.dialog.top_message < entry.last_message_id) {
                    return error.RegressingChannelState;
                }
                if (!entry.initialized) {
                    // Initial explicit subscriptions start now, exactly like a
                    // first global getState; historical page messages are ignored.
                    entry.pts = pts;
                    entry.last_message_id = page.dialog.top_message;
                    entry.initialized = true;
                    entry.needs_difference = !page.final;
                    entry.pages = 0;
                    return page.final;
                }
                // An unknown baseline cannot prove that bounded history spans
                // every missed message. Fail closed and retain the old pts.
                if (entry.last_message_id <= 0) return error.ChannelHistoryBaselineRequired;
                const range_size = @as(i64, page.dialog.top_message) - entry.last_message_id;
                if (range_size > max_pages * zmt.history.max_page_ids) {
                    return error.ChannelHistoryRangeLimit;
                }
                if (page.dialog.top_message == entry.last_message_id) {
                    if (!page.final and pts == entry.pts) return error.StalledChannelDifference;
                    entry.pts = pts;
                    entry.needs_difference = !page.final;
                    entry.pages = 0;
                    return page.final;
                }
                entry.rescan_top = page.dialog.top_message;
                entry.rescan_pts = pts;
                entry.rescan_offset = 0;
                entry.needs_difference = true;
                entry.pages = 0;
                return false;
            },
            inline .empty, .complete, .slice => |page| {
                if (page.pts < entry.pts) return error.RegressingChannelState;
                if (!page.final and page.pts == entry.pts) return error.StalledChannelDifference;
                entry.pts = page.pts;
                entry.initialized = true;
                entry.needs_difference = !page.final;
                entry.pages = if (page.final) 0 else entry.pages + 1;
                return page.final;
            },
        }
    }

    pub fn pendingHistory(self: *const State) ?HistoryPending {
        for (self.entries[0..self.len]) |entry| {
            if (entry.rescan_pts == 0 or entry.access_hash == 0) continue;
            const first = @max(entry.last_message_id, entry.rescan_offset) + 1;
            return .{
                .id = entry.id,
                .access_hash = entry.access_hash,
                .first_id = first,
                .count = @intCast(@min(
                    zmt.history.max_page_ids,
                    @as(i64, entry.rescan_top) - first + 1,
                )),
            };
        }
        return null;
    }

    /// Reuses the history worker's exact-ID validation: every requested ID
    /// must be present once, including explicit messageEmpty deletion markers.
    pub fn applyHistory(self: *State, id: i64, page: zmt.history.Page) !bool {
        const entry = self.get(id) orelse return error.UnconfiguredChannel;
        if (entry.rescan_pts == 0) return error.NoChannelRescan;
        if (entry.pages == max_pages) return error.ChannelPageLimit;
        var scan: zmt.history.State = .{};
        const old: api.update_sync.State = .{
            .pts = entry.pts,
            .qts = 0,
            .date = 1,
            .seq = 0,
            .unread_count = 0,
        };
        var baseline = old;
        baseline.pts = entry.rescan_pts;
        try scan.begin(old, baseline, .{
            .from_id = entry.last_message_id + 1,
            .through_id = entry.rescan_top,
            .scope = .{ .channel = .{ .id = id, .access_hash = entry.access_hash } },
        });
        scan.next_id = @as(i64, @max(entry.last_message_id, entry.rescan_offset)) + 1;
        const done = try scan.advance(page);
        entry.pages += 1;
        if (done) {
            entry.pts = entry.rescan_pts;
            entry.last_message_id = entry.rescan_top;
            entry.rescan_top = 0;
            entry.rescan_pts = 0;
            entry.rescan_offset = 0;
            entry.pages = 0;
            entry.needs_difference = true;
        } else {
            entry.rescan_offset = @intCast(scan.next_id - 1);
        }
        return done;
    }

    pub fn validate(self: *const State) !void {
        if (self.len > capacity) return error.InvalidChannelState;
        for (self.entries[0..self.len], 0..) |entry, index| {
            if (entry.id <= 0 or entry.pts < 1 or entry.pages > max_pages or
                entry.last_message_id < 0 or entry.rescan_top < 0 or entry.rescan_pts < 0 or
                entry.rescan_offset < 0)
            {
                return error.InvalidChannelState;
            }
            if (entry.rescan_pts != 0) {
                const range_size = @as(i64, entry.rescan_top) - entry.last_message_id;
                const completed = @as(i64, entry.rescan_offset) - entry.last_message_id;
                const invalid_offset = entry.rescan_offset != 0 and
                    (completed <= 0 or @mod(completed, zmt.history.max_page_ids) != 0);
                if (entry.rescan_pts < entry.pts or range_size <= 0 or
                    range_size > max_pages * zmt.history.max_page_ids or
                    entry.last_message_id == 0 or entry.rescan_offset >= entry.rescan_top or
                    invalid_offset or !entry.needs_difference)
                {
                    return error.InvalidChannelState;
                }
            } else if (entry.rescan_top != 0 or entry.rescan_offset != 0) {
                return error.InvalidChannelState;
            }
            if (!entry.initialized and (entry.pts != 1 or entry.last_message_id != 0 or
                entry.pages != 0 or entry.rescan_pts != 0 or !entry.needs_difference))
            {
                return error.InvalidChannelState;
            }
            for (self.entries[0..index]) |previous| {
                if (previous.id == entry.id) return error.DuplicateChannel;
            }
        }
    }
};

pub fn messageId(message: api.updates.Message) i32 {
    return switch (message) {
        inline else => |value| value.id,
    };
}

test {
    _ = @import("channels_test.zig");
}
