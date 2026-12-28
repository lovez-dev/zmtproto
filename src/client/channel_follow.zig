//! Explicit channel subscriptions for follow(). Pushes are hints: only an
//! authoritative per-channel difference can publish watched messages and commit pts.
const std = @import("std");
const api = @import("zmtproto").api;
const sync = api.channel_sync;
const disk = @import("channel_store.zig");
const Handlers = @import("events.zig").Handlers;
const Read = @import("events.zig").Read;
const Draft = @import("events.zig").Draft;
const Member = @import("events.zig").Member;
const JoinRequest = @import("events.zig").JoinRequest;
const ChatAction = @import("events.zig").ChatAction;
const Account = @import("cursor_store.zig").Binding;
const peers = @import("peers.zig");

pub const Watch = struct {
    peer: api.messages.InputPeer,
    /// A trusted dialog/channel pts, used only when no checkpoint exists.
    initial_pts: i32,
};

const capacity = 32;

pub fn validate(watches: []const Watch) !void {
    if (watches.len > capacity) return error.TooManyChannels;
    for (watches, 0..) |watch, i| {
        _ = try peers.inputChannel(watch.peer);
        if (watch.initial_pts <= 0) return error.InvalidChannelPts;
        for (watches[0..i]) |prior| {
            if (prior.peer.channel.id == watch.peer.channel.id) return error.DuplicateChannel;
        }
    }
}

const Entry = struct {
    pts: i32,
    target: i32 = 0,
    pending: bool = true,
    pages: u16 = 0,
};

pub const Channels = struct {
    watches: []const Watch = &.{},
    ids: [capacity]i64 = undefined,
    entries: [capacity]Entry = undefined,

    /// Watches have passed Options.validate before the session starts following.
    pub fn load(self: *Channels, watches: []const Watch, store: disk.Store, account: Account) !void {
        self.watches = watches;
        for (watches, 0..) |watch, i| {
            const id = watch.peer.channel.id;
            self.ids[i] = id;
            const binding: disk.Binding = .{ .account = account, .channel_id = id };
            const saved = try store.load(binding);
            // Pin the first trusted baseline before any RPC. A failed first
            // page must not let a later dialog snapshot silently skip the gap.
            if (saved == null) try store.save(binding, watch.initial_pts);
            self.entries[i] = .{ .pts = saved orelse watch.initial_pts };
        }
    }

    pub fn watched(self: *const Channels) []const i64 {
        return self.ids[0..self.watches.len];
    }

    pub fn refresh(self: *Channels) void {
        for (self.entries[0..self.watches.len]) |*entry| entry.pending = true;
    }

    pub fn resetBudget(self: *Channels) void {
        for (self.entries[0..self.watches.len]) |*entry| entry.pages = 0;
    }

    fn observe(self: *Channels, item: api.updates.Update) !void {
        if (item == .channel_too_long) {
            const hint = item.channel_too_long;
            const i = std.mem.indexOfScalar(i64, self.watched(), hint.channel_id) orelse return;
            const entry = &self.entries[i];
            if (hint.pts) |pts| {
                if (pts < 0) return error.InvalidChannelPts;
                if (pts <= entry.pts) return;
                entry.target = @max(entry.target, pts);
            }
            entry.pending = true;
            return;
        }
        const cursor = try item.cursor();
        if (cursor != .channel) return;
        const hint = cursor.channel;
        const i = std.mem.indexOfScalar(i64, self.watched(), hint.id) orelse return;
        const entry = &self.entries[i];
        if (hint.pts < 0 or hint.count < 0) return error.InvalidChannelPts;
        entry.target = @max(entry.target, hint.pts);
    }

    pub fn observeEnvelope(self: *Channels, envelope: api.updates.Updates) !void {
        if (self.watches.len == 0) return;
        switch (envelope) {
            .too_long => self.refresh(),
            .short => |short| try self.observe(short.update),
            .updates, .combined => |batch| {
                var it = batch.updates.iterator();
                while (try it.next()) |item| try self.observe(item);
            },
            else => {},
        }
    }

    /// Global pages can contain channel hints even if there was no live push.
    pub fn observePage(self: *Channels, page: api.update_sync.Difference.Page) !void {
        if (self.watches.len == 0) return;
        var it = page.other_updates.iterator();
        while (try it.next()) |item| try self.observe(item);
    }

    pub fn next(self: *Channels, limit: u16) !?usize {
        for (self.entries[0..self.watches.len], 0..) |*entry, i| {
            if (!entry.pending and entry.target <= entry.pts) continue;
            if (entry.pages >= limit) return error.ChannelDifferencePageLimit;
            entry.pages += 1;
            return i;
        }
        return null;
    }

    pub fn request(self: *Channels, i: usize) sync.GetChannelDifference {
        const peer = self.watches[i].peer.channel;
        self.entries[i].pending = false;
        return .{
            .channel = .{ .channel = .{ .channel_id = peer.id, .access_hash = peer.access_hash } },
            .pts = self.entries[i].pts,
        };
    }
};

/// The target is captured at request time. Pushes received during this RPC
/// can require a follow-up page even when this response has the final flag.
pub const Receiver = struct {
    entry: *Entry,
    target: i32,
    binding: disk.Binding,
    store: disk.Store,
    handlers: Handlers,
    failed: *bool,
    account_qts: ?*i32 = null,

    pub fn difference(self: Receiver, bytes: []const u8) !bool {
        errdefer self.failed.* = true;
        const result = try sync.Difference.decode(bytes, api.messages.response_limits);
        const pts, const final = switch (result) {
            .too_long => return error.ChannelDifferenceTooLong,
            inline else => |v| .{ v.pts, v.final },
        };
        if (pts < self.entry.pts) return error.RegressingChannelPts;
        if (final and pts < self.target) return error.IncompleteChannelDifference;
        if (!final and pts == self.entry.pts) return error.StalledChannelDifference;
        switch (result) {
            .complete, .slice => |page| {
                const qts = try checkPage(page, self.binding.channel_id, self.entry.pts);
                try self.handlers.dispatchChannelSince(
                    self.binding.channel_id,
                    page,
                    self.entry.pts,
                );
                if (self.account_qts) |hint| hint.* = @max(hint.*, qts);
            },
            else => {},
        }
        try self.store.save(self.binding, pts);
        self.entry.pts = pts;
        if (!final) self.entry.pending = true;
        return final;
    }
};

fn checkPage(page: sync.Difference.Page, id: i64, previous_pts: i32) !i32 {
    var account_qts: i32 = 0;
    // A final page may only report read boundaries without advancing channel pts.
    // Slices still require progress, and no new message can use this exception.
    const unchanged = page.pts == previous_pts;
    if (unchanged and page.new_messages.count != 0) return error.StalledChannelDifference;
    var messages = page.new_messages.iterator();
    while (try messages.next()) |message| {
        const peer = switch (message) {
            .empty => |v| v.peer orelse return error.UnexpectedChannel,
            inline else => |v| v.peer_id,
        };
        if (peer != .channel or peer.channel != id) return error.UnexpectedChannel;
    }
    var updates = page.other_updates.iterator();
    while (try updates.next()) |item| {
        const read = try Read.fromUpdate(&item);
        if (read) |boundary| {
            // Outbox and topic updates have no channel pts carrying the peer ID.
            if (boundary.peer != .channel or boundary.peer.channel != id)
                return error.UnexpectedChannel;
        } else if (unchanged) return error.StalledChannelDifference;
        switch (item) {
            .channel_too_long => return error.ChannelDifferenceTooLong,
            .new_message, .edit_message, .delete_messages => return error.UnexpectedChannel,
            .channel => |v| if (v.channel_id != id) return error.UnexpectedChannel,
            .message_poll => |v| if (v.peer) |peer| {
                if (peer != .channel or peer.channel != id) return error.UnexpectedChannel;
            },
            .user_typing => return error.UnexpectedChannel,
            .other => {
                const peer = if (try Draft.fromUpdate(&item)) |draft|
                    draft.peer
                else if (try Member.fromUpdate(&item)) |member|
                    member.peer
                else if (try JoinRequest.fromUpdate(&item)) |request|
                    request.peer()
                else if (try ChatAction.fromUpdate(&item)) |action|
                    action.peer
                else
                    null;
                if (peer) |p| {
                    if (p != .channel or p.channel != id) return error.UnexpectedChannel;
                }
            },
            // Reaction updates do not carry channel pts, so the cursor check
            // below cannot establish which channel the message belongs to.
            inline .message_reactions, .bot_message_reaction, .bot_message_reactions => |v| {
                if (v.peer != .channel or v.peer.channel != id) return error.UnexpectedChannel;
            },
            else => {},
        }
        const cursor = try item.cursor();
        if (cursor == .qts) {
            if (cursor.qts < 0) return error.InvalidUpdateState;
            account_qts = @max(account_qts, cursor.qts);
        }
        if (unchanged) switch (cursor) {
            .none => {},
            .channel => |v| {
                if (v.pts != page.pts or v.count != 0) return error.StalledChannelDifference;
            },
            else => return error.StalledChannelDifference,
        };
        if (cursor == .channel) {
            const v = cursor.channel;
            if (v.id != id or v.pts > page.pts or v.pts < 0 or v.count < 0)
                return error.InvalidChannelPts;
        }
    }
    return account_qts;
}

const test_watch: Watch = .{
    .peer = .{ .channel = .{ .id = 77, .access_hash = -71 } },
    .initial_pts = 20,
};
const test_account: Account = .{ .account_id = 200, .api_id = 123, .bot = true };

test "watch validation rejects duplicates, bad peers, missing pts and excess channels" {
    var invalid = test_watch;
    invalid.peer = .{ .chat = 77 };
    try std.testing.expectError(error.InvalidChannel, validate(&.{invalid}));
    invalid = test_watch;
    invalid.initial_pts = 0;
    try std.testing.expectError(error.InvalidChannelPts, validate(&.{invalid}));
    try std.testing.expectError(error.DuplicateChannel, validate(&.{ test_watch, test_watch }));
    const excess: [capacity + 1]Watch = @splat(test_watch);
    try std.testing.expectError(error.TooManyChannels, validate(&excess));
}

fn empty(bytes: []u8, pts: i32, final: bool) ![]const u8 {
    var w: @import("zmtproto").tl.Writer = .{ .output = bytes };
    try w.writeInt(u32, api.constructor_ids.@"updates.channelDifferenceEmpty");
    try w.writeInt(u32, @intFromBool(final));
    try w.writeInt(i32, pts);
    return w.written();
}

test "channel recovery rejects unrelated deletions, members, requests and typing before dispatch" {
    const messages = try api.full.Vector(i32).fromSlice(&.{42}, .{});
    const cases = [_]api.full.Update{
        .{ .updateDeleteMessages = .{ .messages = messages, .pts = 21, .pts_count = 1 } },
        .{ .updateDeleteChannelMessages = .{
            .channel_id = 78,
            .messages = messages,
            .pts = 21,
            .pts_count = 1,
        } },
        .{ .updateChatParticipant = .{
            .flags = 0,
            .chat_id = 77,
            .date = 1000,
            .actor_id = 5,
            .user_id = 6,
            .qts = 4,
        } },
        .{ .updateChannelParticipant = .{
            .flags = 0,
            .channel_id = 78,
            .date = 1000,
            .actor_id = 5,
            .user_id = 6,
            .qts = 4,
        } },
        .{ .updateChannelParticipant = .{
            .flags = 0,
            .channel_id = 77,
            .date = 1000,
            .actor_id = 5,
            .user_id = 6,
            .qts = -1,
        } },
        .{ .updatePendingJoinRequests = .{
            .peer = .{ .peerChannel = .{ .channel_id = 78 } },
            .requests_pending = 1,
            .recent_requesters = try api.full.Vector(i64).fromSlice(&.{6}, .{}),
        } },
        .{ .updateUserTyping = .{
            .flags = 0,
            .user_id = 77,
            .action = .{ .sendMessageTypingAction = .{} },
        } },
        .{ .updateChannelUserTyping = .{
            .flags = 0,
            .channel_id = 78,
            .from_id = .{ .peerUser = .{ .user_id = 6 } },
            .action = .{ .sendMessageRecordAudioAction = .{} },
        } },
    };
    for (cases) |item| {
        var bytes: [96]u8 = undefined;
        var w: @import("zmtproto").tl.Writer = .{ .output = &bytes };
        try w.writeInt(u32, api.constructor_ids.@"updates.channelDifference");
        try w.writeInt(u32, 1);
        try w.writeInt(i32, 21);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(1);
        try item.encode(&w);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        const page = (try sync.Difference.decode(try w.written(), .{})).complete;
        const expected = switch (item) {
            .updateDeleteChannelMessages => error.InvalidChannelPts,
            .updateChannelParticipant => |v| if (v.qts < 0)
                error.InvalidUpdateState
            else
                error.UnexpectedChannel,
            else => error.UnexpectedChannel,
        };
        try std.testing.expectError(expected, checkPage(page, 77, 20));
    }
}

test "channel draft callbacks require a matching channel, progress and a successful handler" {
    const Capture = struct {
        calls: usize = 0,

        fn receive(raw: ?*anyopaque, draft: Draft) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            try std.testing.expectEqual(77, draft.peer.channel);
            try std.testing.expect(draft.draft == .draftMessageEmpty);
            if (self.calls == 1) return error.DraftRejected;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var entry: Entry = .{ .pts = 20 };
    var failed = false;
    var capture: Capture = .{};
    const receiver: Receiver = .{
        .entry = &entry,
        .target = 21,
        .binding = .{ .account = test_account, .channel_id = 77 },
        .store = .{ .io = std.testing.io, .dir = tmp.dir },
        .handlers = .{ .context = &capture, .on_draft = Capture.receive },
        .failed = &failed,
    };
    try receiver.store.save(receiver.binding, entry.pts);

    var bytes: [96]u8 = undefined;
    for ([_]api.full.Peer{
        .{ .peerUser = .{ .user_id = 77 } },
        .{ .peerChannel = .{ .channel_id = 78 } },
        .{ .peerChannel = .{ .channel_id = 77 } },
    }) |peer| {
        var w: @import("zmtproto").tl.Writer = .{ .output = &bytes };
        try w.writeInt(u32, api.constructor_ids.@"updates.channelDifference");
        try w.writeInt(u32, 1);
        try w.writeInt(i32, 21);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(1);
        try (api.full.Update{ .updateDraftMessage = .{
            .flags = 0,
            .peer = peer,
            .draft = .{ .draftMessageEmpty = .{ .flags = 0 } },
        } }).encode(&w);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        const body = try w.written();
        failed = false;
        if (peer != .peerChannel or peer.peerChannel.channel_id != 77) {
            try std.testing.expectError(error.UnexpectedChannel, receiver.difference(body));
            try std.testing.expectEqual(0, capture.calls);
            continue;
        }

        try std.testing.expectError(error.DraftRejected, receiver.difference(body));
        try std.testing.expect(failed and entry.pts == 20);
        try std.testing.expectEqual(20, (try receiver.store.load(receiver.binding)).?);
        failed = false;
        try std.testing.expect(try receiver.difference(body));
        try std.testing.expect(!failed and entry.pts == 21);
        try std.testing.expectEqual(21, (try receiver.store.load(receiver.binding)).?);
        try std.testing.expectError(error.StalledChannelDifference, receiver.difference(body));
        try std.testing.expectEqual(2, capture.calls);
    }
}

test "channel read callbacks reject foreign topics and commit only after success" {
    const Capture = struct {
        calls: usize = 0,

        fn receive(raw: ?*anyopaque, read: Read) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.calls += 1;
            try std.testing.expectEqual(77, read.peer.channel);
            try std.testing.expectEqual(31, read.top_msg_id.?);
            try std.testing.expectEqual(42, read.max_id);
            if (self.calls == 1) return error.ReadRejected;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var entry: Entry = .{ .pts = 20 };
    var failed = false;
    var capture: Capture = .{};
    const receiver: Receiver = .{
        .entry = &entry,
        .target = 21,
        .binding = .{ .account = test_account, .channel_id = 77 },
        .store = .{ .io = std.testing.io, .dir = tmp.dir },
        .handlers = .{ .context = &capture, .on_read = Capture.receive },
        .failed = &failed,
    };
    try receiver.store.save(receiver.binding, entry.pts);

    var bytes: [96]u8 = undefined;
    for ([_]i64{ 78, 77 }) |id| {
        var w: @import("zmtproto").tl.Writer = .{ .output = &bytes };
        try w.writeInt(u32, api.constructor_ids.@"updates.channelDifference");
        try w.writeInt(u32, 1);
        try w.writeInt(i32, 21);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(1);
        try (api.full.Update{ .updateReadChannelDiscussionOutbox = .{
            .channel_id = id,
            .top_msg_id = 31,
            .read_max_id = 42,
        } }).encode(&w);
        try w.writeVectorHeader(0);
        try w.writeVectorHeader(0);
        const body = try w.written();
        failed = false;
        const expected = if (id == 78) error.UnexpectedChannel else error.ReadRejected;
        try std.testing.expectError(expected, receiver.difference(body));
        try std.testing.expect(failed and entry.pts == 20);
        try std.testing.expectEqual(20, (try receiver.store.load(receiver.binding)).?);
        if (id == 78) {
            try std.testing.expectEqual(0, capture.calls);
            continue;
        }
        failed = false;
        try std.testing.expect(try receiver.difference(body));
        try std.testing.expect(!failed and entry.pts == 21);
        try std.testing.expectEqual(21, (try receiver.store.load(receiver.binding)).?);
        try std.testing.expectEqual(2, capture.calls);

        // Reconnection can deliver another read-only final page at the same pts.
        try std.testing.expect(try receiver.difference(body));
        try std.testing.expectEqual(3, capture.calls);
        try std.testing.expectEqual(21, (try receiver.store.load(receiver.binding)).?);

        // The same payload must never allow a stalled non-final page.
        std.mem.writeInt(u32, bytes[4..8], 0, .little);
        try std.testing.expectError(error.StalledChannelDifference, receiver.difference(body));
        try std.testing.expectEqual(3, capture.calls);
    }
}

test "late channel hints survive final replies and are bounded independently" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: disk.Store = .{ .io = std.testing.io, .dir = tmp.dir };
    var second = test_watch;
    second.peer.channel.id += 1;
    const watches = [_]Watch{ test_watch, second };
    var channels: Channels = .{};
    try channels.load(&watches, store, test_account);
    var reopened: Channels = .{};
    var newer = test_watch;
    newer.initial_pts = 30;
    try reopened.load(&.{newer}, store, test_account);
    try std.testing.expectEqual(20, reopened.request(0).pts);
    var failed = false;
    const receiver: Receiver = .{
        .entry = &channels.entries[0],
        .target = 0,
        .binding = .{ .account = test_account, .channel_id = 77 },
        .store = store,
        .handlers = .{},
        .failed = &failed,
    };
    var bytes: [32]u8 = undefined;
    try std.testing.expectEqual(0, (try channels.next(2)).?);
    try std.testing.expectEqual(20, channels.request(0).pts);
    try channels.observe(.{ .channel_too_long = .{ .channel_id = 77, .pts = 23 } });
    try std.testing.expect(try receiver.difference(try empty(&bytes, 21, true)));
    try std.testing.expectEqual(0, (try channels.next(2)).?);
    try std.testing.expectEqual(21, channels.request(0).pts);
    try std.testing.expect(try receiver.difference(try empty(&bytes, 23, true)));
    try std.testing.expectEqual(1, (try channels.next(2)).?);
    try std.testing.expectEqual(20, channels.request(1).pts);
    try std.testing.expect(try channels.next(2) == null);
    try channels.observe(.{ .channel_too_long = .{ .channel_id = 77, .pts = null } });
    try std.testing.expectError(error.ChannelDifferencePageLimit, channels.next(2));
    try std.testing.expect(!failed);
}

test "unmet targets, stalled pages, foreign messages and regression preserve channel pts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var entry: Entry = .{ .pts = 20 };
    var failed = false;
    const receiver: Receiver = .{
        .entry = &entry,
        .target = 23,
        .binding = .{ .account = test_account, .channel_id = 77 },
        .store = .{ .io = std.testing.io, .dir = tmp.dir },
        .handlers = .{},
        .failed = &failed,
    };
    try receiver.store.save(receiver.binding, entry.pts);
    var bytes: [128]u8 = undefined;
    try std.testing.expectError(
        error.RegressingChannelPts,
        receiver.difference(try empty(&bytes, 19, true)),
    );
    try std.testing.expectError(
        error.StalledChannelDifference,
        receiver.difference(try empty(&bytes, 20, false)),
    );
    try std.testing.expectError(
        error.IncompleteChannelDifference,
        receiver.difference(try empty(&bytes, 21, true)),
    );
    var w: @import("zmtproto").tl.Writer = .{ .output = &bytes };
    const tags = api.constructor_ids;
    try w.writeInt(u32, tags.@"updates.channelDifference");
    try w.writeInt(u32, 1);
    try w.writeInt(i32, 23);
    try w.writeVectorHeader(1);
    try w.writeInt(u32, tags.messageEmpty);
    try w.writeInt(u32, 1);
    try w.writeInt(i32, 42);
    try w.writeInt(u32, tags.peerChannel);
    try w.writeInt(i64, 78);
    for (0..3) |_| try w.writeVectorHeader(0);
    try std.testing.expectError(error.UnexpectedChannel, receiver.difference(try w.written()));
    w = .{ .output = &bytes };
    try w.writeInt(u32, tags.@"updates.channelDifference");
    try w.writeInt(u32, 1);
    try w.writeInt(i32, 23);
    try w.writeVectorHeader(0);
    try w.writeVectorHeader(1);
    try w.writeInt(u32, tags.updateMessageReactions);
    try w.writeInt(u32, 0);
    try w.writeInt(u32, tags.peerChannel);
    try w.writeInt(i64, 78);
    try w.writeInt(i32, 42);
    try w.writeInt(u32, tags.messageReactions);
    try w.writeInt(u32, 0);
    for (0..3) |_| try w.writeVectorHeader(0);
    try std.testing.expectError(error.UnexpectedChannel, receiver.difference(try w.written()));
    try std.testing.expect(failed and entry.pts == 20);
    try std.testing.expectEqual(20, (try receiver.store.load(receiver.binding)).?);
}
