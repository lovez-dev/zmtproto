//! Nonblocking, single-flight history and channel RPCs. Only value-owned request
//! metadata survives a receive. The runtime checkpoints each applied candidate.
const std = @import("std");
const zmt = @import("zmtproto");
const Snapshot = @import("recovery.zig").Snapshot;
const history = @import("history.zig");

pub const Bounds = struct { from_id: ?i32 = null, through_id: ?i32 = null };
pub const Completion = enum { unmatched, applied, resynchronize };
const Kind = enum { baseline, history, qts_difference, channel, channel_history };
const Pending = struct {
    id: u64,
    kind: Kind,
    channel_id: i64 = 0,
    history_checkpoint: ?history.State = null,
};
pub const max_qts_pages = 128;

pub const State = struct {
    pending: ?Pending = null,
    need_baseline: bool = false,
    /// Connection-local budget; restart resumes the durable finished checkpoint.
    qts_pages: u8 = 0,

    pub fn recovering(self: *const State, snapshot: *const Snapshot) bool {
        return self.need_baseline or snapshot.history.active;
    }

    pub fn beginHistory(self: *State, bounds: Bounds) !void {
        const first = bounds.from_id orelse return error.DifferenceTooLong;
        const last = bounds.through_id orelse return error.DifferenceTooLong;
        if (first <= 0 or last < first or @as(i64, last) - first + 1 >
            zmt.history.max_range_ids) return error.InvalidHistoryBounds;
        if (self.pending != null) return error.PendingRecoveryRequest;
        self.need_baseline = true;
    }

    pub fn matches(self: *const State, id: u64) bool {
        return if (self.pending) |item| item.id == id else false;
    }

    /// Call after the previous receive batch has been consumed. The query's
    /// borrowed fields are encoded synchronously by Client.request.
    pub fn schedule(self: *State, client: anytype, snapshot: *const Snapshot, deadline: u64) !bool {
        if (self.pending != null) return false;
        if (self.need_baseline) {
            const id = try client.request(zmt.api.messages.GetState{}, deadline);
            self.pending = .{ .id = id, .kind = .baseline };
        } else if (snapshot.history.active) {
            const query = try snapshot.history.next();
            if (snapshot.history.finished()) {
                const current = snapshot.updates orelse return error.MissingUpdateState;
                if (!std.meta.eql(current, snapshot.history.old))
                    return error.HistoryCursorChanged;
                if (self.qts_pages >= max_qts_pages) return error.DifferencePageLimit;
                const id = try client.request(
                    zmt.api.update_sync.GetDifference{ .state = current },
                    deadline,
                );
                self.qts_pages += 1;
                self.pending = .{
                    .id = id,
                    .kind = .qts_difference,
                    .history_checkpoint = snapshot.history,
                };
            } else {
                const id = try client.request(
                    query orelse return error.InvalidHistoryCheckpoint,
                    deadline,
                );
                self.pending = .{ .id = id, .kind = .history };
            }
        } else if (snapshot.channels.pendingHistory()) |item| {
            const id = try client.request(item.query(), deadline);
            self.pending = .{ .id = id, .kind = .channel_history, .channel_id = item.id };
        } else if (snapshot.channels.pending()) |item| {
            const id = try client.request(item.query(), deadline);
            self.pending = .{ .id = id, .kind = .channel, .channel_id = item.id };
        } else return false;
        return true;
    }

    /// Decode and apply to a disposable candidate; the caller must save before
    /// publishing or acknowledging. A failure retains pending correlation and
    /// leaves the published snapshot untouched.
    pub fn complete(self: *State, candidate: *Snapshot, io: std.Io, id: u64, bytes: []const u8, bounds: Bounds) !Completion {
        const item = self.pending orelse return .unmatched;
        if (item.id != id) return .unmatched;
        var result: Completion = .applied;
        switch (item.kind) {
            .baseline => {
                const old = candidate.updates orelse return error.MissingUpdateState;
                const baseline = try zmt.api.messages.State.decode(bytes, .{});
                try candidate.history.begin(old, baseline, .{
                    .from_id = bounds.from_id orelse return error.InvalidHistoryBounds,
                    .through_id = bounds.through_id orelse return error.InvalidHistoryBounds,
                });
            },
            .history => {
                const page = try history.Page.decode(bytes, zmt.api.messages.response_limits);
                if (try history.apply(candidate, io, page)) result = .resynchronize;
            },
            .qts_difference => {
                if (!std.meta.eql(item.history_checkpoint.?, candidate.history))
                    return error.HistoryCursorChanged;
                const page = try zmt.api.update_sync.Difference.decode(
                    bytes,
                    zmt.api.messages.response_limits,
                );
                if (try history.qtsDifference(candidate, io, page)) result = .resynchronize;
            },
            .channel => {
                const page = try zmt.api.channel_sync.Difference.decode(
                    bytes,
                    zmt.api.messages.response_limits,
                );
                _ = try candidate.channelDifference(io, item.channel_id, page);
            },
            .channel_history => {
                const page = try history.Page.decode(bytes, zmt.api.messages.response_limits);
                _ = try candidate.channelHistory(io, item.channel_id, page);
            },
        }
        self.pending = null;
        if (item.kind == .baseline) self.need_baseline = false;
        return result;
    }
};

const TestClient = struct {
    next_id: u64 = 64,
    last_tag: u32 = 0,
    calls: usize = 0,

    fn request(self: *TestClient, query: anytype, deadline: u64) !u64 {
        if (deadline == 0) return error.ExpiredDeadline;
        var bytes: [4096]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &bytes };
        try query.encode(&writer);
        self.last_tag = std.mem.readInt(u32, bytes[0..4], .little);
        self.calls += 1;
        defer self.next_id += 4;
        return self.next_id;
    }
};

fn testSnapshot() !Snapshot {
    return .{ .flow = try @import("flow.zig").Flow.init(false, 100, 200), .updates = .{ .pts = 10, .qts = 2, .date = 20, .seq = 3, .unread_count = 0 } };
}

fn stateBytes(output: []u8, qts: i32) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, 0xa56c2a3e);
    for ([_]i32{ 20, qts, 30, 4, 0 }) |value| try writer.writeInt(i32, value);
    return writer.written();
}

test "history and channel difference services copy long UTF-8 text before buffer reuse" {
    const ids = zmt.api.constructor_ids;
    const chars: [1500][3]u8 = @splat("文".*);
    const text = std.mem.asBytes(&chars);
    for ([_]Kind{ .history, .channel }) |kind| {
        var candidate = try testSnapshot();
        defer candidate.clear();
        candidate.flow.echo = true;
        var bytes: [5000]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &bytes };
        if (kind == .history) {
            const old = candidate.updates.?;
            var baseline = old;
            baseline.pts += 1;
            try candidate.history.begin(old, baseline, .{ .from_id = 42, .through_id = 42 });
            try writer.writeInt(u32, ids.@"messages.messages");
        } else {
            try candidate.configurePeers(.{ .channels = &.{.{ .id = 7, .access_hash = 99 }} });
            try writer.writeInt(u32, ids.@"updates.channelDifference");
            try writer.writeInt(u32, 1);
            try writer.writeInt(i32, 12);
        }
        try writer.writeVectorHeader(1);
        const message: zmt.api.full.Message = .{ .message = .{
            .flags = 0,
            .flags2 = 0,
            .id = 42,
            .peer_id = if (kind == .history)
                .{ .peerUser = .{ .user_id = 100 } }
            else
                .{ .peerChannel = .{ .channel_id = 7 } },
            .date = 1001,
            .message = text,
        } };
        try message.encode(&writer);
        for (0..3) |_| try writer.writeVectorHeader(0);

        var state: State = .{};
        var client: TestClient = .{};
        try std.testing.expect(try state.schedule(&client, &candidate, 100));
        try std.testing.expectEqual(kind, state.pending.?.kind);
        const result = try state.complete(
            &candidate,
            std.testing.io,
            64,
            try writer.written(),
            .{},
        );
        const expected: Completion = if (kind == .history) .resynchronize else .applied;
        try std.testing.expectEqual(expected, result);
        @memset(&bytes, 0);
        try std.testing.expectEqual(@as(usize, 1), candidate.flow.len);
        try std.testing.expectEqualStrings(text, candidate.flow.queue[0].text[0..candidate.flow.queue[0].len]);
    }
}

test "services checkpoint a history baseline before issuing bounded message reads" {
    var current = try testSnapshot();
    defer current.clear();
    var candidate = current;
    defer candidate.clear();
    var state: State = .{};
    var client: TestClient = .{};
    const bounds: Bounds = .{ .from_id = 7, .through_id = 11 };
    try state.beginHistory(bounds);
    try std.testing.expect(state.recovering(&current));
    try std.testing.expect(try state.schedule(&client, &current, 100));
    try std.testing.expect(!try state.schedule(&client, &current, 100));
    try std.testing.expectEqual(@as(usize, 1), client.calls);
    var bytes: [24]u8 = undefined;
    const result = try state.complete(&candidate, std.testing.io, 64, try stateBytes(&bytes, 2), bounds);
    try std.testing.expectEqual(Completion.applied, result);
    try std.testing.expect(candidate.history.active);
    try std.testing.expect(!current.history.active);
    try std.testing.expectEqual(@as(i32, 10), candidate.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 20), candidate.history.baseline.pts);
    // A restart needs only the persisted history state, not an old RPC ID.
    var restarted: State = .{};
    try std.testing.expect(try restarted.schedule(&client, &candidate, 100));
    try std.testing.expectEqual(Kind.history, restarted.pending.?.kind);
}

test "services correlate channel replies and preserve the published global cursor" {
    var current = try testSnapshot();
    defer current.clear();
    try current.channels.watch(7, 99);
    var candidate = current;
    defer candidate.clear();
    var state: State = .{};
    var client: TestClient = .{};
    try std.testing.expect(try state.schedule(&client, &current, 100));
    var bytes: [12]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0x3e11affb);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i32, 12);
    try std.testing.expectEqual(Completion.unmatched, try state.complete(&candidate, std.testing.io, 60, &bytes, .{}));
    try std.testing.expect(state.matches(64));
    try std.testing.expectEqual(Completion.applied, try state.complete(&candidate, std.testing.io, 64, &bytes, .{}));
    try std.testing.expectEqual(@as(i32, 1), current.channels.get(7).?.pts);
    try std.testing.expectEqual(@as(i32, 12), candidate.channels.get(7).?.pts);
    try std.testing.expectEqual(@as(i32, 10), candidate.updates.?.pts);
    try std.testing.expect(state.pending == null);
}

test "services reject a regressing qts baseline without clearing the request" {
    var candidate = try testSnapshot();
    defer candidate.clear();
    var state: State = .{};
    var client: TestClient = .{};
    const bounds: Bounds = .{ .from_id = 7, .through_id = 11 };
    try state.beginHistory(bounds);
    _ = try state.schedule(&client, &candidate, 100);
    var bytes: [24]u8 = undefined;
    try std.testing.expectError(error.RegressingHistoryBaseline, state.complete(
        &candidate,
        std.testing.io,
        64,
        try stateBytes(&bytes, 1),
        bounds,
    ));
    try std.testing.expect(state.matches(64));
    try std.testing.expect(state.need_baseline);
    try std.testing.expect(!candidate.history.active);
    try std.testing.expectEqual(@as(i32, 10), candidate.updates.?.pts);
}
