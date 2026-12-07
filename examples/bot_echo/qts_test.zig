const std = @import("std");
const zmt = @import("zmtproto");
const bridge = @import("history.zig");
const Snapshot = @import("recovery.zig").Snapshot;
const services = @import("services.zig");
const store = @import("store.zig");
const full = zmt.api.full;
const sync = zmt.api.update_sync;
const testing = std.testing;

const old: sync.State = .{ .pts = 10, .qts = 2, .date = 20, .seq = 3, .unread_count = 0 };
const target: sync.State = .{ .pts = 30, .qts = 8, .date = 40, .seq = 5, .unread_count = 0 };

fn message(id: i32, text: []const u8) full.Message {
    return .{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .id = id,
        .peer_id = .{ .peerUser = .{ .user_id = 100 } },
        .date = 25,
        .message = text,
    } };
}

fn scan(items: []const full.Message) !bridge.Page {
    return .{
        .messages = try full.Vector(full.Message).fromSlice(items, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    };
}

fn begin() !Snapshot {
    var snapshot: Snapshot = .{
        .flow = try @import("flow.zig").Flow.init(true, 100, 200),
        .updates = old,
        .actions_enabled = true,
    };
    try snapshot.history.begin(old, target, .{ .from_id = 41, .through_id = 42, .page_size = 1 });
    return snapshot;
}

fn finished() !Snapshot {
    var snapshot = try begin();
    errdefer snapshot.clear();
    _ = try bridge.apply(&snapshot, testing.io, try scan(&.{message(41, "existing")}));
    _ = try bridge.apply(&snapshot, testing.io, try scan(&.{message(42, "second")}));
    return snapshot;
}

// Encode independent pinned constructors, then decode exactly as the RPC path does.
fn differenceBytes(
    output: []u8,
    sliced: bool,
    state: sync.State,
    messages: []const full.Message,
    updates: []const full.Update,
) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    try writer.writeInt(u32, if (sliced) 0x07c52f53 else 0xb78fca40);
    try writer.writeInt(u32, 0); // flags: no topics
    try writer.writeVectorHeader(@intCast(messages.len));
    for (messages) |item| try item.encode(&writer);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(@intCast(updates.len));
    for (updates) |item| try item.encode(&writer);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try state.encode(&writer);
    return writer.written();
}

const Client = struct {
    calls: usize = 0,
    next_id: u64 = 64,
    last: [128]u8 = undefined,
    len: usize = 0,

    pub fn request(self: *Client, query: anytype, deadline: u64) !u64 {
        if (deadline == 0) return error.ExpiredDeadline;
        var writer: zmt.tl.Writer = .{ .output = &self.last };
        try query.encode(&writer);
        self.len = writer.position;
        self.calls += 1;
        defer self.next_id += 4;
        return self.next_id;
    }
};

test "qts scan keeps the old global cursor until its last page and never skips qts" {
    var snapshot = try begin();
    defer snapshot.clear();
    const first = try scan(&.{message(41, "existing")});
    try testing.expect(!try bridge.apply(&snapshot, testing.io, first));
    try testing.expectEqualDeep(old, snapshot.updates.?);
    const last = try scan(&.{message(42, "second")});
    try testing.expect(!try bridge.apply(&snapshot, testing.io, last));
    var mixed = target;
    mixed.qts = old.qts;
    try testing.expectEqualDeep(mixed, snapshot.updates.?);
    try testing.expectEqualDeep(mixed, snapshot.history.old);
    try testing.expect(snapshot.history.finished());
    try testing.expect(snapshot.history.active);
    try testing.expectEqual(@as(i32, 8), snapshot.history.baseline.qts);
    try testing.expect((try snapshot.history.next()) == null);

    var state: services.State = .{};
    var client: Client = .{};
    try testing.expect(state.recovering(&snapshot));
    try testing.expect(try state.schedule(&client, &snapshot, 100));
    try testing.expect(!try state.schedule(&client, &snapshot, 100));
    try testing.expectEqual(@as(usize, 1), client.calls);
    const query = try full.UpdatesGetDifference.decode(client.last[0..client.len], .{});
    try testing.expectEqual(@as(u32, 6), query.flags);
    try testing.expectEqual(@as(i32, 30), query.pts);
    try testing.expectEqual(@as(i32, 40), query.date);
    try testing.expectEqual(@as(i32, 2), query.qts);
    try testing.expectEqual(@as(?i32, 8), query.qts_limit);
}

fn inlineQuery(id: i64, actor: i64) full.Update {
    return .{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = id,
        .user_id = actor,
        .query = "copied query",
        .offset = "",
    } };
}

test "qts authoritative slices and final preserve actor filtering dedup and unknown sends" {
    var snapshot = try finished();
    defer snapshot.clear();
    const random_id = snapshot.flow.queue[0].random_id;
    snapshot.flow.uncertain = true;
    var state: services.State = .{};
    var client: Client = .{};
    _ = try state.schedule(&client, &snapshot, 100);
    var output: [4096]u8 = undefined;
    var middle = target;
    middle.pts = 31;
    middle.qts = 5;
    middle.date = 41;
    middle.seq = 0; // Intermediate seq is not a final sequence boundary.
    const queries = [_]full.Update{
        inlineQuery(101, 100), inlineQuery(102, 999), inlineQuery(101, 100),
        .{
            .updateBotMessageReactions = .{
                .peer = .{ .peerUser = .{ .user_id = 100 } },
                .msg_id = 41,
                .date = 41,
                .reactions = try full.Vector(full.ReactionCount).fromSlice(&.{}, .{}),
                .qts = 100, // The page state, not this event cursor, is authoritative.
            },
        },
    };
    const sliced = try differenceBytes(
        &output,
        true,
        middle,
        &.{message(41, "existing")},
        &queries,
    );
    try testing.expectEqual(services.Completion.applied, try state.complete(
        &snapshot,
        testing.io,
        64,
        sliced,
        .{},
    ));
    @memset(&output, 0x55);
    try testing.expectEqual(@as(i32, 5), snapshot.updates.?.qts);
    try testing.expectEqual(@as(i32, 5), snapshot.updates.?.seq);
    try testing.expectEqual(@as(i32, 8), snapshot.history.baseline.qts);
    try testing.expectEqual(@as(i32, 31), snapshot.history.baseline.pts);
    try testing.expectEqual(@as(i32, 41), snapshot.history.baseline.date);
    try testing.expectEqualDeep(snapshot.updates.?, snapshot.history.old);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.len);
    try testing.expectEqual(random_id, snapshot.flow.queue[0].random_id);
    try testing.expect(snapshot.flow.uncertain);
    try testing.expectEqual(@as(usize, 1), snapshot.actions.len);

    // A slice beyond the target still needs an authoritative final full state.
    _ = try state.schedule(&client, &snapshot, 100);
    middle.qts = 9;
    middle.seq = 6;
    const past_target = try differenceBytes(&output, true, middle, &.{}, &queries);
    try testing.expectEqual(services.Completion.applied, try state.complete(
        &snapshot,
        testing.io,
        68,
        past_target,
        .{},
    ));
    try testing.expect(snapshot.history.active);
    try testing.expectEqual(@as(i32, 8), snapshot.history.baseline.qts);
    _ = try state.schedule(&client, &snapshot, 100);
    const final = try differenceBytes(&output, false, middle, &.{}, &queries);
    try testing.expectEqual(services.Completion.resynchronize, try state.complete(
        &snapshot,
        testing.io,
        72,
        final,
        .{},
    ));
    try testing.expect(!snapshot.history.active);
    try testing.expectEqualDeep(middle, snapshot.updates.?);
    try testing.expectEqual(@as(usize, 1), snapshot.actions.len);
    try testing.expectEqual(random_id, snapshot.flow.queue[0].random_id);
    try testing.expect(snapshot.flow.uncertain);
    try testing.expectError(error.SendOutcomeUnknown, snapshot.flow.next());
}

test "qts finished mixed stage roundtrips v4 snapshot and resumes difference without rescanning" {
    var snapshot = try finished();
    defer snapshot.clear();
    const random_id = snapshot.flow.queue[0].random_id;
    snapshot.flow.uncertain = true;
    var checkpoint: [64 * 1024]u8 = undefined;
    const encoded = try store.encode(&snapshot, &checkpoint);
    try testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, encoded[0..4], .little));
    var restored = try store.decode(encoded);
    defer restored.clear();
    try testing.expectEqualDeep(snapshot.history, restored.history);
    try testing.expectEqualDeep(snapshot.updates, restored.updates);
    try testing.expectEqual(random_id, restored.flow.queue[0].random_id);
    try testing.expect(restored.flow.uncertain);
    try testing.expect(restored.history.finished());
    var state: services.State = .{};
    var client: Client = .{};
    _ = try state.schedule(&client, &restored, 100);
    const query = try full.UpdatesGetDifference.decode(client.last[0..client.len], .{});
    try testing.expectEqual(@as(i32, 2), query.qts);
    try testing.expectEqual(@as(i32, 30), query.pts);
}

test "qts malformed wrong and stale correlation leave the finished checkpoint intact" {
    var snapshot = try finished();
    defer snapshot.clear();
    const initial = snapshot.history;
    var state: services.State = .{};
    var client: Client = .{};
    _ = try state.schedule(&client, &snapshot, 100);
    try testing.expectEqual(services.Completion.unmatched, try state.complete(
        &snapshot,
        testing.io,
        60,
        &.{},
        .{},
    ));
    try testing.expectError(error.EndOfInput, state.complete(&snapshot, testing.io, 64, &.{}, .{}));
    try testing.expect(state.matches(64));
    try testing.expectEqualDeep(initial, snapshot.history);
    snapshot.history.baseline.qts += 1;
    try testing.expectError(error.HistoryCursorChanged, state.complete(
        &snapshot,
        testing.io,
        64,
        &.{},
        .{},
    ));
    snapshot.history = initial;
    snapshot.updates.?.qts += 1;
    var output: [256]u8 = undefined;
    const bytes = try differenceBytes(&output, false, target, &.{}, &.{});
    try testing.expectError(error.HistoryCursorChanged, state.complete(
        &snapshot,
        testing.io,
        64,
        bytes,
        .{},
    ));
    try testing.expect(state.matches(64));
    try testing.expectEqualDeep(initial, snapshot.history);
}

test "qts regression no progress empty and TooLong stop without losing the finished scan" {
    var snapshot = try finished();
    defer snapshot.clear();
    const initial = snapshot.updates.?;
    const checkpoint = snapshot.history;
    var state: services.State = .{};
    var client: Client = .{};
    _ = try state.schedule(&client, &snapshot, 100);
    var output: [256]u8 = undefined;
    var regressing = target;
    regressing.qts = 1;
    const regression = try differenceBytes(&output, false, regressing, &.{}, &.{});
    try testing.expectError(error.RegressingUpdateState, state.complete(
        &snapshot,
        testing.io,
        64,
        regression,
        .{},
    ));
    const stalled = try differenceBytes(&output, true, initial, &.{}, &.{});
    try testing.expectError(error.NoProgress, state.complete(
        &snapshot,
        testing.io,
        64,
        stalled,
        .{},
    ));
    const stalled_final = try differenceBytes(&output, false, initial, &.{}, &.{});
    try testing.expectError(error.NoProgress, state.complete(
        &snapshot,
        testing.io,
        64,
        stalled_final,
        .{},
    ));
    var writer: zmt.tl.Writer = .{ .output = &output };
    try writer.writeInt(u32, 0x5d75a138);
    try writer.writeInt(i32, 40);
    try writer.writeInt(i32, 5);
    try testing.expectError(error.NoProgress, state.complete(
        &snapshot,
        testing.io,
        64,
        try writer.written(),
        .{},
    ));
    writer.position = 0;
    try writer.writeInt(u32, 0x4afe8f6d);
    try writer.writeInt(i32, 50);
    try testing.expectError(error.DifferenceTooLong, state.complete(
        &snapshot,
        testing.io,
        64,
        try writer.written(),
        .{},
    ));
    try testing.expect(state.matches(64));
    try testing.expectEqualDeep(initial, snapshot.updates.?);
    try testing.expectEqualDeep(checkpoint, snapshot.history);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.len);
}

test "qts callback failure rolls back copied effects cursors and uncertain random IDs" {
    var snapshot = try finished();
    defer snapshot.clear();
    snapshot.flow.uncertain = true;
    const random_id = snapshot.flow.queue[0].random_id;
    const checkpoint = snapshot.history;
    const initial = snapshot.updates.?;
    var output: [4096]u8 = undefined;
    const bytes = try differenceBytes(&output, false, target, &.{
        message(43, "new"), message(44, &.{0xff}),
    }, &.{});
    const value = try sync.Difference.decode(bytes, .{});
    try testing.expectError(error.InvalidText, bridge.qtsDifference(&snapshot, testing.io, value));
    try testing.expectEqualDeep(checkpoint, snapshot.history);
    try testing.expectEqualDeep(initial, snapshot.updates.?);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.len);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.seen_len);
    try testing.expectEqual(random_id, snapshot.flow.queue[0].random_id);
    try testing.expect(snapshot.flow.uncertain);
}

test "qts final below target keeps recovering and connection budget stops at 128 requests" {
    var snapshot = try finished();
    defer snapshot.clear();
    var state: services.State = .{};
    var client: Client = .{};
    var output: [256]u8 = undefined;
    var intermediate = target;
    intermediate.qts = 3;
    _ = try state.schedule(&client, &snapshot, 100);
    try testing.expectEqual(services.Completion.applied, try state.complete(
        &snapshot,
        testing.io,
        64,
        try differenceBytes(&output, false, intermediate, &.{}, &.{}),
        .{},
    ));
    try testing.expect(state.recovering(&snapshot));
    try testing.expect(snapshot.history.finished());
    try testing.expectEqual(@as(i32, 3), snapshot.history.old.qts);
    // The initial final page and 127 advancing slices exhaust this connection.
    for (0..127) |index| {
        _ = try state.schedule(&client, &snapshot, 100);
        intermediate.qts += 1;
        const id = 68 + @as(u64, @intCast(index)) * 4;
        _ = try state.complete(
            &snapshot,
            testing.io,
            id,
            try differenceBytes(&output, true, intermediate, &.{}, &.{}),
            .{},
        );
    }
    try testing.expectEqual(@as(u8, 128), state.qts_pages);
    try testing.expectError(error.DifferencePageLimit, state.schedule(&client, &snapshot, 100));
    try testing.expectEqual(@as(usize, 128), client.calls);
    try testing.expect(snapshot.history.finished());
    var restarted: services.State = .{};
    _ = try restarted.schedule(&client, &snapshot, 100);
    const query = try full.UpdatesGetDifference.decode(client.last[0..client.len], .{});
    try testing.expectEqual(@as(i32, 130), query.qts);
}

test "qts slice beyond target roundtrips and still requires a final full state" {
    var snapshot = try finished();
    defer snapshot.clear();
    var output: [512]u8 = undefined;
    var past_target = target;
    past_target.qts = 9;
    const slice = try sync.Difference.decode(
        try differenceBytes(&output, true, past_target, &.{}, &.{}),
        .{},
    );
    try testing.expect(!try bridge.qtsDifference(&snapshot, testing.io, slice));
    try testing.expectEqual(@as(i32, 8), snapshot.history.baseline.qts);
    var checkpoint: [64 * 1024]u8 = undefined;
    var restored = try store.decode(try store.encode(&snapshot, &checkpoint));
    defer restored.clear();
    try testing.expectEqualDeep(snapshot.history, restored.history);
    try testing.expectEqual(@as(i32, 9), restored.history.old.qts);
    try testing.expectError(error.NoProgress, bridge.qtsDifference(
        &restored,
        testing.io,
        .{ .empty = .{ .date = 40, .seq = 5 } },
    ));
    const final = try sync.Difference.decode(
        try differenceBytes(&output, false, past_target, &.{}, &.{}),
        .{},
    );
    try testing.expect(try bridge.qtsDifference(&restored, testing.io, final));
    try testing.expect(!restored.history.active);
    try testing.expectEqualDeep(past_target, restored.updates.?);
}

const Cancellation = struct {
    remaining: usize = 1,

    fn check(userdata: ?*anyopaque) std.Io.Cancelable!void {
        const self: *Cancellation = @ptrCast(@alignCast(userdata.?));
        if (self.remaining == 0) return error.Canceled;
        self.remaining -= 1;
    }
};

test "qts cancellation after difference callbacks retains checkpoint and copied outbox" {
    var snapshot = try finished();
    defer snapshot.clear();
    const checkpoint = snapshot.history;
    const initial = snapshot.updates.?;
    const random_id = snapshot.flow.queue[0].random_id;
    var output: [4096]u8 = undefined;
    const value = try sync.Difference.decode(
        try differenceBytes(
            &output,
            false,
            target,
            &.{message(41, "existing")},
            &.{inlineQuery(103, 100)},
        ),
        .{},
    );
    var cancellation: Cancellation = .{};
    var vtable = testing.io.vtable.*;
    vtable.checkCancel = Cancellation.check;
    const io: std.Io = .{ .vtable = &vtable, .userdata = &cancellation };
    try testing.expectError(error.Canceled, bridge.qtsDifference(&snapshot, io, value));
    try testing.expectEqualDeep(checkpoint, snapshot.history);
    try testing.expectEqualDeep(initial, snapshot.updates.?);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.len);
    try testing.expectEqual(@as(usize, 2), snapshot.flow.seen_len);
    try testing.expectEqual(random_id, snapshot.flow.queue[0].random_id);
    try testing.expectEqual(@as(usize, 0), snapshot.actions.len);
}
