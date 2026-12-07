const std = @import("std");
const zmt = @import("zmtproto");
const recovery = @import("history.zig");
const Flow = @import("flow.zig").Flow;
const full = zmt.api.full;
const Vector = full.Vector;

const old: full.UpdatesState = .{
    .pts = 10,
    .qts = 0,
    .date = 1000,
    .seq = 2,
    .unread_count = 0,
};
const baseline: full.UpdatesState = .{
    .pts = 30,
    .qts = 0,
    .date = 1020,
    .seq = 5,
    .unread_count = 1,
};
const Candidate = struct {
    history: recovery.State = .{},
    updates: ?full.UpdatesState = old,
    flow: Flow,

    fn clear(self: *Candidate) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

fn text(id: i32, value: []const u8) full.Message {
    return .{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .id = id,
        .peer_id = .{ .peerUser = .{ .user_id = 100 } },
        .date = 1001,
        .message = value,
    } };
}

fn page(items: []const full.Message) !recovery.Page {
    return .{
        .messages = try Vector(full.Message).fromSlice(items, .{}),
        .users = try Vector(full.User).fromSlice(&.{}, .{}),
    };
}

fn wirePage(items: []const full.Message, output: []u8) !recovery.Page {
    const result = full.MessagesMessages{ .messages = .{
        .messages = try Vector(full.Message).fromSlice(items, .{}),
        .topics = try Vector(full.ForumTopic).fromSlice(&.{}, .{}),
        .chats = try Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try Vector(full.User).fromSlice(&.{}, .{}),
    } };
    var writer: zmt.tl.Writer = .{ .output = output };
    try result.encode(&writer);
    return recovery.Page.decode(try writer.written(), .{});
}

test "history page copies borrowed effects and adopts baseline only after the final saved range" {
    var current: Candidate = .{ .flow = try Flow.init(true, 100, 200) };
    defer current.clear();
    try current.history.begin(old, baseline, .{
        .from_id = 41,
        .through_id = 43,
        .page_size = 2,
    });
    var candidate = current;
    defer candidate.clear();
    var response: [1024]u8 = undefined;
    const first = try wirePage(&.{ text(42, "second"), text(41, "first") }, &response);
    try std.testing.expect(!try recovery.apply(&candidate, std.testing.io, first));
    @memset(&response, 0x55);
    try std.testing.expectEqualStrings("second", candidate.flow.queue[0].text[0..6]);
    try std.testing.expectEqualStrings("first", candidate.flow.queue[1].text[0..5]);
    try std.testing.expectEqualDeep(old, candidate.updates.?);
    try std.testing.expectEqual(@as(i64, 43), candidate.history.next_id);
    // A failed durable publication discards this candidate. The live cursor has
    // not moved and no copied reply was published, so the exact page is repeated.
    try std.testing.expectEqual(@as(i32, 41), (try current.history.next()).?.first_id);
    try std.testing.expectEqual(@as(usize, 0), current.flow.len);
    current = candidate;

    // Checkpoint the cursor and reconstruct it before the last page.
    var checkpoint: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &checkpoint };
    try current.history.encode(&writer);
    var reader: zmt.tl.Reader = .{ .input = try writer.written() };
    current.history = try recovery.State.decodePrefix(&reader);
    try reader.finish();
    candidate = current;
    const last = try wirePage(&.{.{ .messageEmpty = .{ .flags = 0, .id = 43 } }}, &response);
    try std.testing.expect(try recovery.apply(&candidate, std.testing.io, last));
    try std.testing.expectEqualDeep(baseline, candidate.updates.?);
    try std.testing.expect(!candidate.history.active);
    try std.testing.expectEqual(@as(usize, 2), candidate.flow.len);
    try std.testing.expectEqualDeep(old, current.updates.?);
}

test "history page failures leave cursor queue dedup and baseline unchanged" {
    var candidate: Candidate = .{ .flow = try Flow.init(true, 100, 200) };
    defer candidate.clear();
    try candidate.history.begin(old, baseline, .{ .from_id = 41, .through_id = 42 });
    const initial = candidate;
    try std.testing.expectError(
        error.IncompleteHistoryPage,
        recovery.apply(&candidate, std.testing.io, try page(&.{text(41, "first")})),
    );
    try std.testing.expectEqualDeep(initial.history, candidate.history);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.len);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.seen_len);
    try std.testing.expectEqualDeep(old, candidate.updates.?);

    // Failure after a valid first message exercises transactional callback undo.
    try std.testing.expectError(
        error.InvalidText,
        recovery.apply(
            &candidate,
            std.testing.io,
            try page(&.{ text(41, "first"), text(42, &.{0xff}) }),
        ),
    );
    try std.testing.expectEqualDeep(initial.history, candidate.history);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.len);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.seen_len);
    try std.testing.expectEqualDeep(old, candidate.updates.?);
}

test "history preserves dedup IDs and uncertain sends without automatically retrying delivery" {
    var candidate: Candidate = .{ .flow = try Flow.init(true, 100, 200) };
    defer candidate.clear();
    var scratch: [512]u8 = undefined;
    try candidate.flow.message(
        std.testing.io,
        try zmt.history.updateMessage(text(41, "existing"), &scratch),
    );
    const random_id = candidate.flow.queue[0].random_id;
    candidate.flow.uncertain = true;
    try candidate.history.begin(old, baseline, .{ .from_id = 41, .through_id = 42 });
    try std.testing.expect(
        try recovery.apply(
            &candidate,
            std.testing.io,
            try page(&.{ text(41, "existing"), text(42, "new") }),
        ),
    );
    try std.testing.expectEqual(@as(usize, 2), candidate.flow.len);
    try std.testing.expectEqual(random_id, candidate.flow.queue[0].random_id);
    try std.testing.expect(candidate.flow.uncertain);
    try std.testing.expectError(error.SendOutcomeUnknown, candidate.flow.next());
    try std.testing.expectEqual(@as(usize, 2), candidate.flow.seen_len);
    try std.testing.expectEqualDeep(baseline, candidate.updates.?);
}

const Cancellation = struct {
    remaining: usize,

    fn check(userdata: ?*anyopaque) std.Io.Cancelable!void {
        const self: *Cancellation = @ptrCast(@alignCast(userdata.?));
        if (self.remaining == 0) return error.Canceled;
        self.remaining -= 1;
    }
};

test "history cancellation after partial callbacks discards all candidate changes" {
    var candidate: Candidate = .{ .flow = try Flow.init(false, 100, 200) };
    defer candidate.clear();
    try candidate.history.begin(old, baseline, .{ .from_id = 41, .through_id = 42 });
    const initial = candidate.history;
    var cancellation: Cancellation = .{ .remaining = 2 };
    var vtable = std.testing.io.vtable.*;
    vtable.checkCancel = Cancellation.check;
    const io: std.Io = .{ .vtable = &vtable, .userdata = &cancellation };
    try std.testing.expectError(
        error.Canceled,
        recovery.apply(&candidate, io, try page(&.{ text(41, "first"), text(42, "second") })),
    );
    try std.testing.expectEqualDeep(initial, candidate.history);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.seen_len);
    try std.testing.expectEqualDeep(old, candidate.updates.?);
}

test "history queue capacity failure is atomic and never authorizes a skipped page" {
    var candidate: Candidate = .{ .flow = try Flow.init(true, 100, 200) };
    defer candidate.clear();
    var scratch: [512]u8 = undefined;
    for (1..8) |index| {
        try candidate.flow.message(
            std.testing.io,
            try zmt.history.updateMessage(text(@intCast(index), "queued"), &scratch),
        );
    }
    try candidate.history.begin(old, baseline, .{ .from_id = 41, .through_id = 42 });
    try std.testing.expectError(
        error.ReplyQueueFull,
        recovery.apply(
            &candidate,
            std.testing.io,
            try page(&.{ text(41, "first"), text(42, "second") }),
        ),
    );
    try std.testing.expectEqual(@as(usize, 7), candidate.flow.len);
    try std.testing.expectEqual(@as(usize, 7), candidate.flow.seen_len);
    try std.testing.expectEqual(@as(i32, 41), (try candidate.history.next()).?.first_id);
    try std.testing.expectEqualDeep(old, candidate.updates.?);
}

test "channel scans cannot replace the global account cursor" {
    var candidate: Candidate = .{ .flow = try Flow.init(false, 100, 200) };
    defer candidate.clear();
    try candidate.history.begin(old, baseline, .{
        .from_id = 1,
        .through_id = 1,
        .scope = .{ .channel = .{ .id = 99, .access_hash = 88 } },
    });
    try std.testing.expectError(
        error.ChannelRecoveryRequiresChannelCursor,
        recovery.apply(
            &candidate,
            std.testing.io,
            try page(&.{.{ .messageEmpty = .{ .flags = 0, .id = 1 } }}),
        ),
    );
    try std.testing.expectEqualDeep(old, candidate.updates.?);
    try std.testing.expectEqual(@as(i64, 1), candidate.history.next_id);
}
