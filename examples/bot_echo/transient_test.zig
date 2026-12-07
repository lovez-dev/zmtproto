const std = @import("std");
const zmt = @import("zmtproto");
const Snapshot = @import("recovery.zig").Snapshot;
const full = zmt.api.full;

fn initial() !Snapshot {
    return .{
        .flow = try @import("flow.zig").Flow.init(false, 100, 200),
        .updates = .{ .pts = 10, .qts = 2, .date = 20, .seq = 3, .unread_count = 0 },
        .actions_enabled = true,
    };
}

fn query() full.Update {
    return .{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = 7,
        .user_id = 100,
        .query = "copied query",
        .offset = "",
    } };
}

test "transient queries survive history synchronization without moving its old cursor" {
    var published = try initial();
    defer published.clear();
    var candidate = published;
    defer candidate.clear();
    try candidate.history.begin(published.updates.?, .{
        .pts = 20,
        .qts = 2,
        .date = 30,
        .seq = 4,
        .unread_count = 0,
    }, .{ .from_id = 1, .through_id = 2 });
    var bytes: [1024]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0x78d4dec1);
    try query().encode(&writer);
    try writer.writeInt(i32, 30);
    const value = try zmt.api.updates.Updates.decode(try writer.written(), .{});
    try std.testing.expect(try candidate.collectTransient(value));
    try std.testing.expect(!try candidate.collectTransient(value));
    @memset(&bytes, 0);
    const pending = candidate.actions.pending().?;
    try std.testing.expectEqualStrings("copied query", pending.text[0..pending.len]);
    try std.testing.expectEqualDeep(published.updates, candidate.updates);
    try std.testing.expect(candidate.history.active);
    try std.testing.expectEqual(@as(usize, 0), published.actions.len);
    try std.testing.expectEqual(@as(usize, 1), candidate.actions.len);
}

test "transient collection retains callbacks from an envelope rejected by a later pts gap" {
    var published = try initial();
    defer published.clear();
    var candidate = published;
    defer candidate.clear();
    const updates = [_]full.Update{ query(), .{ .updateDeleteMessages = .{
        .messages = try full.Vector(i32).fromSlice(&.{1}, .{}),
        .pts = 99,
        .pts_count = 1,
    } } };
    const envelope: full.Updates = .{ .updates = .{
        .updates = try full.Vector(full.Update).fromSlice(&updates, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .date = 30,
        .seq = 4,
    } };
    var bytes: [2048]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try envelope.encode(&writer);
    const value = try zmt.api.updates.Updates.decode(try writer.written(), .{});
    try std.testing.expect(!try candidate.ingest(std.testing.io, value));
    // Discard every partial cursor/application effect before staging only the
    // nonreplayable answers in a fresh checkpoint candidate.
    candidate.clear();
    candidate = published;
    try std.testing.expect(try candidate.collectTransient(value));
    try std.testing.expectEqualDeep(published.updates, candidate.updates);
    try std.testing.expectEqual(@as(usize, 0), candidate.flow.len);
    try std.testing.expectEqual(@as(usize, 1), candidate.actions.len);
    candidate.actions_enabled = false;
    try std.testing.expect(!try candidate.collectTransient(value));
}
