//! Explicitly scoped message deletion. Account and channel IDs are not interchangeable.

const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;

pub const Scope = union(enum) {
    /// messages.deleteMessages has no peer parameter: IDs apply account-wide across
    /// non-channel dialogs. Revocation for other participants is opt-in.
    account: struct { revoke: bool = false },
    /// Channels and supergroups require their own ID and access hash. There is no
    /// fallback to account scope and no option to delete only for yourself.
    channel: struct { id: i64, access_hash: i64 },
};

pub const Request = struct {
    scope: Scope,
    /// Borrowed through encoding. Provide 1..100 distinct positive message IDs.
    ids: []const i32,

    pub fn validate(self: Request) !void {
        if (self.scope == .channel) {
            const channel = self.scope.channel;
            if (channel.id <= 0 or channel.access_hash == 0) return error.InvalidChannel;
        }
        if (self.ids.len == 0 or self.ids.len > 100) return error.InvalidMessageCount;
        for (self.ids, 0..) |id, index| {
            if (id <= 0) return error.InvalidMessageId;
            if (std.mem.indexOfScalar(i32, self.ids[0..index], id) != null)
                return error.DuplicateMessageId;
        }
    }

    /// Both generated encoders commit the writer position only on success.
    pub fn encode(self: Request, writer: *zmt.tl.Writer) !void {
        try self.validate();
        const ids = try api.full.Vector(i32).fromSlice(self.ids, .{});
        switch (self.scope) {
            .account => |account| try (api.full.MessagesDeleteMessages{
                .flags = @intFromBool(account.revoke),
                .revoke = account.revoke,
                .id = ids,
            }).encode(writer),
            .channel => |channel| try (api.full.ChannelsDeleteMessages{
                .channel = .{ .inputChannel = .{
                    .channel_id = channel.id,
                    .access_hash = channel.access_hash,
                } },
                .id = ids,
            }).encode(writer),
        }
    }
};

/// Returns update metadata, not a count of deleted messages. The caller must
/// reconcile it with the appropriate update stream before advancing any cursor.
pub fn decode(body: []const u8) !api.full.MessagesAffectedMessages {
    const result = try api.full.MessagesAffectedMessages.decode(body, .{});
    if (result.pts < 0 or result.pts_count < 0 or result.pts_count > result.pts)
        return error.InvalidAffectedPts;
    return result;
}

const testing = std.testing;

test "account deletion preserves IDs and only revokes on explicit request" {
    var storage: [64]u8 = undefined;
    var request: Request = .{ .scope = .{ .account = .{} }, .ids = &.{ 17, 5 } };
    for ([_]bool{ false, true }) |revoke| {
        if (revoke) request.scope.account.revoke = true;
        var writer: zmt.tl.Writer = .{ .output = &storage };
        try request.encode(&writer);
        const wire = try api.full.MessagesDeleteMessages.decode(try writer.written(), .{});
        try testing.expectEqual(revoke, wire.revoke);
        try testing.expectEqual(@as(u32, @intFromBool(revoke)), wire.flags);
        var ids = wire.id.iterator();
        for (request.ids) |id| try testing.expectEqual(id, (try ids.next()).?);
        try testing.expect(try ids.next() == null);
    }
}

test "channel deletion uses the exact channel and signed access hash" {
    const request: Request = .{
        .scope = .{ .channel = .{ .id = 5_000_000_000, .access_hash = -77 } },
        .ids = &.{9},
    };
    var storage: [64]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const wire = try api.full.ChannelsDeleteMessages.decode(try writer.written(), .{});
    try testing.expect(wire.channel == .inputChannel);
    try testing.expectEqual(request.scope.channel.id, wire.channel.inputChannel.channel_id);
    try testing.expectEqual(-77, wire.channel.inputChannel.access_hash);
    var ids = wire.id.iterator();
    try testing.expectEqual(9, (try ids.next()).?);
    try testing.expect(try ids.next() == null);
}

test "delete batches accept 100 distinct IDs and reject invalid counts and IDs" {
    var ids: [101]i32 = undefined;
    for (&ids, 1..) |*id, n| id.* = @intCast(n);
    var request: Request = .{ .scope = .{ .account = .{} }, .ids = ids[0..100] };
    try request.validate();
    request.ids = &ids;
    try testing.expectError(error.InvalidMessageCount, request.validate());
    request.ids = &.{};
    try testing.expectError(error.InvalidMessageCount, request.validate());
    for ([_]i32{ -1, 0 }) |bad| {
        request.ids = &.{ 1, bad };
        try testing.expectError(error.InvalidMessageId, request.validate());
    }
    request.ids = &.{ 7, 1, 7 };
    try testing.expectError(error.DuplicateMessageId, request.validate());
}

test "invalid channels never fall back and failed encodes preserve the writer position" {
    var storage: [20]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage, .position = 4 };
    for ([_]Scope{
        .{ .channel = .{ .id = 0, .access_hash = 1 } },
        .{ .channel = .{ .id = -1, .access_hash = 1 } },
        .{ .channel = .{ .id = 1, .access_hash = 0 } },
    }) |scope| {
        const request: Request = .{ .scope = scope, .ids = &.{1} };
        try testing.expectError(error.InvalidChannel, request.encode(&writer));
        try testing.expectEqual(4, writer.position);
    }
    for ([_]Scope{
        .{ .account = .{} },
        .{ .channel = .{ .id = 1, .access_hash = 2 } },
    }) |scope| {
        const request: Request = .{ .scope = scope, .ids = &.{1} };
        try testing.expectError(error.NoSpace, request.encode(&writer));
        try testing.expectEqual(4, writer.position);
    }
}

test "delete results accept no-op updates and reject impossible pts ranges" {
    var storage: [12]u8 = undefined;
    for ([_]api.full.MessagesAffectedMessages{
        .{ .pts = 0, .pts_count = 0 },
        .{ .pts = 33, .pts_count = 2 },
        .{ .pts = 1, .pts_count = 1 },
    }) |result| {
        var writer: zmt.tl.Writer = .{ .output = &storage };
        try result.encode(&writer);
        try testing.expectEqual(result, try decode(try writer.written()));
    }
    for ([_]api.full.MessagesAffectedMessages{
        .{ .pts = -1, .pts_count = 0 },
        .{ .pts = 3, .pts_count = -1 },
        .{ .pts = 2, .pts_count = 3 },
    }) |result| {
        var writer: zmt.tl.Writer = .{ .output = &storage };
        try result.encode(&writer);
        try testing.expectError(error.InvalidAffectedPts, decode(try writer.written()));
    }
}

test "delete results require exactly one boxed affectedMessages object" {
    var storage: [16]u8 = @splat(0);
    try testing.expectError(error.UnexpectedConstructor, decode(storage[0..12]));
    std.mem.writeInt(u32, storage[0..4], api.full.MessagesAffectedMessages.constructor_id, .little);
    try testing.expectError(error.EndOfInput, decode(storage[0..11]));
    try testing.expectError(error.TrailingData, decode(&storage));
}
