//! User chat folders. Archive membership is managed separately via peer folders.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");

const max_peers = 200;

fn validateId(id: i32) !void {
    if (id < 2 or id > 255) return error.InvalidFilterId;
}

/// Select an ordinary folder for replacement or deletion. Shared folders use
/// the chatlists API to decide which chats to leave when removing a folder.
pub fn customId(item: full.DialogFilter) !i32 {
    if (item != .dialogFilter) return error.NotCustomFilter;
    try validateId(item.dialogFilter.id);
    return item.dialogFilter.id;
}

/// Bind the account to detect duplicate targets even when one is spelled .self.
pub const Update = struct {
    filter: Filter,
    own_id: i64,

    pub fn encode(self: Update, writer: *zmt.tl.Writer) !void {
        try self.filter.encodeFor(writer, self.own_id);
    }
};

/// A complete ordinary folder replacement with a plain title of 1..12 code points.
/// Use an unused ID in 2..255 for creation and customId for an existing folder.
/// Pinned and included chats share a 200-peer limit. Exclusions have a separate
/// limit of 200. Telegram may apply lower limits for the current account.
pub const Filter = struct {
    id: i32,
    title: []const u8,
    contacts: bool = false,
    non_contacts: bool = false,
    groups: bool = false,
    broadcasts: bool = false,
    bots: bool = false,
    exclude_muted: bool = false,
    exclude_read: bool = false,
    exclude_archived: bool = false,
    pinned_peers: []const InputPeer = &.{},
    include_peers: []const InputPeer = &.{},
    exclude_peers: []const InputPeer = &.{},

    pub fn encode(self: Filter, writer: *zmt.tl.Writer) !void {
        return self.encodeFor(writer, null);
    }

    fn encodeFor(self: Filter, writer: *zmt.tl.Writer, own_id: ?i64) !void {
        try validateId(self.id);
        if (self.title.len > 48 or std.mem.trim(u8, self.title, " \r\n\t").len == 0 or
            std.mem.indexOfScalar(u8, self.title, 0) != null)
            return error.InvalidFilterTitle;
        if (!std.unicode.utf8ValidateSlice(self.title)) return error.InvalidUtf8;
        if (try std.unicode.utf8CountCodepoints(self.title) > 12) return error.InvalidFilterTitle;

        const categories = self.contacts or self.non_contacts or self.groups or
            self.broadcasts or self.bots;
        const pinned = self.pinned_peers.len;
        if (!categories and pinned == 0 and self.include_peers.len == 0)
            return error.EmptyFilter;
        if (pinned > max_peers or self.include_peers.len > max_peers - pinned or
            self.exclude_peers.len > max_peers)
            return error.InvalidFilterPeerCount;

        // Compare peer kind and ID independently of access hashes. Sorting
        // only the keys preserves the order of pinned chats.
        var values: [2 * max_peers]full.InputPeer = undefined;
        var keys: [values.len]u128 = undefined;
        var count: usize = 0;
        const lists = [_][]const InputPeer{
            self.pinned_peers,
            self.include_peers,
            self.exclude_peers,
        };
        for (lists) |list| {
            for (list) |peer| {
                keys[count] = try peers.identityKey(peer, own_id);
                values[count] = peer.toTl();
                count += 1;
            }
        }
        if (peers.hasDuplicateKeys(keys[0..count])) return error.DuplicateFilterPeer;

        var flags: u32 = 0;
        if (self.contacts) flags |= 1 << 0;
        if (self.non_contacts) flags |= 1 << 1;
        if (self.groups) flags |= 1 << 2;
        if (self.broadcasts) flags |= 1 << 3;
        if (self.bots) flags |= 1 << 4;
        if (self.exclude_muted) flags |= 1 << 11;
        if (self.exclude_read) flags |= 1 << 12;
        if (self.exclude_archived) flags |= 1 << 13;
        const included = pinned + self.include_peers.len;
        const Vector = full.Vector(full.InputPeer);
        try (full.MessagesUpdateDialogFilter{
            .flags = 1,
            .id = self.id,
            .filter = .{ .dialogFilter = .{
                .flags = flags,
                .id = self.id,
                .contacts = self.contacts,
                .non_contacts = self.non_contacts,
                .groups = self.groups,
                .broadcasts = self.broadcasts,
                .bots = self.bots,
                .exclude_muted = self.exclude_muted,
                .exclude_read = self.exclude_read,
                .exclude_archived = self.exclude_archived,
                .title = .{
                    .text = self.title,
                    .entities = try full.Vector(full.MessageEntity).fromSlice(&.{}, .{}),
                },
                .pinned_peers = try Vector.fromSlice(values[0..pinned], .{}),
                .include_peers = try Vector.fromSlice(values[pinned..included], .{}),
                .exclude_peers = try Vector.fromSlice(values[included..count], .{}),
            } },
        }).encode(writer);
    }
};

/// Use customId on a fetched folder first. A bare ID carries no folder type.
pub fn deleteRequest(id: i32) !full.MessagesUpdateDialogFilter {
    try validateId(id);
    return .{ .flags = 0, .id = id };
}

const Ids = struct {
    seen: [256]bool = @splat(false),

    fn add(self: *Ids, id: i32) !void {
        if (id != 0) try validateId(id);
        const index: usize = @intCast(id);
        if (self.seen[index]) return error.DuplicateFilterId;
        self.seen[index] = true;
    }
};

/// Provide the folder order, optionally including 0 for the All Chats tab.
/// Telegram decides whether the account may move that tab.
pub const Order = struct {
    ids: []const i32,

    pub fn encode(self: Order, writer: *zmt.tl.Writer) !void {
        if (self.ids.len == 0) return error.EmptyFilterOrder;
        var ids: Ids = .{};
        for (self.ids) |id| try ids.add(id);
        try (full.MessagesUpdateDialogFiltersOrder{
            .order = try full.Vector(i32).fromSlice(self.ids, .{}),
        }).encode(writer);
    }
};

/// Preserve the original order and distinguish ordinary, default and shared
/// folders. The returned filters and their nested vectors borrow body.
pub fn decode(body: []const u8) !full.MessagesDialogFilters {
    const result = try full.MessagesDialogFilters.decode(body, .{});
    var ids: Ids = .{};
    var it = result.filters.iterator();
    while (try it.next()) |item| {
        const id = switch (item) {
            .dialogFilterDefault => 0,
            .dialogFilter => |filter| filter.id,
            .dialogFilterChatlist => |filter| filter.id,
        };
        if (id == 0 and item != .dialogFilterDefault) return error.InvalidFilterId;
        try ids.add(id);
    }
    return result;
}

const testing = std.testing;

fn encodeTest(value: anytype, storage: []u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    return writer.written();
}

test "folder replacement preserves peer order, kinds, categories and exclusions" {
    const user: InputPeer = .{ .user = .{ .id = 9, .access_hash = -1 } };
    const channel: InputPeer = .{ .channel = .{ .id = 9, .access_hash = 8 } };
    const filter: Filter = .{
        .id = 255,
        .title = "Work",
        .contacts = true,
        .groups = true,
        .bots = true,
        .exclude_muted = true,
        .exclude_read = true,
        .pinned_peers = &.{ channel, .self },
        .include_peers = &.{user},
        .exclude_peers = &.{.{ .chat = 9 }},
    };
    var storage: [256]u8 = undefined;
    const body = try encodeTest(filter, &storage);
    const request = try full.MessagesUpdateDialogFilter.decode(body, .{});
    const item = request.filter.?;
    try testing.expectEqual(filter.id, request.id);
    try testing.expectEqual(filter.id, try customId(item));
    const value = item.dialogFilter;
    try testing.expectEqual(0x1815, value.flags);
    try testing.expectEqualStrings(filter.title, value.title.text);
    try testing.expectEqual(0, value.title.entities.count);
    var pinned = value.pinned_peers.iterator();
    try testing.expectEqualDeep(channel.toTl(), (try pinned.next()).?);
    try testing.expect((try pinned.next()).? == .inputPeerSelf);
    var included = value.include_peers.iterator();
    try testing.expectEqualDeep(user.toTl(), (try included.next()).?);
    var excluded = value.exclude_peers.iterator();
    try testing.expectEqual(9, (try excluded.next()).?.inputPeerChat.chat_id);

    var writer: zmt.tl.Writer = .{ .output = storage[0 .. body.len - 1] };
    try testing.expectError(error.NoSpace, filter.encode(&writer));
    try testing.expectEqual(0, writer.position);
}

test "ordinary folder categories can select chats without explicit peers" {
    const filter: Filter = .{
        .id = 2,
        .title = "News",
        .non_contacts = true,
        .broadcasts = true,
        .exclude_archived = true,
    };
    var storage: [128]u8 = undefined;
    const body = try encodeTest(filter, &storage);
    const request = try full.MessagesUpdateDialogFilter.decode(body, .{});
    const value = request.filter.?.dialogFilter;
    try testing.expectEqual(0x200a, value.flags);
    try testing.expectEqual(0, value.include_peers.count);
    try testing.expectEqual(0, value.pinned_peers.count);
    try testing.expectEqual(0, value.exclude_peers.count);
}

test "a full folder preserves the independent exclusion capacity" {
    var include: [max_peers]InputPeer = undefined;
    var exclude: [max_peers]InputPeer = undefined;
    for (&include, &exclude, 0..) |*included, *excluded, i| {
        included.* = .{ .chat = @intCast(i + 1) };
        excluded.* = .{ .chat = @intCast(i + 1 + max_peers) };
    }
    const filter: Filter = .{
        .id = 2,
        .title = "Work",
        .pinned_peers = include[0..1],
        .include_peers = include[1..],
        .exclude_peers = &exclude,
    };
    var storage: [8192]u8 = undefined;
    const body = try encodeTest(filter, &storage);
    const request = try full.MessagesUpdateDialogFilter.decode(body, .{});
    const value = request.filter.?.dialogFilter;
    try testing.expectEqual(1, value.pinned_peers.count);
    try testing.expectEqual(max_peers - 1, value.include_peers.count);
    try testing.expectEqual(max_peers, value.exclude_peers.count);
}

test "ordinary folders require a valid title and disjoint peer lists" {
    var storage: [256]u8 = undefined;
    var filter: Filter = .{ .id = 2, .title = "abcd" };
    try testing.expectError(error.EmptyFilter, encodeTest(filter, &storage));
    filter.pinned_peers = &.{.self};
    filter.title = "éééééééééééé";
    _ = try encodeTest(filter, &storage);
    for ([_][]const u8{ "", " \t", "abc\x00", "ééééééééééééé" }) |bad| {
        filter.title = bad;
        try testing.expectError(error.InvalidFilterTitle, encodeTest(filter, &storage));
    }
    filter.title = "\xff";
    try testing.expectError(error.InvalidUtf8, encodeTest(filter, &storage));

    filter.title = "Work";
    filter.exclude_peers = &.{.self};
    try testing.expectError(error.DuplicateFilterPeer, encodeTest(filter, &storage));
    filter.exclude_peers = &.{.{ .user = .{ .id = 9, .access_hash = 4 } }};
    const bound: Update = .{ .filter = filter, .own_id = 9 };
    try testing.expectError(error.DuplicateFilterPeer, encodeTest(bound, &storage));
    filter.include_peers = &.{.{ .user = .{ .id = 9, .access_hash = -2 } }};
    try testing.expectError(error.DuplicateFilterPeer, encodeTest(filter, &storage));
    filter.include_peers = &.{.{ .chat = -1 }};
    try testing.expectError(error.InvalidPeer, encodeTest(filter, &storage));
    filter.include_peers = &@as([max_peers]InputPeer, @splat(.self));
    try testing.expectError(error.InvalidFilterPeerCount, encodeTest(filter, &storage));
}

test "folder deletion omits filter and only ordering accepts the default id" {
    var storage: [128]u8 = undefined;
    for ([_]i32{ -1, 0, 1, 256 }) |id| {
        try testing.expectError(error.InvalidFilterId, deleteRequest(id));
        const filter: Filter = .{ .id = id, .title = "Work", .groups = true };
        try testing.expectError(error.InvalidFilterId, encodeTest(filter, &storage));
    }
    const body = try encodeTest(try deleteRequest(3), &storage);
    const request = try full.MessagesUpdateDialogFilter.decode(body, .{});
    try testing.expectEqual(3, request.id);
    try testing.expect(request.filter == null);

    const order: Order = .{ .ids = &.{ 5, 0, 2 } };
    const bytes = try encodeTest(order, &storage);
    const result = try full.MessagesUpdateDialogFiltersOrder.decode(bytes, .{});
    var it = result.order.iterator();
    for (order.ids) |id| try testing.expectEqual(id, (try it.next()).?);
    try testing.expectError(error.EmptyFilterOrder, encodeTest(Order{ .ids = &.{} }, &storage));
    const duplicate: Order = .{ .ids = &.{ 0, 3, 0 } };
    try testing.expectError(error.DuplicateFilterId, encodeTest(duplicate, &storage));
    const archive: Order = .{ .ids = &.{ 0, 1 } };
    try testing.expectError(error.InvalidFilterId, encodeTest(archive, &storage));
}

test "folder lookup preserves shared and default entries and rejects ambiguous ids" {
    const empty = try full.Vector(full.InputPeer).fromSlice(&.{}, .{});
    const shared: full.DialogFilter = .{ .dialogFilterChatlist = .{
        .flags = 0,
        .id = 4,
        .title = .{
            .text = "Shared",
            .entities = try full.Vector(full.MessageEntity).fromSlice(&.{}, .{}),
        },
        .pinned_peers = empty,
        .include_peers = empty,
    } };
    var items = [_]full.DialogFilter{ .{ .dialogFilterDefault = .{} }, shared };
    const response: full.MessagesDialogFilters = .{
        .flags = 1,
        .tags_enabled = true,
        .filters = try full.Vector(full.DialogFilter).fromSlice(&items, .{}),
    };
    var storage: [256]u8 = undefined;
    const body = try encodeTest(response, &storage);
    const result = try decode(body);
    try testing.expect(result.tags_enabled);
    var it = result.filters.iterator();
    const all = (try it.next()).?;
    try testing.expect(all == .dialogFilterDefault);
    try testing.expectError(error.NotCustomFilter, customId(all));
    const list = (try it.next()).?;
    try testing.expectEqualStrings("Shared", list.dialogFilterChatlist.title.text);
    try testing.expectError(error.NotCustomFilter, customId(list));
    try testing.expectError(error.TrailingData, decode(storage[0 .. body.len + 4]));

    items[0] = shared;
    try testing.expectError(error.DuplicateFilterId, decode(try encodeTest(response, &storage)));
    items[0].dialogFilterChatlist.id = 0;
    try testing.expectError(error.InvalidFilterId, decode(try encodeTest(response, &storage)));
}
