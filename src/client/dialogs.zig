//! Dialog pages, archive membership and per-folder pin order.

const std = @import("std");
const api = @import("zmtproto").api;
const peers = @import("peers.zig");
const InputPeer = api.messages.InputPeer;
const full = api.full;

/// Telegram's two built-in dialog lists. Custom chat filters have separate IDs.
pub const Folder = enum(i32) { main = 0, archive = 1 };
pub const max_batch = 100;

pub fn pinRequest(peer: InputPeer, pinned: bool) !full.MessagesToggleDialogPin {
    try peers.validate(peer);
    return .{
        .flags = @intFromBool(pinned),
        .pinned = pinned,
        .peer = .{ .inputDialogPeer = .{ .peer = peer.toTl() } },
    };
}

/// The request vector borrows storage through encoding.
pub fn archiveRequest(
    targets: []const InputPeer,
    archived: bool,
    own_id: i64,
    storage: *[max_batch]full.InputFolderPeer,
) !full.FoldersEditPeerFolders {
    try validateBatch(targets, own_id);
    for (targets, 0..) |peer, i| {
        storage[i] = .{ .peer = peer.toTl(), .folder_id = @intFromBool(archived) };
    }
    const entries = storage[0..targets.len];
    return .{ .folder_peers = try full.Vector(full.InputFolderPeer).fromSlice(entries, .{}) };
}

/// Leave force disabled to preserve server-side pins omitted by the caller.
pub fn orderRequest(
    folder: Folder,
    ordered: []const InputPeer,
    own_id: i64,
    storage: *[max_batch]full.InputDialogPeer,
) !full.MessagesReorderPinnedDialogs {
    try validateBatch(ordered, own_id);
    for (ordered, 0..) |peer, i| {
        storage[i] = .{ .inputDialogPeer = .{ .peer = peer.toTl() } };
    }
    return .{
        .flags = 0,
        .folder_id = @backingInt(folder),
        .order = try full.Vector(full.InputDialogPeer).fromSlice(storage[0..ordered.len], .{}),
    };
}

fn validateBatch(targets: []const InputPeer, own_id: i64) !void {
    if (targets.len == 0 or targets.len > max_batch) return error.InvalidDialogCount;
    var keys: [max_batch]u128 = undefined;
    for (targets, 0..) |peer, i| keys[i] = try peers.identityKey(peer, own_id);
    if (peers.hasDuplicateKeys(keys[0..targets.len])) return error.DuplicateDialog;
}

/// A value-owned cursor. Keep the same folder when requesting the next page.
pub const Offset = struct {
    date: i32,
    id: i32,
    peer: api.messages.InputPeer,

    fn validate(self: Offset) !void {
        if (self.date <= 0 or self.id <= 0) return error.InvalidDialogOffset;
        try peers.validate(self.peer);
    }

    fn sameMessage(self: Offset, previous: Offset) bool {
        // An updated access hash does not move the cursor to another dialog.
        if (self.id != previous.id) return false;
        return switch (self.peer) {
            .self => previous.peer == .self,
            .chat => |id| previous.peer == .chat and id == previous.peer.chat,
            .channel => |p| previous.peer == .channel and p.id == previous.peer.channel.id,
            .user => |p| previous.peer == .user and p.id == previous.peer.user.id,
        };
    }
};

pub const Options = struct {
    limit: i32 = 50,
    folder_id: ?i32 = null,
    exclude_pinned: bool = false,
    offset: ?Offset = null,

    fn validate(self: Options) !void {
        if (self.limit < 1 or self.limit > 100) return error.InvalidDialogLimit;
        if (self.folder_id) |id| {
            if (id < 0) return error.InvalidFolderId;
        }
        if (self.offset) |offset| try offset.validate();
    }

    /// Requests 1..100 entries without a cache hash. Continuations exclude pinned rows.
    pub fn request(self: Options) !api.full.MessagesGetDialogs {
        try self.validate();
        const exclude = self.exclude_pinned or self.offset != null;
        const folder_flag: u32 = if (self.folder_id != null) 2 else 0;
        return .{
            .flags = folder_flag | @as(u32, @intFromBool(exclude)),
            .exclude_pinned = exclude,
            .folder_id = self.folder_id,
            .offset_date = if (self.offset) |offset| offset.date else 0,
            .offset_id = if (self.offset) |offset| offset.id else 0,
            .offset_peer = if (self.offset) |offset|
                offset.peer.toTl()
            else
                .{ .inputPeerEmpty = .{} },
            .limit = self.limit,
            .hash = 0,
        };
    }
};

/// All vectors and their elements borrow the response body, which must remain unchanged.
pub const Page = struct {
    dialogs: api.full.Vector(api.full.Dialog),
    messages: api.full.Vector(api.full.Message),
    chats: api.full.Vector(api.full.Chat),
    users: api.full.Vector(api.full.User),
    topics: ?api.full.Vector(api.full.ForumTopic),
    /// Only dialogsSlice reports a total; the count is not a continuation token.
    total: ?i32,
    previous: ?Offset,

    pub fn decode(body: []const u8, options: Options) !Page {
        try options.validate();
        const result = try api.full.MessagesDialogs.decode(body, .{ .max_string_bytes = 16384 });
        const page: Page = switch (result) {
            inline .dialogs, .dialogsSlice => |value, tag| .{
                .dialogs = value.dialogs,
                .messages = value.messages,
                .chats = value.chats,
                .users = value.users,
                .topics = value.topics,
                .total = if (tag == .dialogsSlice) value.count else null,
                .previous = options.offset,
            },
            .dialogsNotModified => return error.UnexpectedDialogsNotModified,
        };
        // Telegram can append pinned dialogs outside the initial page budget.
        // Keep a separate hard bound and reject any excess ordinary rows.
        if (page.dialogs.count > options.limit) {
            if (options.exclude_pinned or options.offset != null or page.dialogs.count > options.limit + 100)
                return error.DialogPageTooLarge;
            var ordinary: usize = 0;
            var rows = page.dialogs.iterator();
            while (try rows.next()) |item| {
                const pinned = switch (item) {
                    inline else => |value| value.pinned,
                };
                if (!pinned) ordinary += 1;
            }
            if (ordinary > options.limit) return error.DialogPageTooLarge;
        }
        if (page.total) |total| {
            if (total < page.dialogs.count) return error.InvalidDialogCount;
        }
        return page;
    }

    /// Full responses and empty slices are terminal. Never fall back to an earlier
    /// dialog if the final unpinned dialog cannot supply a reliable cursor.
    pub fn nextOffset(self: Page) !?Offset {
        if (self.total == null or self.dialogs.count == 0) return null;
        var last: ?@FieldType(api.full.Dialog, "dialog") = null;
        var dialogs = self.dialogs.iterator();
        while (try dialogs.next()) |item| {
            if (item == .dialog and !item.dialog.pinned) last = item.dialog;
        }
        const dialog = last orelse return error.MissingDialogOffset;
        if (dialog.top_message <= 0) return error.InvalidDialogOffset;
        const next: Offset = .{
            .date = try self.topDate(dialog.peer, dialog.top_message),
            .id = dialog.top_message,
            .peer = try peers.inputPeer(dialog.peer, self.users, self.chats),
        };
        try next.validate();
        if (self.previous) |previous| {
            if (next.sameMessage(previous)) return error.DialogOffsetNotAdvanced;
        }
        return next;
    }

    fn topDate(self: Page, peer: api.full.Peer, id: i32) !i32 {
        // Message IDs are scoped to a channel. The message vector need not be in dialog order.
        var date: ?i32 = null;
        var messages = self.messages.iterator();
        while (try messages.next()) |*item| {
            switch (item.*) {
                .messageEmpty => continue,
                inline .message, .messageService => |*message| {
                    if (message.id != id or !std.meta.eql(peer, message.peer_id)) continue;
                    if (date != null) return error.AmbiguousDialogMessage;
                    date = message.date;
                },
            }
        }
        return date orelse error.MissingDialogMessage;
    }
};

const Writer = @import("zmtproto").tl.Writer;
const testing = std.testing;

test "archive and pin order validate peer identity before writing a request" {
    const saved: InputPeer = .{ .user = .{ .id = 8, .access_hash = 12 } };
    const first: InputPeer = .{ .user = .{ .id = 9, .access_hash = 21 } };
    const changed: InputPeer = .{ .user = .{ .id = 9, .access_hash = 22 } };
    var moves: [max_batch]full.InputFolderPeer = undefined;
    var pins: [max_batch]full.InputDialogPeer = undefined;
    const too_many: [max_batch + 1]InputPeer = @splat(.self);
    try testing.expectError(error.InvalidDialogCount, archiveRequest(&.{}, true, 8, &moves));
    try testing.expectError(error.InvalidDialogCount, orderRequest(.main, &too_many, 8, &pins));
    try testing.expectError(
        error.DuplicateDialog,
        archiveRequest(&.{ first, changed }, true, 8, &moves),
    );
    try testing.expectError(
        error.DuplicateDialog,
        orderRequest(.archive, &.{ saved, .self }, 8, &pins),
    );
    try testing.expectError(error.InvalidPeer, pinRequest(.{ .chat = 0 }, true));
    const order = [_]InputPeer{ first, .{ .chat = 9 }, .self };
    const reorder = try orderRequest(.archive, &order, 8, &pins);
    try testing.expect(!reorder.force);
    try testing.expectEqual(1, reorder.folder_id);
    var iter = reorder.order.iterator();
    for (order) |peer| {
        const item = (try iter.next()).?;
        try testing.expectEqualDeep(peer.toTl(), item.inputDialogPeer.peer);
    }
    const main = try archiveRequest(&order, false, 8, &moves);
    var entries = main.folder_peers.iterator();
    while (try entries.next()) |entry| try testing.expectEqual(0, entry.folder_id);
    try testing.expectEqual(0, (try pinRequest(.self, false)).flags);
}

test "dialog requests bind the folder flag, empty initial peer and unpinned continuations" {
    const first = try (Options{}).request();
    try testing.expectEqual(50, first.limit);
    try testing.expectEqual(0, first.flags);
    try testing.expectEqual(0, first.hash);
    try testing.expectEqual(0, first.offset_date);
    try testing.expectEqual(0, first.offset_id);
    try testing.expect(first.offset_peer == .inputPeerEmpty);

    const options: Options = .{
        .limit = 100,
        .folder_id = 0,
        .offset = .{ .date = 55, .id = 9, .peer = .self },
    };
    var bytes: [64]u8 = undefined;
    var writer: Writer = .{ .output = &bytes };
    try (try options.request()).encode(&writer);
    const next = try api.full.MessagesGetDialogs.decode(try writer.written(), .{});
    try testing.expectEqual(3, next.flags);
    try testing.expectEqual(0, next.folder_id.?);
    try testing.expect(next.exclude_pinned);
    try testing.expectEqual(55, next.offset_date);
    try testing.expectEqual(9, next.offset_id);
    try testing.expect(next.offset_peer == .inputPeerSelf);
    try testing.expectEqual(100, next.limit);
    try testing.expectEqual(0, next.hash);
}

test "dialog requests reject invalid pagination fields" {
    for ([_]i32{ -1, 0, 101 }) |limit| {
        try testing.expectError(error.InvalidDialogLimit, (Options{ .limit = limit }).request());
    }
    try testing.expectError(error.InvalidFolderId, (Options{ .folder_id = -1 }).request());
    var options: Options = .{ .offset = .{ .date = 0, .id = 1, .peer = .self } };
    try testing.expectError(error.InvalidDialogOffset, options.request());
    options.offset = .{ .date = 1, .id = -1, .peer = .self };
    try testing.expectError(error.InvalidDialogOffset, options.request());
    options.offset = .{ .date = 1, .id = 1, .peer = .{ .chat = 0 } };
    try testing.expectError(error.InvalidPeer, options.request());
}

const Fixture = struct {
    const peer: api.full.Peer = .{ .peerChannel = .{ .channel_id = 8 } };
    const channel: api.full.Chat = .{ .channel = .{
        .flags = 1 << 13,
        .flags2 = 0,
        .id = 8,
        .access_hash = -33,
        .title = "channel",
        .photo = .{ .chatPhotoEmpty = .{} },
        .date = 1,
    } };
    const service: api.full.Message = .{ .messageService = .{
        .flags = 0,
        .id = 12,
        .peer_id = peer,
        .date = 1234,
        .action = .{ .messageActionEmpty = .{} },
    } };

    fn dialog(target: api.full.Peer) api.full.Dialog {
        return .{ .dialog = .{
            .flags = 0,
            .peer = target,
            .top_message = 12,
            .read_inbox_max_id = 0,
            .read_outbox_max_id = 0,
            .unread_count = 0,
            .unread_mentions_count = 0,
            .unread_reactions_count = 0,
            .unread_poll_votes_count = 0,
            .notify_settings = .{ .flags = 0 },
        } };
    }

    fn slice(
        dialogs: []const api.full.Dialog,
        messages: []const api.full.Message,
    ) !api.full.MessagesDialogs {
        return .{ .dialogsSlice = .{
            .flags = 0,
            .count = 20,
            .dialogs = try api.full.Vector(api.full.Dialog).fromSlice(dialogs, .{}),
            .messages = try api.full.Vector(api.full.Message).fromSlice(messages, .{}),
            .chats = try api.full.Vector(api.full.Chat).fromSlice(&.{channel}, .{}),
            .users = try api.full.Vector(api.full.User).fromSlice(&.{}, .{}),
        } };
    }

    fn encode(output: []u8, result: api.full.MessagesDialogs) ![]const u8 {
        var writer: Writer = .{ .output = output };
        try result.encode(&writer);
        return writer.written();
    }
};

test "dialog offsets use the final unpinned peer and its own top message date" {
    const other: api.full.Peer = .{ .peerChannel = .{ .channel_id = 7 } };
    var pinned = Fixture.dialog(.{ .peerChat = .{ .chat_id = 8 } });
    pinned.dialog.flags = 4;
    pinned.dialog.pinned = true;
    const dialogs = [_]api.full.Dialog{
        Fixture.dialog(other),
        Fixture.dialog(Fixture.peer),
        pinned,
        .{ .dialogCommunity = .{
            .flags = 0,
            .community_id = 10,
            .notify_settings = .{ .flags = 0 },
        } },
    };
    const messages = [_]api.full.Message{
        .{ .message = .{
            .flags = 0,
            .flags2 = 0,
            .id = 12,
            .peer_id = other,
            .date = 4567,
            .message = "other channel",
        } },
        Fixture.service,
    };
    var bytes: [1024]u8 = undefined;
    const body = try Fixture.encode(&bytes, try Fixture.slice(&dialogs, &messages));
    const page = try Page.decode(body, .{});
    try testing.expectEqual(20, page.total.?);
    try testing.expectEqual(4, page.dialogs.count);
    const next = (try page.nextOffset()).?;
    try testing.expectEqual(1234, next.date);
    try testing.expectEqual(12, next.id);
    try testing.expectEqual(8, next.peer.channel.id);
    try testing.expectEqual(-33, next.peer.channel.access_hash);

    var previous = next;
    previous.peer.channel.access_hash = 44;
    const repeated = try Page.decode(body, .{ .offset = previous });
    try testing.expectError(error.DialogOffsetNotAdvanced, repeated.nextOffset());
    previous.peer.channel.id = 7;
    const advanced = try Page.decode(body, .{ .offset = previous });
    try testing.expectEqualDeep(next, (try advanced.nextOffset()).?);
}

test "dialog slices never rewind past a final dialog with no unique usable message" {
    const dialogs = [_]api.full.Dialog{
        Fixture.dialog(Fixture.peer),
        Fixture.dialog(.{ .peerChat = .{ .chat_id = 8 } }),
    };
    var bytes: [1024]u8 = undefined;
    const missing = try Fixture.slice(&dialogs, &.{Fixture.service});
    const page = try Page.decode(try Fixture.encode(&bytes, missing), .{});
    try testing.expectError(error.MissingDialogMessage, page.nextOffset());

    const duplicate = try Fixture.slice(dialogs[0..1], &.{ Fixture.service, Fixture.service });
    const ambiguous = try Page.decode(try Fixture.encode(&bytes, duplicate), .{});
    try testing.expectError(error.AmbiguousDialogMessage, ambiguous.nextOffset());

    var pinned = dialogs[0];
    pinned.dialog.flags = 4;
    pinned.dialog.pinned = true;
    const pinned_only = try Fixture.slice(&.{pinned}, &.{});
    const no_target = try Page.decode(try Fixture.encode(&bytes, pinned_only), .{});
    try testing.expectError(error.MissingDialogOffset, no_target.nextOffset());
}

test "dialog cursors require a usable date and a reusable peer for the top message" {
    const rows = [_]api.full.Dialog{Fixture.dialog(Fixture.peer)};
    var messages = [_]api.full.Message{.{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .peer_id = Fixture.peer,
        .id = 12,
        .date = 0,
        .message = "top",
    } }};
    var result = try Fixture.slice(&rows, &messages);
    var bytes: [1024]u8 = undefined;
    const invalid = try Page.decode(try Fixture.encode(&bytes, result), .{});
    try testing.expectError(error.InvalidDialogOffset, invalid.nextOffset());

    messages[0].message.date = 123;
    const valid = try Page.decode(try Fixture.encode(&bytes, result), .{});
    try testing.expectEqual(123, (try valid.nextOffset()).?.date);

    var channel = Fixture.channel;
    channel.channel.flags = 0;
    channel.channel.access_hash = null;
    result.dialogsSlice.chats = try api.full.Vector(api.full.Chat).fromSlice(&.{channel}, .{});
    const unusable = try Page.decode(try Fixture.encode(&bytes, result), .{});
    try testing.expectError(error.MissingAccessHash, unusable.nextOffset());
}

test "complete dialog results and empty slices stop without resolving a cursor" {
    var bytes: [1024]u8 = undefined;
    const empty = try Fixture.slice(&.{}, &.{});
    const end = try Page.decode(try Fixture.encode(&bytes, empty), .{});
    try testing.expect(try end.nextOffset() == null);

    const rows = [_]api.full.Dialog{Fixture.dialog(Fixture.peer)};
    const topics = [_]api.full.ForumTopic{.{ .forumTopicDeleted = .{ .id = 77 } }};
    const complete: api.full.MessagesDialogs = .{ .dialogs = .{
        .flags = 1,
        .topics = try api.full.Vector(api.full.ForumTopic).fromSlice(&topics, .{}),
        .dialogs = try api.full.Vector(api.full.Dialog).fromSlice(&rows, .{}),
        .messages = empty.dialogsSlice.messages,
        .chats = empty.dialogsSlice.chats,
        .users = empty.dialogsSlice.users,
    } };
    const page = try Page.decode(try Fixture.encode(&bytes, complete), .{ .limit = 1 });
    try testing.expect(page.total == null);
    try testing.expect(try page.nextOffset() == null);
    var it = page.topics.?.iterator();
    try testing.expectEqual(77, (try it.next()).?.forumTopicDeleted.id);
}

test "only initial pages may include extra pinned dialogs" {
    var pinned = Fixture.dialog(.{ .peerChat = .{ .chat_id = 9 } });
    pinned.dialog.flags = 4;
    pinned.dialog.pinned = true;
    const rows = [_]api.full.Dialog{ pinned, Fixture.dialog(Fixture.peer) };
    var bytes: [1024]u8 = undefined;
    const body = try Fixture.encode(&bytes, try Fixture.slice(&rows, &.{Fixture.service}));
    const page = try Page.decode(body, .{ .limit = 1 });
    try testing.expectEqual(2, page.dialogs.count);
    const next = (try page.nextOffset()).?;
    try testing.expectEqual(8, next.peer.channel.id);
    try testing.expectError(error.DialogPageTooLarge, Page.decode(body, .{ .limit = 1, .exclude_pinned = true }));
    try testing.expectError(error.DialogPageTooLarge, Page.decode(body, .{ .limit = 1, .offset = next }));
}
test "dialog decoding rejects incoherent counts, cached results and trailing data" {
    var bytes: [1024]u8 = undefined;
    const rows = [_]api.full.Dialog{ Fixture.dialog(Fixture.peer), Fixture.dialog(Fixture.peer) };
    var slice = try Fixture.slice(&rows, &.{});
    const body = try Fixture.encode(&bytes, slice);
    try testing.expectError(error.DialogPageTooLarge, Page.decode(body, .{ .limit = 1 }));
    try testing.expectError(error.TrailingData, Page.decode(bytes[0 .. body.len + 1], .{}));
    for ([_]i32{ -1, 1 }) |count| {
        slice.dialogsSlice.count = count;
        const invalid = try Fixture.encode(&bytes, slice);
        try testing.expectError(error.InvalidDialogCount, Page.decode(invalid, .{}));
    }
    const cached = try Fixture.encode(&bytes, .{ .dialogsNotModified = .{ .count = 1 } });
    try testing.expectError(error.UnexpectedDialogsNotModified, Page.decode(cached, .{}));
}
