//! Text and caption edits for ordinary, already published messages.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const peers = @import("peers.zig");
const rich = @import("rich_text.zig");

pub const Request = struct {
    peer: api.messages.InputPeer,
    id: i32,
    message: []const u8,
    no_webpage: bool = false,
    entities: []const api.full.MessageEntity = &.{},
    /// An explicit empty keyboard removes the buttons.
    keyboard: ?rich.Keyboard = null,

    /// The query borrows the replacement text until encoded. Media is left unchanged.
    pub fn query(self: Request) !api.full.MessagesEditMessage {
        if (self.keyboard != null) return error.KeyboardStorageRequired;
        return self.textQuery();
    }

    pub fn withMarkup(self: Request, storage: *rich.Storage) !api.full.MessagesEditMessage {
        var result = try self.textQuery();
        if (self.keyboard) |keyboard| {
            result.flags |= 1 << 2;
            result.reply_markup = try storage.markup(keyboard);
        }
        return result;
    }

    fn textQuery(self: Request) !api.full.MessagesEditMessage {
        if (self.id <= 0) return error.InvalidMessageId;
        try peers.validate(self.peer);
        try peers.validateText(self.message);
        const text_flag = 1 << 11;
        const no_webpage_flag: u32 = 1 << 1;
        const entities = try rich.entitiesFor(self.message, self.entities);
        var flags: u32 = text_flag;
        if (self.no_webpage) flags |= no_webpage_flag;
        if (entities != null) flags |= 1 << 3;
        return .{
            .flags = flags,
            .entities = entities,
            .no_webpage = self.no_webpage,
            .peer = self.peer.toTl(),
            .id = self.id,
            .message = self.message,
        };
    }

    /// Edits have no random ID. Only a single matching edit in this RPC result
    /// confirms the operation; an unknown outcome is not permission to retry.
    pub fn confirm(self: Request, value: api.updates.Updates, own_id: i64) !i32 {
        switch (value) {
            .short => |*short| {
                if (self.matches(&short.update, own_id)) return self.id;
            },
            .updates, .combined => |batch| {
                var found = false;
                var it = batch.updates.iterator();
                while (try it.next()) |*item| {
                    if (!self.matches(item, own_id)) continue;
                    if (found) return error.EditOutcomeUnknown;
                    found = true;
                }
                if (found) return self.id;
            },
            else => {},
        }
        return error.EditOutcomeUnknown;
    }

    fn matches(self: Request, item: *const api.updates.Update, own_id: i64) bool {
        const message = switch (item.*) {
            inline .edit_message, .edit_channel_message => |*edit| &edit.message,
            else => return false,
        };
        if ((item.* == .edit_channel_message) != (self.peer == .channel)) return false;
        const content = switch (message.*) {
            .text, .media => |*value| value,
            .empty, .service => return false,
        };
        if (content.id != self.id) return false;
        const peer = content.peer_id;
        return switch (self.peer) {
            .self => own_id > 0 and peer == .user and peer.user == own_id,
            .user => |user| peer == .user and peer.user == user.id,
            .chat => |id| peer == .chat and peer.chat == id,
            .channel => |channel| peer == .channel and peer.channel == channel.id,
        };
    }
};

const testing = std.testing;
const ids = api.constructor_ids;

test "rich edit keeps UTF-16 spans and distinguishes omitted and empty keyboards" {
    var request: Request = .{
        .peer = .self,
        .id = 90,
        .message = "😀go",
        .entities = &.{.{ .messageEntityBold = .{ .offset = 2, .length = 2 } }},
    };
    try testing.expectEqual(0x808, (try request.query()).flags);
    request.keyboard = &.{};
    try testing.expectError(error.KeyboardStorageRequired, request.query());
    var storage: rich.Storage = .{};
    var output: [200]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &output };
    try (try request.withMarkup(&storage)).encode(&writer);
    const query = try api.full.MessagesEditMessage.decode(try writer.written(), .{});
    try testing.expectEqual(0x80c, query.flags);
    try testing.expectEqual(0, query.reply_markup.?.replyInlineMarkup.rows.count);
    try testing.expectEqual(1, query.entities.?.count);
}

test "edit query encodes only replacement text and optional preview suppression" {
    var request: Request = .{
        .peer = .{ .channel = .{ .id = 41, .access_hash = -123 } },
        .id = 7,
        .message = "revised caption",
    };
    for ([_]bool{ false, true }) |disable_preview| {
        request.no_webpage = disable_preview;
        var storage: [128]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &storage };
        try (try request.query()).encode(&writer);
        const result = try api.full.MessagesEditMessage.decode(try writer.written(), .{});
        try testing.expectEqual(@as(u32, if (disable_preview) 0x802 else 0x800), result.flags);
        try testing.expectEqual(disable_preview, result.no_webpage);
        try testing.expectEqual(41, result.peer.inputPeerChannel.channel_id);
        try testing.expectEqual(-123, result.peer.inputPeerChannel.access_hash);
        try testing.expectEqual(7, result.id);
        try testing.expectEqualStrings(request.message, result.message.?);
    }
}

test "edit query rejects nonpositive IDs, invalid peers and invalid replacement text" {
    var request: Request = .{ .peer = .self, .id = 0, .message = "edited" };
    try testing.expectError(error.InvalidMessageId, request.query());
    request.id = -1;
    try testing.expectError(error.InvalidMessageId, request.query());
    request.id = 7;
    request.peer = .{ .chat = 0 };
    try testing.expectError(error.InvalidPeer, request.query());

    request.peer = .self;
    request.message = "";
    try testing.expectError(error.InvalidLength, request.query());
    const oversized: [16385]u8 = @splat('a');
    request.message = &oversized;
    try testing.expectError(error.InvalidLength, request.query());
    request.message = "\xff";
    try testing.expectError(error.InvalidUtf8, request.query());
}

const Event = struct {
    tag: u32 = ids.updateEditMessage,
    peer: u32 = ids.peerUser,
    peer_id: i64 = 41,
    id: i32 = 7,
    caption: bool = false,
};

fn updates(storage: []u8, tag: u32, events: []const Event) !api.updates.Updates {
    var w: zmt.tl.Writer = .{ .output = storage };
    try w.writeInt(u32, tag);
    if (tag != ids.updateShort) try w.writeVectorHeader(@intCast(events.len));
    for (events) |event| {
        try w.writeInt(u32, event.tag);
        try w.writeInt(u32, ids.message);
        try w.writeInt(u32, if (event.caption) 1 << 9 else 0);
        try w.writeInt(u32, 0); // flags2
        try w.writeInt(i32, event.id);
        try w.writeInt(u32, event.peer);
        try w.writeInt(i64, event.peer_id);
        try w.writeInt(i32, 1000);
        try w.writeString("edited");
        if (event.caption) try w.writeInt(u32, ids.messageMediaUnsupported);
        try w.writeInt(i32, 3); // pts
        try w.writeInt(i32, 1); // pts_count
    }
    if (tag != ids.updateShort) {
        try w.writeVectorHeader(0); // users
        try w.writeVectorHeader(0); // chats
    }
    try w.writeInt(i32, 1001);
    if (tag == ids.updatesCombined) try w.writeInt(i32, 4);
    if (tag != ids.updateShort) try w.writeInt(i32, 5);
    return api.updates.Updates.decode(try w.written(), .{});
}

test "short edits require both the message ID and the resolved dialog" {
    var storage: [128]u8 = undefined;
    const result = try updates(&storage, ids.updateShort, &.{.{}});
    var request: Request = .{ .peer = .self, .id = 7, .message = "edited" };
    try testing.expectEqual(7, try request.confirm(result, 41));
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(result, 42));

    request.peer = .{ .chat = 41 };
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(result, 41));
    request.peer = .{ .user = .{ .id = 41, .access_hash = 1 } };
    try testing.expectEqual(7, try request.confirm(result, 42));
    request.id = 8;
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(result, 42));
}

test "batched edit confirmations ignore unrelated events and accept channel captions" {
    var storage: [512]u8 = undefined;
    const result = try updates(&storage, ids.updatesCombined, &.{
        .{ .tag = ids.updateNewMessage, .peer = ids.peerChat },
        .{ .peer = ids.peerChat },
        .{ .tag = ids.updateEditChannelMessage, .peer = ids.peerChannel, .caption = true },
        .{ .peer = ids.peerChat, .id = 8 },
    });
    var request: Request = .{ .peer = .{ .chat = 41 }, .id = 7, .message = "edited" };
    try testing.expectEqual(7, try request.confirm(result, 42));
    request.peer = .{ .channel = .{ .id = 41, .access_hash = 1 } };
    try testing.expectEqual(7, try request.confirm(result, 42));
    request.peer.channel.id = 43;
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(result, 42));
}

test "missing or ambiguous edits never confirm a request" {
    var storage: [256]u8 = undefined;
    const request: Request = .{ .peer = .self, .id = 7, .message = "edited" };
    const unrelated = try updates(&storage, ids.updates, &.{
        .{ .tag = ids.updateNewMessage },
        .{ .peer_id = 42 },
    });
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(unrelated, 41));
    const duplicate = try updates(&storage, ids.updates, &.{ .{}, .{} });
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(duplicate, 41));
    try testing.expectError(error.EditOutcomeUnknown, request.confirm(.too_long, 41));
}
