//! Text drafts for a dialog or one forum topic on a user account.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");

pub const Save = struct {
    peer: InputPeer,
    /// Nonempty UTF-8 text borrowed until encoding. Use clearRequest to remove a draft.
    message: []const u8,
    no_webpage: bool = false,
    reply_to_msg_id: ?i32 = null,
    /// Set the topic independently of the message being replied to.
    top_msg_id: ?i32 = null,

    pub fn request(self: Save) !full.MessagesSaveDraft {
        try peers.validateText(self.message);
        return build(self);
    }
};

/// Remove only the selected draft. Omit top_msg_id for the dialog draft.
pub fn clearRequest(peer: InputPeer, top_msg_id: ?i32) !full.MessagesSaveDraft {
    return build(.{ .peer = peer, .message = "", .top_msg_id = top_msg_id });
}

fn build(draft: Save) !full.MessagesSaveDraft {
    try peers.validate(draft.peer);
    if (draft.top_msg_id) |id| try peers.validateTopic(draft.peer, id);
    if (draft.reply_to_msg_id) |id| {
        if (id <= 0) return error.InvalidMessageId;
    }

    var query: full.MessagesSaveDraft = .{
        .flags = if (draft.no_webpage) 1 << 1 else 0,
        .no_webpage = draft.no_webpage,
        .peer = draft.peer.toTl(),
        .message = draft.message,
    };
    if (draft.reply_to_msg_id != null or draft.top_msg_id != null) {
        // saveDraft routes by top_msg_id even when clearing a topic. Zero denotes
        // an absent reply target so the draft does not quote the topic root.
        query.flags |= 1 << 4;
        query.reply_to = .{ .inputReplyToMessage = .{
            .flags = if (draft.top_msg_id != null) 1 else 0,
            .reply_to_msg_id = draft.reply_to_msg_id orelse 0,
            .top_msg_id = draft.top_msg_id,
        } };
    }
    return query;
}

const testing = std.testing;
const channel: InputPeer = .{ .channel = .{ .id = 42, .access_hash = -52 } };
const user: InputPeer = .{ .user = .{ .id = 33, .access_hash = -44 } };

fn roundTrip(query: full.MessagesSaveDraft, storage: []u8) !full.MessagesSaveDraft {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try query.encode(&writer);
    return full.MessagesSaveDraft.decode(try writer.written(), .{});
}

test "dialog draft saves text, preview suppression and an optional reply" {
    var storage: [128]u8 = undefined;
    var save: Save = .{ .peer = user, .message = "draft text" };
    const plain = try roundTrip(try save.request(), &storage);
    try testing.expectEqual(0, plain.flags);
    try testing.expect(plain.reply_to == null and !plain.no_webpage);
    try testing.expectEqual(33, plain.peer.inputPeerUser.user_id);
    try testing.expectEqual(-44, plain.peer.inputPeerUser.access_hash);
    try testing.expectEqualStrings(save.message, plain.message);

    save.reply_to_msg_id = 19;
    save.no_webpage = true;
    const reply = try roundTrip(try save.request(), &storage);
    try testing.expectEqual(0x12, reply.flags);
    try testing.expect(reply.no_webpage);
    const target = reply.reply_to.?.inputReplyToMessage;
    try testing.expectEqual(0, target.flags);
    try testing.expectEqual(19, target.reply_to_msg_id);
    try testing.expectEqual(null, target.top_msg_id);

    const clear = try roundTrip(try clearRequest(user, null), &storage);
    try testing.expectEqual(0, clear.flags);
    try testing.expect(clear.reply_to == null and !clear.no_webpage);
    try testing.expectEqualStrings("", clear.message);
}

test "saving and clearing topic drafts preserve scope without inventing a reply" {
    var storage: [128]u8 = undefined;
    for ([_]InputPeer{ channel, user }) |peer| {
        for ([_]i32{ 1, 17 }) |topic| {
            var save: Save = .{ .peer = peer, .message = "in topic", .top_msg_id = topic };
            for ([_]?i32{ null, topic, 99 }) |id| {
                save.reply_to_msg_id = id;
                const query = try roundTrip(try save.request(), &storage);
                try testing.expectEqual(0x10, query.flags);
                const target = query.reply_to.?.inputReplyToMessage;
                try testing.expectEqual(1, target.flags);
                try testing.expectEqual(topic, target.top_msg_id.?);
                try testing.expectEqual(id orelse 0, target.reply_to_msg_id);
            }

            const clear = try roundTrip(try clearRequest(peer, topic), &storage);
            try testing.expectEqual(0x10, clear.flags);
            try testing.expectEqualStrings("", clear.message);
            const target = clear.reply_to.?.inputReplyToMessage;
            try testing.expectEqual(1, target.flags);
            try testing.expectEqual(topic, target.top_msg_id.?);
            try testing.expectEqual(0, target.reply_to_msg_id);
        }
    }
}

test "drafts reject invalid text, reply targets and topic scopes before encoding" {
    var save: Save = .{ .peer = channel, .message = "" };
    try testing.expectError(error.InvalidLength, save.request());
    const oversized: [16385]u8 = @splat('x');
    save.message = &oversized;
    try testing.expectError(error.InvalidLength, save.request());
    save.message = "\xff";
    try testing.expectError(error.InvalidUtf8, save.request());
    save.message = "draft";
    for ([_]i32{ 0, -1 }) |id| {
        save.reply_to_msg_id = id;
        try testing.expectError(error.InvalidMessageId, save.request());
        save.reply_to_msg_id = null;
        save.top_msg_id = id;
        try testing.expectError(error.InvalidMessageId, save.request());
        try testing.expectError(error.InvalidMessageId, clearRequest(channel, id));
        save.top_msg_id = null;
    }
    for ([_]InputPeer{ .self, .{ .chat = 7 } }) |peer| {
        save.peer = peer;
        save.top_msg_id = 9;
        try testing.expectError(error.InvalidPeer, save.request());
        try testing.expectError(error.InvalidPeer, clearRequest(peer, 9));
    }
    try testing.expectError(error.InvalidPeer, clearRequest(.{ .chat = 0 }, null));
}
