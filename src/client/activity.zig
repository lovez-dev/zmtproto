//! Single-message pins and transient chat actions.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");

pub const Pin = struct {
    peer: InputPeer,
    message_id: i32,
    silent: bool = false,
    /// Pin only for the current account in a private chat with another user.
    local_only: bool = false,

    pub fn request(self: Pin) !full.MessagesUpdatePinnedMessage {
        if (self.message_id <= 0) return error.InvalidMessageId;
        try peers.validate(self.peer);
        if (self.local_only and self.peer != .user) return error.InvalidPeer;

        var flags: u32 = 0;
        if (self.silent) flags |= 1 << 0;
        if (self.local_only) flags |= 1 << 2;
        return .{
            .flags = flags,
            .silent = self.silent,
            .pm_oneside = self.local_only,
            .peer = self.peer.toTl(),
            .id = self.message_id,
        };
    }
};

/// Unpin exactly one message. Zero must never select an implicit target.
pub fn unpinRequest(peer: InputPeer, message_id: i32) !full.MessagesUpdatePinnedMessage {
    if (message_id <= 0) return error.InvalidMessageId;
    try peers.validate(peer);
    return .{
        .flags = 1 << 1,
        .unpin = true,
        .peer = peer.toTl(),
        .id = message_id,
    };
}

/// Upload actions carry an integer percentage from 0 through 100.
pub const Action = union(enum) {
    typing,
    cancel,
    record_video,
    record_audio,
    record_round,
    upload_video: i32,
    upload_audio: i32,
    upload_round: i32,
    upload_photo: i32,
    upload_document: i32,
    geo_location,
    choose_contact,
    choose_sticker,
    game_play,

    fn toTl(self: Action) !full.SendMessageAction {
        return switch (self) {
            .typing => .{ .sendMessageTypingAction = .{} },
            .cancel => .{ .sendMessageCancelAction = .{} },
            .record_video => .{ .sendMessageRecordVideoAction = .{} },
            .record_audio => .{ .sendMessageRecordAudioAction = .{} },
            .record_round => .{ .sendMessageRecordRoundAction = .{} },
            .upload_video => |progress| .{
                .sendMessageUploadVideoAction = .{ .progress = try percent(progress) },
            },
            .upload_audio => |progress| .{
                .sendMessageUploadAudioAction = .{ .progress = try percent(progress) },
            },
            .upload_round => |progress| .{
                .sendMessageUploadRoundAction = .{ .progress = try percent(progress) },
            },
            .upload_photo => |progress| .{
                .sendMessageUploadPhotoAction = .{ .progress = try percent(progress) },
            },
            .upload_document => |progress| .{
                .sendMessageUploadDocumentAction = .{ .progress = try percent(progress) },
            },
            .geo_location => .{ .sendMessageGeoLocationAction = .{} },
            .choose_contact => .{ .sendMessageChooseContactAction = .{} },
            .choose_sticker => .{ .sendMessageChooseStickerAction = .{} },
            .game_play => .{ .sendMessageGamePlayAction = .{} },
        };
    }

    fn percent(value: i32) !i32 {
        if (value < 0 or value > 100) return error.InvalidProgress;
        return value;
    }
};

pub const ChatAction = struct {
    peer: InputPeer,
    /// Set to a positive thread root ID to scope the action to that thread.
    top_msg_id: ?i32 = null,
    action: Action,

    pub fn request(self: ChatAction) !full.MessagesSetTyping {
        try peers.validate(self.peer);
        if (self.top_msg_id) |id| {
            if (id <= 0) return error.InvalidMessageId;
        }
        return .{
            .flags = if (self.top_msg_id != null) 1 else 0,
            .peer = self.peer.toTl(),
            .top_msg_id = self.top_msg_id,
            .action = try self.action.toTl(),
        };
    }
};

/// Preserve both Telegram Bool results and require the entire response to match.
pub fn decodeResult(body: []const u8) !bool {
    var reader: zmt.tl.Reader = .{ .input = body };
    const result = try full.readValue(full.MessagesSetTyping.Result, &reader, .{});
    try reader.finish();
    return result;
}

const testing = std.testing;
const user: InputPeer = .{ .user = .{ .id = 9, .access_hash = -72 } };
const channel: InputPeer = .{ .channel = .{ .id = 21, .access_hash = 45 } };

fn roundTrip(request: anytype, storage: []u8) !@TypeOf(request) {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try request.encode(&writer);
    return @TypeOf(request).decode(try writer.written(), .{});
}

test "private pin options are independent and unpin targets a single message" {
    var storage: [64]u8 = undefined;
    for ([_]u32{ 0, 1, 4, 5 }) |flags| {
        const pin: Pin = .{
            .peer = user,
            .message_id = 73,
            .silent = flags & 1 != 0,
            .local_only = flags & 4 != 0,
        };
        const result = try roundTrip(try pin.request(), &storage);
        try testing.expectEqual(flags, result.flags);
        try testing.expectEqual(pin.silent, result.silent);
        try testing.expectEqual(pin.local_only, result.pm_oneside);
        try testing.expect(!result.unpin);
        try testing.expectEqual(9, result.peer.inputPeerUser.user_id);
        try testing.expectEqual(-72, result.peer.inputPeerUser.access_hash);
        try testing.expectEqual(73, result.id);
    }

    const unpin = try roundTrip(try unpinRequest(channel, 82), &storage);
    try testing.expectEqual(2, unpin.flags);
    try testing.expect(unpin.unpin and !unpin.silent and !unpin.pm_oneside);
    try testing.expectEqual(21, unpin.peer.inputPeerChannel.channel_id);
    try testing.expectEqual(82, unpin.id);
}

test "local pins require explicit private peers" {
    for ([_]InputPeer{ .self, .{ .chat = 1 }, channel }) |peer| {
        var pin: Pin = .{ .peer = peer, .message_id = 1, .local_only = true };
        try testing.expectError(error.InvalidPeer, pin.request());
        pin.local_only = false;
        try testing.expectEqual(0, (try pin.request()).flags);
    }
}

test "pins and chat actions reject invalid peers and nonpositive targets" {
    for ([_]i32{ 0, -1 }) |id| {
        const pin: Pin = .{ .peer = user, .message_id = id };
        const chat: ChatAction = .{ .peer = channel, .top_msg_id = id, .action = .typing };
        try testing.expectError(error.InvalidMessageId, pin.request());
        try testing.expectError(error.InvalidMessageId, unpinRequest(user, id));
        try testing.expectError(error.InvalidMessageId, chat.request());
    }

    const invalid: InputPeer = .{ .chat = 0 };
    const pin: Pin = .{ .peer = invalid, .message_id = 1 };
    const chat: ChatAction = .{ .peer = invalid, .action = .cancel };
    try testing.expectError(error.InvalidPeer, pin.request());
    try testing.expectError(error.InvalidPeer, unpinRequest(invalid, 1));
    try testing.expectError(error.InvalidPeer, chat.request());
}

test "typing and cancellation preserve optional thread scope" {
    var storage: [64]u8 = undefined;
    var chat: ChatAction = .{ .peer = channel, .action = .typing };
    const typing = try roundTrip(try chat.request(), &storage);
    try testing.expectEqual(0, typing.flags);
    try testing.expectEqual(null, typing.top_msg_id);
    try testing.expect(typing.action == .sendMessageTypingAction);

    chat.top_msg_id = 14;
    chat.action = .cancel;
    const cancel = try roundTrip(try chat.request(), &storage);
    try testing.expectEqual(1, cancel.flags);
    try testing.expectEqual(14, cancel.top_msg_id.?);
    try testing.expectEqual(21, cancel.peer.inputPeerChannel.channel_id);
    try testing.expect(cancel.action == .sendMessageCancelAction);
}

test "upload actions validate inclusive progress limits" {
    var storage: [64]u8 = undefined;
    for ([_]i32{ 0, 57, 100 }) |progress| {
        const chat: ChatAction = .{
            .peer = user,
            .action = .{ .upload_photo = progress },
        };
        const result = try roundTrip(try chat.request(), &storage);
        try testing.expectEqual(progress, result.action.sendMessageUploadPhotoAction.progress);
    }

    for ([_]Action{
        .{ .upload_photo = -1 },
        .{ .upload_video = 101 },
        .{ .upload_audio = -1 },
        .{ .upload_round = 101 },
        .{ .upload_document = 101 },
    }) |action| {
        const chat: ChatAction = .{ .peer = user, .action = action };
        try testing.expectError(error.InvalidProgress, chat.request());
    }
}

test "chat action results require exactly one boxed Bool" {
    try testing.expect(try decodeResult("\xb5\x75\x72\x99"));
    try testing.expect(!try decodeResult("\x37\x97\x79\xbc"));
    try testing.expectError(error.UnexpectedConstructor, decodeResult("\x01\x00\x00\x00"));
    try testing.expectError(error.EndOfInput, decodeResult("\xb5\x75\x72"));
    try testing.expectError(error.TrailingData, decodeResult("\xb5\x75\x72\x99\x00"));
}
