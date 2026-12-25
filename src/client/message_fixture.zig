//! Synthetic writes on the encrypted loopback connection. The server checks every
//! request, so an unexpected send or retry is observable before the next operation.
const std = @import("std");
const zmt = @import("zmtproto");
const integration = @import("zmtproto_mox");
const full = zmt.api.full;
const testing = std.testing;
const Writer = zmt.tl.Writer;

const Step = enum { reply, edit, forward, account_delete, channel_delete, rejected_edit };
const steps = [_]Step{ .reply, .edit, .forward, .account_delete, .channel_delete, .rejected_edit };
pub const count = steps.len;

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    switch (steps[index]) {
        .reply => {
            const query = try full.MessagesSendMessage.decode(body, .{});
            try testing.expectEqual(@as(i64, 702), query.random_id);
            try testing.expectEqual(@as(i64, 201), query.peer.inputPeerUser.user_id);
            try testing.expectEqualStrings("reply", query.message);
            const target = query.reply_to.?.inputReplyToMessage;
            try testing.expectEqual(@as(i32, 19), target.reply_to_msg_id);
            try testing.expect(query.no_webpage and !query.silent);
            try writer.writeInt(u32, 0x9015e101); // updateShortSentMessage
            for ([_]i32{ 2, 53, 12, 1, 1002 }) |v| try writer.writeInt(i32, v);
        },
        .edit, .rejected_edit => {
            const query = try full.MessagesEditMessage.decode(body, .{});
            try testing.expectEqual(@as(i32, 53), query.id);
            try testing.expectEqual(@as(i64, 201), query.peer.inputPeerUser.user_id);
            try testing.expectEqualStrings("edited", query.message.?);
            if (steps[index] == .rejected_edit) {
                try writer.writeInt(u32, 0x2144ca19); // rpc_error
                try writer.writeInt(i32, 400);
                try writer.writeString("MESSAGE_NOT_MODIFIED");
                return;
            }
            try writer.writeInt(u32, 0x78d4dec1); // updateShort
            try writer.writeInt(u32, 0xe40370a3); // updateEditMessage
            try writer.writeInt(u32, 0x7600b9d3); // message
            try writer.writeInt(u32, 2); // out
            try writer.writeInt(u32, 0);
            try writer.writeInt(i32, 53);
            try writer.writeInt(u32, 0x59511722); // peerUser
            try writer.writeInt(i64, 201);
            try writer.writeInt(i32, 1002);
            try writer.writeString("edited");
            for ([_]i32{ 13, 1, 1003 }) |v| try writer.writeInt(i32, v);
        },
        .forward => {
            const query = try full.MessagesForwardMessages.decode(body, .{});
            try testing.expectEqual(@as(i64, 201), query.from_peer.inputPeerUser.user_id);
            try testing.expectEqual(@as(i64, 71), query.to_peer.inputPeerChat.chat_id);
            try testing.expect(query.silent and !query.drop_author);
            var ids = query.id.iterator();
            var random_ids = query.random_id.iterator();
            for ([_]i32{ 19, 53 }, [_]i64{ 703, -704 }) |id, random_id| {
                try testing.expectEqual(id, (try ids.next()).?);
                try testing.expectEqual(random_id, (try random_ids.next()).?);
            }
            try testing.expect(try ids.next() == null and try random_ids.next() == null);
            try writer.writeInt(u32, 0x74ae4240); // updates
            try writer.writeVectorHeader(2);
            for ([_]i32{ 55, 54 }, [_]i64{ -704, 703 }) |id, random_id| {
                try writer.writeInt(u32, 0x4e90bfd6); // updateMessageID
                try writer.writeInt(i32, id);
                try writer.writeInt(i64, random_id);
            }
            try writer.writeVectorHeader(0);
            try writer.writeVectorHeader(0);
            try writer.writeInt(i32, 1004);
            try writer.writeInt(i32, 3);
        },
        .account_delete => {
            const query = try full.MessagesDeleteMessages.decode(body, .{});
            try testing.expect(!query.revoke and query.id.count == 1);
            var ids = query.id.iterator();
            try testing.expectEqual(@as(i32, 54), (try ids.next()).?);
            try (full.MessagesAffectedMessages{ .pts = 16, .pts_count = 1 }).encode(writer);
        },
        .channel_delete => {
            const query = try full.ChannelsDeleteMessages.decode(body, .{});
            try testing.expectEqual(@as(i64, 88), query.channel.inputChannel.channel_id);
            try testing.expectEqual(@as(i64, -17), query.channel.inputChannel.access_hash);
            try testing.expectEqual(@as(u32, 1), query.id.count);
            var ids = query.id.iterator();
            try testing.expectEqual(@as(i32, 9), (try ids.next()).?);
            try (full.MessagesAffectedMessages{ .pts = 41, .pts_count = 1 }).encode(writer);
        },
    }
}

pub fn exercise(session: anytype, deadline: u64) !void {
    const peer: zmt.api.messages.InputPeer = .{ .user = .{ .id = 201, .access_hash = -78 } };
    const reply: zmt.api.messages.SendMessage = .{
        .peer = peer,
        .message = "reply",
        .random_id = 702,
        .no_webpage = true,
    };
    try testing.expectError(error.InvalidMessageId, session.replyText(0, reply, deadline));
    var invalid = reply;
    invalid.message = &.{0xff};
    try testing.expectError(error.InvalidUtf8, session.replyText(19, invalid, deadline));
    try testing.expectError(error.RpcTimeout, session.replyText(19, reply, session.now()));
    const sent = try session.replyText(19, reply, deadline);
    try testing.expectEqual(@as(i32, 53), sent);
    const edit: integration.edit.Request = .{
        .peer = peer,
        .id = sent,
        .message = "edited",
    };
    try testing.expectError(error.InvalidMessageId, session.editMessage(.{
        .peer = peer,
        .id = 0,
        .message = "not sent",
    }, deadline));
    try testing.expectEqual(sent, try session.editMessage(edit, deadline));
    try testing.expectError(error.DuplicateRandomId, session.forwardMessages(.{
        .from_peer = peer,
        .to_peer = .{ .chat = 71 },
        .ids = &.{ 19, sent },
        .random_ids = &.{ 703, 703 },
    }, deadline));
    const receipt = try session.forwardMessages(.{
        .from_peer = peer,
        .to_peer = .{ .chat = 71 },
        .ids = &.{ 19, sent },
        .random_ids = &.{ 703, -704 },
        .silent = true,
    }, deadline);
    try testing.expectEqualSlices(i32, &.{ 54, 55 }, receipt.ids());
    try testing.expectError(error.InvalidChannel, session.deleteMessages(.{
        .scope = .{ .channel = .{ .id = 0, .access_hash = -17 } },
        .ids = &.{9},
    }, deadline));
    try testing.expectError(error.DuplicateMessageId, session.deleteMessages(.{
        .scope = .{ .account = .{} },
        .ids = &.{ 54, 54 },
    }, deadline));
    const account = try session.deleteMessages(.{
        .scope = .{ .account = .{} },
        .ids = receipt.ids()[0..1],
    }, deadline);
    try testing.expect(account.pts == 16 and account.pts_count == 1);
    const channel = try session.deleteMessages(.{
        .scope = .{ .channel = .{ .id = 88, .access_hash = -17 } },
        .ids = &.{9},
    }, deadline);
    try testing.expect(channel.pts == 41 and channel.pts_count == 1);
    try testing.expectEqualSlices(i32, &.{ 54, 55 }, receipt.ids());
    try testing.expectError(error.RpcError, session.editMessage(edit, deadline));
    try testing.expectEqual(@as(?i32, 400), session.client.last_rpc_error);
    try testing.expect(session.identity() != null);
}
