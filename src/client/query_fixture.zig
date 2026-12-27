//! Message lookups and paged reads on the restored encrypted loopback connection.
const std = @import("std");
const testing = std.testing;
const history = @import("zmtproto_mox").history;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const tags = zmt.api.constructor_ids;
const Peer = zmt.api.messages.InputPeer;
const Writer = zmt.tl.Writer;

const Step = enum { account, channel, search, more_search, replies, more_replies };
const shared = [_]Step{ .account, .channel };
const steps = shared ++ [_]Step{ .search, .more_search, .replies, .more_replies };

pub fn count(bot: bool) usize {
    return if (bot) shared.len else steps.len;
}

fn checkIds(ids: full.Vector(full.InputMessage), expected: []const i32) !void {
    try testing.expectEqual(expected.len, ids.count);
    var it = ids.iterator();
    for (expected) |id| {
        const item = (try it.next()).?;
        try testing.expect(item == .inputMessageID);
        try testing.expectEqual(id, item.inputMessageID.id);
    }
}

fn checkPage(query: anytype, offset: i32) !void {
    try testing.expect(query.peer == .inputPeerUser);
    const user = query.peer.inputPeerUser;
    try testing.expect(user.user_id == 201 and user.access_hash == -78);
    try testing.expectEqual(offset, query.offset_id);
    try testing.expect(query.limit == 5 and query.hash == 0);
    try testing.expect(query.add_offset == 0 and query.min_id == 0 and query.max_id == 0);
}

fn message(id: i32, text: []const u8) full.Message {
    return .{ .message = .{
        .flags = 0,
        .flags2 = 0,
        .id = id,
        .peer_id = .{ .peerUser = .{ .user_id = 201 } },
        .date = 1000,
        .message = text,
    } };
}

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    const step = steps[index];
    switch (step) {
        .account => {
            const query = try full.MessagesGetMessages.decode(body, .{});
            try checkIds(query.id, &.{ 19, 15 });
            try writer.writeInt(u32, tags.@"messages.messages");
            try writer.writeVectorHeader(2);
            try message(19, "original").encode(writer);
            const missing: full.Message = .{ .messageEmpty = .{ .flags = 0, .id = 15 } };
            try missing.encode(writer);
        },
        .channel => {
            const query = try full.ChannelsGetMessages.decode(body, .{});
            const channel = query.channel.inputChannel;
            try testing.expect(channel.channel_id == 301 and channel.access_hash == -302);
            try checkIds(query.id, &.{41});
            try writer.writeInt(u32, tags.@"messages.channelMessages");
            try writer.writeInt(u32, 0);
            try writer.writeInt(i32, 17);
            try writer.writeInt(i32, 1);
            try writer.writeVectorHeader(1);
            var post = message(41, "post");
            post.message.peer_id = .{ .peerChannel = .{ .channel_id = 301 } };
            try post.encode(writer);
        },
        .search, .more_search => {
            const query = try full.MessagesSearch.decode(body, .{});
            try checkPage(query, if (step == .search) 0 else 13);
            try testing.expectEqualStrings("hello", query.q);
            try testing.expect(query.flags == 0 and query.filter == .inputMessagesFilterEmpty);
            try testing.expect(query.min_date == 0 and query.max_date == 0);
            if (step == .search) {
                try slice(writer);
                try message(18, "hello again").encode(writer);
                try message(13, "hello").encode(writer);
            } else {
                try writer.writeInt(u32, tags.@"messages.messages");
                try writer.writeVectorHeader(1);
                try message(8, "hello world").encode(writer);
            }
        },
        .replies, .more_replies => {
            const query = try full.MessagesGetReplies.decode(body, .{});
            try checkPage(query, if (step == .replies) 0 else 22);
            try testing.expect(query.msg_id == 19 and query.offset_date == 0);
            if (step == .replies) {
                try slice(writer);
                for ([_]i32{ 26, 22 }) |id| {
                    var reply = message(id, "response");
                    reply.message.flags = 1 << 3;
                    reply.message.reply_to = .{ .messageReplyHeader = .{
                        .flags = 1 << 4,
                        .reply_to_msg_id = 19,
                    } };
                    try reply.encode(writer);
                }
            } else {
                try writer.writeInt(u32, tags.@"messages.messages");
                try writer.writeVectorHeader(0);
            }
        },
    }
    for (0..3) |_| try writer.writeVectorHeader(0);
}

// A short page can still have a continuation. The cursor must use the older ID.
fn slice(writer: *Writer) !void {
    try writer.writeInt(u32, tags.@"messages.messagesSlice");
    try writer.writeInt(u32, 0);
    try writer.writeInt(i32, 3);
    try writer.writeVectorHeader(2);
}

pub fn exercise(session: anytype, bot: bool, peer: Peer, deadline: u64) !void {
    var output: [256]u8 = undefined;
    try testing.expectError(
        error.RpcTimeout,
        session.getMessages(.{ .scope = .account, .ids = &.{19} }, &output, session.now()),
    );
    try testing.expectError(
        error.InvalidMessageId,
        session.getMessages(.{ .scope = .account, .ids = &.{0} }, &output, deadline),
    );
    var ids = [_]i32{ 19, 15 };
    try testing.expectError(
        error.AliasedBuffers,
        session.getMessages(.{ .ids = &ids }, std.mem.asBytes(&ids), deadline),
    );

    const account = try session.getMessages(.{
        .scope = .account,
        .ids = &.{ 19, 15 },
    }, &output, deadline);
    var messages = account.messages.iterator();
    try testing.expectEqualStrings("original", (try messages.next()).?.message.message);
    try testing.expectEqual(15, (try messages.next()).?.messageEmpty.id);
    try testing.expect(try messages.next() == null);

    const channel = try session.getMessages(.{
        .scope = .{ .channel = .{ .id = 301, .access_hash = -302 } },
        .ids = &.{41},
    }, &output, deadline);
    try testing.expectEqual(17, channel.channel_pts.?);
    var posts = channel.messages.iterator();
    try testing.expectEqual(41, (try posts.next()).?.message.id);

    const search: history.Search = .{ .peer = peer, .query = "hello", .limit = 5 };
    const replies: history.Replies = .{ .peer = peer, .message_id = 19, .limit = 5 };
    if (bot) {
        try testing.expectError(
            error.UserAccountRequired,
            session.searchMessages(search, &output, deadline),
        );
        try testing.expectError(
            error.UserAccountRequired,
            session.getReplies(replies, &output, deadline),
        );
        return;
    }

    const expired = session.now();
    try testing.expectError(error.RpcTimeout, session.searchMessages(search, &output, expired));
    try testing.expectError(error.RpcTimeout, session.getReplies(replies, &output, expired));
    try testing.expectError(
        error.InvalidHistoryBounds,
        session.searchMessages(.{ .peer = peer, .query = "hello", .limit = 0 }, &output, deadline),
    );
    try testing.expectError(
        error.InvalidMessageId,
        session.getReplies(.{ .peer = peer, .message_id = 0 }, &output, deadline),
    );
    @memcpy(output[8..13], "hello");
    try testing.expectError(
        error.AliasedBuffers,
        session.searchMessages(.{ .peer = peer, .query = output[8..13] }, &output, deadline),
    );

    const hits = try session.searchMessages(search, &output, deadline);
    try testing.expect(hits.messages.count == 2 and hits.total == 3);
    const last = try session.searchMessages(hits.next.?, &output, deadline);
    try testing.expect(last.messages.count == 1 and last.next == null);
    var matches = last.messages.iterator();
    try testing.expectEqualStrings("hello world", (try matches.next()).?.message.message);

    const thread = try session.getReplies(replies, &output, deadline);
    try testing.expect(thread.messages.count == 2 and thread.total == 3);
    var items = thread.messages.iterator();
    const reply = (try items.next()).?.message;
    try testing.expectEqual(19, reply.reply_to.?.messageReplyHeader.reply_to_msg_id.?);
    const end = try session.getReplies(thread.next.?, &output, deadline);
    try testing.expect(end.messages.count == 0 and end.next == null);
}
