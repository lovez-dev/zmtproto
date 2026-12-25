//! One opt-in private exchange between two already verified, dedicated sessions.
const std = @import("std");
const api = @import("zmtproto").api;
const sdk = @import("zmtproto_mox");
const updates = api.updates;

fn requireBot(peer: api.messages.InputPeer, bot_id: i64) !void {
    if (peer != .user or peer.user.id != bot_id) return error.BotUsernameMismatch;
}

const Expected = struct {
    sender: i64,
    text: []const u8,
    reply_to: ?i32 = null,
    received: ?i32 = null,

    fn fromSender(self: Expected, peer: updates.Peer) bool {
        return peer == .user and peer.user == self.sender;
    }

    // Text events omit the reply header. Inspect both wire forms before their
    // borrowed buffers expire and retain only the receiving account's local ID.
    fn receive(context: ?*anyopaque, envelope: updates.Updates) !void {
        const self: *Expected = @ptrCast(@alignCast(context.?));
        switch (envelope) {
            .short_message => |m| {
                if (m.user_id == self.sender and m.chat_id == null) self.match(m);
            },
            .short => |short| self.observe(short.update),
            .updates, .combined => |batch| {
                var it = batch.updates.iterator();
                while (try it.next()) |item| self.observe(item);
            },
            else => {},
        }
    }

    fn observe(self: *Expected, item: updates.Update) void {
        if (item != .new_message or item.new_message.message != .text) return;
        const m = item.new_message.message.text;
        if (!self.fromSender(m.peer_id) or m.edit_date != null) return;
        if (m.from_id) |author| if (!self.fromSender(author)) return;
        self.match(m);
    }

    fn match(self: *Expected, m: anytype) void {
        if (self.received != null or m.id <= 0 or m.out or m.fwd_from != null or
            m.via_bot_id != null or !std.mem.eql(u8, m.message, self.text)) return;
        if (self.reply_to) |target| {
            const header = m.reply_to orelse return;
            if (header != .message or header.message.message_id != target or m.id == target) return;
            if (header.message.peer_id) |peer| if (!self.fromSender(peer)) return;
        } else if (m.reply_to != null) return;
        self.received = m.id;
    }

    fn wait(self: *Expected, session: *sdk.Session, until: u64) !i32 {
        const previous = session.handlers;
        defer session.handlers = previous;
        session.handlers = .{ .context = self, .on_updates = receive };
        while (session.now() < until) {
            _ = try session.poll(until);
            if (self.received) |id| return id;
        }
        return error.PairedMessageTimeout;
    }
};

/// Temporarily replace both handlers. The caller owns both loops on this thread.
/// A failure after either send is ambiguous; do not retry the exchange automatically.
pub fn run(user: *sdk.Session, bot: *sdk.Session, io: std.Io, username: []const u8) !void {
    const account = user.identity() orelse return error.ConnectionNotReady;
    const robot = bot.identity() orelse return error.ConnectionNotReady;
    if (account != .user or robot != .bot or account.user == robot.bot)
        return error.UnexpectedAccountIdentity;

    const user_handlers = user.handlers;
    const bot_handlers = bot.handlers;
    defer user.handlers = user_handlers;
    defer bot.handlers = bot_handlers;
    user.handlers = .{};
    bot.handlers = .{};

    const timeout = 45 * std.time.ns_per_s;
    const user_until = user.now() +| timeout;
    const bot_until = bot.now() +| timeout;
    var output: [64 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &output);
    const destination = try user.resolveUsername(username, &output, user_until);
    try requireBot(destination, robot.bot);
    _ = try user.startUpdates(user_until);
    _ = try bot.startUpdates(bot_until);

    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    const challenge = "zmtproto test ".* ++ token;
    const reply = "zmtproto reply ".* ++ token;
    const sent = try user.sendText(.{
        .peer = destination,
        .message = &challenge,
        .random_id = try sdk.newRandomId(io),
    }, user_until);

    // The two sessions have independent loops. Only the bot polls until it
    // sees the challenge; its local message ID is the only valid reply target.
    var request: Expected = .{ .sender = account.user, .text = &challenge };
    const incoming = try request.wait(bot, bot_until);
    const sender = try bot.resolveBotSender(account.user, bot_until);
    _ = try bot.replyText(incoming, .{
        .peer = sender,
        .message = &reply,
        .random_id = try sdk.newRandomId(io),
    }, bot_until);

    var response: Expected = .{ .sender = robot.bot, .text = &reply, .reply_to = sent };
    _ = try response.wait(user, user_until);
}

test "a username must resolve to the authenticated bot, not another user or channel" {
    const peer: api.messages.InputPeer = .{ .user = .{ .id = 42, .access_hash = 1 } };
    try requireBot(peer, 42);
    try std.testing.expectError(error.BotUsernameMismatch, requireBot(peer, 43));
    const channel: api.messages.InputPeer = .{ .channel = peer.user };
    try std.testing.expectError(error.BotUsernameMismatch, requireBot(channel, 42));
}

test "only the first incoming private challenge from the expected user is selected" {
    var check: Expected = .{ .sender = 10, .text = "test" };
    var m = std.mem.zeroes(updates.ShortMessage);
    m.id = 71;
    m.user_id = 11;
    m.message = check.text;
    try Expected.receive(&check, .{ .short_message = m });
    m.user_id = 10;
    m.chat_id = 20;
    try Expected.receive(&check, .{ .short_chat_message = m });
    m.chat_id = null;
    m.out = true;
    try Expected.receive(&check, .{ .short_message = m });
    m.out = false;
    m.message = "old";
    try Expected.receive(&check, .{ .short_message = m });
    try std.testing.expect(check.received == null);

    m.message = check.text;
    try Expected.receive(&check, .{ .short_message = m });
    m.id += 1;
    try Expected.receive(&check, .{ .short_message = m });
    try std.testing.expectEqual(71, check.received.?);
}

test "the bot reply must target the user-side challenge ID in the same dialog" {
    var check: Expected = .{ .sender = 42, .text = "reply", .reply_to = 12 };
    var m = std.mem.zeroes(updates.ShortMessage);
    m.id = 13;
    m.user_id = 42;
    m.message = check.text;
    try Expected.receive(&check, .{ .short_message = m });
    m.reply_to = .{ .message = std.mem.zeroes(@FieldType(updates.ReplyHeader, "message")) };
    m.reply_to.?.message.message_id = 71;
    try Expected.receive(&check, .{ .short_message = m });
    m.reply_to.?.message.message_id = 12;
    m.reply_to.?.message.peer_id = .{ .user = 43 };
    try Expected.receive(&check, .{ .short_message = m });
    try std.testing.expect(check.received == null);

    m.reply_to.?.message.peer_id = null;
    try Expected.receive(&check, .{ .short_message = m });
    try std.testing.expectEqual(13, check.received.?);
}
