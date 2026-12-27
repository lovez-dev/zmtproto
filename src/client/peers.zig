//! Identity checks and account-local peer references for read and send requests.
const std = @import("std");
const api = @import("zmtproto").api;
const full = api.full;
const InputPeer = api.messages.InputPeer;

pub const Profile = @FieldType(full.User, "user");

fn singleUser(body: []const u8) !Profile {
    const entries = try full.UsersGetUsers.Result.decode(body, .{});
    if (entries.count != 1) return error.UnexpectedAccountIdentity;
    var it = entries.iterator();
    const item = (try it.next()) orelse return error.UnexpectedAccountIdentity;
    if (item != .user) return error.UnexpectedAccountIdentity;
    return item.user;
}

pub fn botSender(body: []const u8, id: i64) !InputPeer {
    const user = try singleUser(body);
    if (id <= 0 or user.id != id or user.self or user.bot or user.deleted or user.min)
        return error.InvalidUser;
    const hash = user.access_hash orelse return error.MissingAccessHash;
    if (hash == 0) return error.MissingAccessHash;
    return .{ .user = .{ .id = id, .access_hash = hash } };
}

pub fn profile(body: []const u8, id: i64, bot: bool) !Profile {
    const user = try singleUser(body);
    if (user.id != id or !user.self or user.bot != bot or user.deleted or user.min)
        return error.UnexpectedAccountIdentity;
    return user;
}

pub fn usernameRequest(name: []const u8) !full.ContactsResolveUsername {
    const value = if (name.len != 0 and name[0] == '@') name[1..] else name;
    if (value.len == 0 or value.len > 32) return error.InvalidUsername;
    for (value) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_') return error.InvalidUsername;
    }
    return .{ .flags = 0, .username = value };
}

/// The peer tag and ID select the entity, never the order in the side tables.
/// Minimal entities have context-bound hashes, not reusable InputPeer hashes.
pub fn inputPeer(
    peer: full.Peer,
    users: full.Vector(full.User),
    chats: full.Vector(full.Chat),
) !InputPeer {
    switch (peer) {
        .peerChat => |chat| {
            if (chat.chat_id <= 0) return error.InvalidPeer;
            return .{ .chat = chat.chat_id };
        },
        .peerUser => |target| {
            if (target.user_id <= 0) return error.InvalidPeer;
            var it = users.iterator();
            while (try it.next()) |item| {
                if (item != .user or item.user.id != target.user_id) continue;
                const user = item.user;
                if (user.min or user.deleted) return error.IncompletePeer;
                if (user.self) return .self;
                return .{ .user = .{
                    .id = user.id,
                    .access_hash = user.access_hash orelse return error.MissingAccessHash,
                } };
            }
        },
        .peerChannel => |target| {
            if (target.channel_id <= 0) return error.InvalidPeer;
            var it = chats.iterator();
            while (try it.next()) |item| {
                if (item != .channel or item.channel.id != target.channel_id) continue;
                const channel = item.channel;
                if (channel.min) return error.IncompletePeer;
                return .{ .channel = .{
                    .id = channel.id,
                    .access_hash = channel.access_hash orelse return error.MissingAccessHash,
                } };
            }
        },
    }
    return error.PeerNotFound;
}

pub fn inputUser(peer: InputPeer) !full.InputUser {
    if (peer != .user or peer.user.id <= 0 or peer.user.access_hash == 0) return error.InvalidUser;
    return .{ .inputUser = .{ .user_id = peer.user.id, .access_hash = peer.user.access_hash } };
}

pub fn inputChannel(peer: InputPeer) !full.InputChannel {
    if (peer != .channel or peer.channel.id <= 0 or peer.channel.access_hash == 0)
        return error.InvalidChannel;
    return .{ .inputChannel = .{
        .channel_id = peer.channel.id,
        .access_hash = peer.channel.access_hash,
    } };
}

pub fn validate(peer: InputPeer) !void {
    switch (peer) {
        .user, .channel => |item| if (item.id <= 0) return error.InvalidPeer,
        .chat => |id| if (id <= 0) return error.InvalidPeer,
        .self => {},
    }
}

/// Access hashes can change. Use the account ID when available to recognize
/// Saved Messages addressed both as inputPeerSelf and as an explicit user.
pub fn identityKey(peer: InputPeer, own_id: ?i64) !u128 {
    try validate(peer);
    const id: i64 = switch (peer) {
        .self => own_id orelse 0,
        .chat => |id| id,
        .user, .channel => |ref| ref.id,
    };
    if (id < 0) return error.InvalidPeer;
    const kind = if (peer == .self) @backingInt(InputPeer.user) else @backingInt(peer);
    return (@as(u128, kind) << 64) | @as(u64, @intCast(id));
}

/// Sort scratch keys only. The user's requested pin order stays intact.
pub fn hasDuplicateKeys(keys: []u128) bool {
    std.mem.sortUnstable(u128, keys, {}, std.sort.asc(u128));
    for (keys, 0..) |key, i| {
        if (i > 0 and keys[i - 1] == key) return true;
    }
    return false;
}

/// A topic can belong to a supergroup or a bot with threaded mode enabled.
/// Telegram checks the actual forum capability for the selected peer.
pub fn validateTopic(peer: InputPeer, top_msg_id: i32) !void {
    if (top_msg_id <= 0) return error.InvalidMessageId;
    switch (peer) {
        .user => _ = try inputUser(peer),
        .channel => _ = try inputChannel(peer),
        else => return error.InvalidPeer,
    }
}

/// Byte bound for a UTF-8 message. Telegram enforces its own per-method text limits.
pub fn validateText(message: []const u8) !void {
    if (message.len == 0 or message.len > 16384) return error.InvalidLength;
    if (!std.unicode.utf8ValidateSlice(message)) return error.InvalidUtf8;
}

test "explicit user and channel targets cannot be interchanged or lose their hash" {
    const user: InputPeer = .{ .user = .{ .id = 7, .access_hash = -8 } };
    const channel: InputPeer = .{ .channel = .{ .id = 7, .access_hash = -9 } };
    try std.testing.expectEqual(-8, (try inputUser(user)).inputUser.access_hash);
    try std.testing.expectEqual(-9, (try inputChannel(channel)).inputChannel.access_hash);
    try std.testing.expectError(error.InvalidUser, inputUser(channel));
    try std.testing.expectError(error.InvalidChannel, inputChannel(user));
    try std.testing.expectError(error.InvalidUser, inputUser(.{
        .user = .{ .id = 7, .access_hash = 0 },
    }));
    try std.testing.expectError(error.InvalidChannel, inputChannel(.{
        .channel = .{ .id = 7, .access_hash = 0 },
    }));
}

test "profile checks self, account type, user ID and cardinality" {
    var storage: [128]u8 = undefined;
    var w: @import("zmtproto").tl.Writer = .{ .output = &storage };
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.user);
    try w.writeInt(u32, 1 << 10);
    try w.writeInt(u32, 0);
    try w.writeInt(i64, 20);
    const body = try w.written();
    try std.testing.expectEqual(@as(i64, 20), (try profile(body, 20, false)).id);
    try std.testing.expectError(error.UnexpectedAccountIdentity, profile(body, 20, true));
    try std.testing.expectError(error.UnexpectedAccountIdentity, profile(body, 21, false));
    for ([_]u32{ 0, (1 << 10) | (1 << 13), (1 << 10) | (1 << 20) }) |flags| {
        std.mem.writeInt(u32, storage[12..16], flags, .little);
        try std.testing.expectError(error.UnexpectedAccountIdentity, profile(body, 20, false));
    }
    w.position = 0;
    try w.writeVectorHeader(0);
    const empty = try w.written();
    try std.testing.expectError(error.UnexpectedAccountIdentity, profile(empty, 20, false));
}

test "username normalization accepts a single handle, never a URL or an empty name" {
    try std.testing.expectEqualStrings("Test_1", (try usernameRequest("@Test_1")).username);
    const too_long = "abcdefghijklmnopqrstuvwxyz1234567";
    for ([_][]const u8{ "", "@", "@@test", "t.me/test", "abc def", too_long }) |bad| {
        try std.testing.expectError(error.InvalidUsername, usernameRequest(bad));
    }
}

test "input peers select the matching side table and reject context-only access hashes" {
    var accounts = [_]full.User{
        .{ .user = .{ .flags = 0, .flags2 = 0, .id = 3, .self = true } },
        .{ .user = .{ .flags = 0, .flags2 = 0, .id = 4, .access_hash = -55 } },
    };
    const channels = [_]full.Chat{.{ .channel = .{
        .flags = 0,
        .flags2 = 0,
        .id = 4,
        .access_hash = 66,
        .title = "test",
        .photo = .{ .chatPhotoEmpty = .{} },
        .date = 1,
    } }};
    const users = try full.Vector(full.User).fromSlice(&accounts, .{});
    const chats = try full.Vector(full.Chat).fromSlice(&channels, .{});
    const target: full.Peer = .{ .peerUser = .{ .user_id = 4 } };
    const channel: full.Peer = .{ .peerChannel = .{ .channel_id = 4 } };
    const user_peer = try inputPeer(target, users, chats);
    const channel_peer = try inputPeer(channel, users, chats);
    const own: full.Peer = .{ .peerUser = .{ .user_id = 3 } };
    try std.testing.expectEqual(@as(i64, -55), user_peer.user.access_hash);
    try std.testing.expectEqual(@as(i64, 66), channel_peer.channel.access_hash);
    try std.testing.expect(try inputPeer(own, users, chats) == .self);
    accounts[1].user.min = true;
    try std.testing.expectError(error.IncompletePeer, inputPeer(target, users, chats));
    accounts[1].user.min = false;
    accounts[1].user.access_hash = null;
    try std.testing.expectError(error.MissingAccessHash, inputPeer(target, users, chats));
    accounts[1].user.id = 5;
    try std.testing.expectError(error.PeerNotFound, inputPeer(target, users, chats));
}
