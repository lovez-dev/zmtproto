//! Read-only account checks. Keep only value-owned peer references between RPCs.
const std = @import("std");
const api = @import("zmtproto").api;
const sdk = @import("zmtproto_mox");
const Peer = api.messages.InputPeer;
const Kind = enum { basic, supergroup, broadcast };
const Targets = std.EnumArray(Kind, ?Peer);

fn consider(targets: *Targets, peer: api.full.Peer, chat: api.full.Chat) void {
    switch (chat) {
        .chat => |g| {
            if (peer != .peerChat or peer.peerChat.chat_id != g.id or g.id <= 0 or
                g.deactivated or g.left or g.migrated_to != null) return;
            if (targets.get(.basic) == null) targets.set(.basic, .{ .chat = g.id });
        },
        .channel => |c| {
            if (peer != .peerChannel or peer.peerChannel.channel_id != c.id or c.id <= 0 or
                c.min or c.left or c.monoforum or c.megagroup == c.broadcast) return;
            const hash = c.access_hash orelse return;
            const kind: Kind = if (c.broadcast) .broadcast else .supergroup;
            if (hash == 0 or targets.get(kind) != null) return;
            targets.set(kind, .{ .channel = .{ .id = c.id, .access_hash = hash } });
        },
        else => {},
    }
}

fn select(page: sdk.dialogs.Page) !Targets {
    var targets = Targets.initFill(null);
    var dialogs = page.dialogs.iterator();
    while (try dialogs.next()) |item| {
        if (item != .dialog or item.dialog.peer == .peerUser) continue;
        // The side table can also contain entities mentioned by messages.
        var chats = page.chats.iterator();
        while (try chats.next()) |chat| consider(&targets, item.dialog.peer, chat);
    }
    return targets;
}

pub fn run(session: *sdk.Session) !void {
    const output = try std.heap.page_allocator.alloc(u8, 16 * 1024 * 1024);
    defer std.heap.page_allocator.free(output);
    defer std.crypto.secureZero(u8, output);
    const until = session.now() +| 45 * std.time.ns_per_s;
    _ = try session.getContacts(output, until);
    std.debug.print("Contacts decoded.\n", .{});
    const targets = try select(try session.getDialogs(.{ .limit = 20 }, output, until));
    std.debug.print("Dialog page decoded.\n", .{});
    for (std.enums.values(Kind)) |kind| {
        const label = @tagName(kind);
        const peer = targets.get(kind) orelse {
            std.debug.print("{s}: skipped (no eligible dialog).\n", .{label});
            continue;
        };
        const info = try session.getChatInfo(peer, output, until);
        std.debug.print("{s}: metadata verified.\n", .{label});
        if (kind == .basic) continue;
        const visible = info.full_chat.channelFull.can_view_participants and
            !info.full_chat.channelFull.participants_hidden;
        _ = try session.getMember(peer, .self, output, until);
        std.debug.print("{s}: self participant verified.\n", .{label});
        if (kind != .supergroup) continue;
        if (!visible) {
            std.debug.print("Member page skipped (not visible).\n", .{});
            continue;
        }
        _ = try session.getMembers(.{ .channel = peer, .limit = 1 }, output, until);
        std.debug.print("Member page decoded.\n", .{});
    }
}

const sample: api.full.Chat = .{ .channel = .{
    .flags = 0,
    .flags2 = 0,
    .id = 11,
    .access_hash = 12,
    .title = "sample",
    .megagroup = true,
    .photo = .{ .chatPhotoEmpty = .{} },
    .date = 1,
} };

test "directory checks require a matching, joined, reusable dialog peer" {
    var targets = Targets.initFill(null);
    const peer: api.full.Peer = .{ .peerChannel = .{ .channel_id = 11 } };
    consider(&targets, .{ .peerChat = .{ .chat_id = 11 } }, sample);
    consider(&targets, .{ .peerChannel = .{ .channel_id = 13 } }, sample);
    var chat = sample;
    chat.channel.left = true;
    consider(&targets, peer, chat);
    chat.channel.left = false;
    chat.channel.min = true;
    consider(&targets, peer, chat);
    chat.channel.min = false;
    chat.channel.access_hash = null;
    consider(&targets, peer, chat);
    try std.testing.expect(targets.get(.supergroup) == null);
    consider(&targets, peer, sample);
    try std.testing.expectEqual(12, targets.get(.supergroup).?.channel.access_hash);
    try std.testing.expect(targets.get(.broadcast) == null);
}

test "directory keeps one independent sample of each chat kind" {
    var targets = Targets.initFill(null);
    var chat = sample;
    for (11..14) |id| {
        chat.channel.id = @intCast(id);
        chat.channel.megagroup = id != 13;
        chat.channel.broadcast = id == 13;
        consider(&targets, .{ .peerChannel = .{ .channel_id = @intCast(id) } }, chat);
    }
    var basic: api.full.Chat = .{ .chat = .{
        .id = 11,
        .title = "group",
        .version = 1,
        .flags = 0,
        .date = 1,
        .participants_count = 1,
        .photo = .{ .chatPhotoEmpty = .{} },
        .deactivated = true,
    } };
    const peer: api.full.Peer = .{ .peerChat = .{ .chat_id = 11 } };
    consider(&targets, peer, basic);
    try std.testing.expect(targets.get(.basic) == null);
    basic.chat.deactivated = false;
    consider(&targets, peer, basic);
    try std.testing.expectEqual(11, targets.get(.basic).?.chat);
    try std.testing.expectEqual(11, targets.get(.supergroup).?.channel.id);
    try std.testing.expectEqual(13, targets.get(.broadcast).?.channel.id);
}
