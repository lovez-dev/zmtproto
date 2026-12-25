//! High-level administrator rights and member restriction requests for Layer 238.
const std = @import("std");
const zmtproto = @import("zmtproto");
const api = zmtproto.api;
const full = api.full;
const InputPeer = api.messages.InputPeer;
const peers = @import("peers.zig");

const min_temporary_seconds: i64 = 60;
const max_temporary_seconds: i64 = 365 * 24 * 60 * 60;
const max_rank_bytes: usize = 16;

pub const Duration = union(enum) {
    forever,
    until: i32,
};

pub const Grant = struct {
    change_info: bool = false,
    post_messages: bool = false,
    edit_messages: bool = false,
    delete_messages: bool = false,
    ban_users: bool = false,
    invite_users: bool = false,
    pin_messages: bool = false,
    add_admins: bool = false,
    anonymous: bool = false,
    manage_call: bool = false,
    other: bool = false,
    manage_topics: bool = false,
    post_stories: bool = false,
    edit_stories: bool = false,
    delete_stories: bool = false,
    manage_direct_messages: bool = false,
    manage_ranks: bool = false,
    manage_linked_peers: bool = false,
    manage_welcome_messages: bool = false,

    fn flags(self: Grant) u32 {
        var value: u32 = 0;
        if (self.change_info) value |= @as(u32, 1) << 0;
        if (self.post_messages) value |= @as(u32, 1) << 1;
        if (self.edit_messages) value |= @as(u32, 1) << 2;
        if (self.delete_messages) value |= @as(u32, 1) << 3;
        if (self.ban_users) value |= @as(u32, 1) << 4;
        if (self.invite_users) value |= @as(u32, 1) << 5;
        if (self.pin_messages) value |= @as(u32, 1) << 7;
        if (self.add_admins) value |= @as(u32, 1) << 9;
        if (self.anonymous) value |= @as(u32, 1) << 10;
        if (self.manage_call) value |= @as(u32, 1) << 11;
        if (self.other) value |= @as(u32, 1) << 12;
        if (self.manage_topics) value |= @as(u32, 1) << 13;
        if (self.post_stories) value |= @as(u32, 1) << 14;
        if (self.edit_stories) value |= @as(u32, 1) << 15;
        if (self.delete_stories) value |= @as(u32, 1) << 16;
        if (self.manage_direct_messages) value |= @as(u32, 1) << 17;
        if (self.manage_ranks) value |= @as(u32, 1) << 18;
        if (self.manage_linked_peers) value |= @as(u32, 1) << 19;
        if (self.manage_welcome_messages) value |= @as(u32, 1) << 20;
        return value;
    }

    fn toTl(self: Grant) full.ChatAdminRights {
        var rights: full.ChatAdminRights = .{ .flags = self.flags() };
        inline for (@typeInfo(Grant).@"struct".field_names) |name| {
            @field(rights, name) = @field(self, name);
        }
        return rights;
    }
};

pub const Rights = union(enum) {
    remove,
    grant: Grant,
};

pub const Admin = struct {
    channel: InputPeer,
    user: InputPeer,
    rights: Rights,
    rank: ?[]const u8 = null,

    /// Builds an explicit channels.editAdmin request. The target must be another user,
    /// and rank is borrowed until the request has been encoded.
    pub fn request(self: Admin, own_id: i64) !full.ChannelsEditAdmin {
        if (own_id <= 0) return error.InvalidOwnId;

        const user = peers.inputUser(self.user) catch return error.InvalidTarget;
        if (user.inputUser.user_id == own_id) return error.CannotManageSelf;

        const channel = try peers.inputChannel(self.channel);
        const admin_rights = switch (self.rights) {
            .remove => blk: {
                if (self.rank != null) return error.RankRequiresGrant;
                break :blk full.ChatAdminRights{
                    .flags = 0,
                };
            },
            .grant => |grant| blk: {
                const rights = grant.toTl();
                if (rights.flags == 0) return error.EmptyGrant;
                break :blk rights;
            },
        };

        try validateRank(self.rank);
        return .{
            .flags = if (self.rank != null) 1 else 0,
            .channel = channel,
            .user_id = user,
            .admin_rights = admin_rights,
            .rank = self.rank,
        };
    }
};

pub const Restriction = struct {
    channel: InputPeer,
    user: InputPeer,
    action: union(enum) {
        clear,
        mute: Duration,
        ban: Duration,
    },

    /// Builds channels.editBanned. Mute blocks sending while preserving view access;
    /// ban also blocks viewing. Temporary dates are absolute Unix timestamps.
    pub fn request(self: Restriction, own_id: i64, now: i64) !full.ChannelsEditBanned {
        if (own_id <= 0) return error.InvalidOwnId;
        if (now <= 0) return error.InvalidNow;

        const user = peers.inputUser(self.user) catch return error.InvalidTarget;
        if (user.inputUser.user_id == own_id) return error.CannotRestrictSelf;

        const channel = try peers.inputChannel(self.channel);
        const banned_rights = switch (self.action) {
            .clear => full.ChatBannedRights{
                .flags = 0,
                .until_date = 0,
            },
            .mute => |duration| full.ChatBannedRights{
                .flags = @as(u32, 1) << 1,
                .send_messages = true,
                .until_date = try untilDate(duration, now),
            },
            .ban => |duration| full.ChatBannedRights{
                .flags = (@as(u32, 1) << 0) | (@as(u32, 1) << 1),
                .view_messages = true,
                .send_messages = true,
                .until_date = try untilDate(duration, now),
            },
        };

        return .{
            .channel = channel,
            .participant = self.user.toTl(),
            .banned_rights = banned_rights,
        };
    }
};

fn validateRank(rank: ?[]const u8) !void {
    const value = rank orelse return;
    if (value.len == 0 or value.len > max_rank_bytes) return error.InvalidRank;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
}

fn untilDate(duration: Duration, now: i64) !i32 {
    return switch (duration) {
        .forever => 0,
        .until => |until| if (until <= 0) error.InvalidUntilDate else blk: {
            const delta = @as(i64, until) - now;
            if (delta < min_temporary_seconds or delta > max_temporary_seconds)
                break :blk error.InvalidDuration;
            break :blk until;
        },
    };
}

test "each named grant sets a single wire bit and matches the layer schema" {
    var used: u32 = 0;
    inline for (@typeInfo(Grant).@"struct".field_names) |name| {
        var grant: Grant = .{};
        @field(grant, name) = true;
        const rights = grant.toTl();
        try std.testing.expect(@popCount(rights.flags) == 1 and used & rights.flags == 0);
        used |= rights.flags;
        var storage: [8]u8 = undefined;
        var writer: zmtproto.tl.Writer = .{ .output = &storage };
        try rights.encode(&writer);
        const decoded = try full.ChatAdminRights.decode(try writer.written(), .{});
        try std.testing.expect(@field(decoded, name));
    }
}

test "admin grants are explicit and preserve user and channel access hashes" {
    const request = try (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 7, .access_hash = -70 } },
        .rights = .{ .grant = .{ .delete_messages = true, .manage_topics = true } },
        .rank = "moderator",
    }).request(1);

    try std.testing.expectEqual(@as(u32, (1 << 3) | (1 << 13)), request.admin_rights.flags);
    try std.testing.expect(request.admin_rights.delete_messages);
    try std.testing.expect(request.admin_rights.manage_topics);
    try std.testing.expectEqual(@as(i64, -90), request.channel.inputChannel.access_hash);
    try std.testing.expectEqual(@as(i64, -70), request.user_id.inputUser.access_hash);
    try std.testing.expectEqualStrings("moderator", request.rank.?);
    try std.testing.expectEqual(@as(u32, 1), request.flags);
}

test "admin removal and invalid targets cannot silently grant or target self" {
    const removed = try (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 7, .access_hash = -70 } },
        .rights = .remove,
    }).request(1);
    try std.testing.expectEqual(@as(u32, 0), removed.admin_rights.flags);

    try std.testing.expectError(error.EmptyGrant, (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 7, .access_hash = -70 } },
        .rights = .{ .grant = .{} },
    }).request(1));
    try std.testing.expectError(error.CannotManageSelf, (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 1, .access_hash = -70 } },
        .rights = .{ .grant = .{ .delete_messages = true } },
    }).request(1));
    try std.testing.expectError(error.InvalidTarget, (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .channel = .{ .id = 7, .access_hash = -70 } },
        .rights = .{ .grant = .{ .delete_messages = true } },
    }).request(1));
    try std.testing.expectError(error.RankRequiresGrant, (Admin{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 7, .access_hash = -70 } },
        .rights = .remove,
        .rank = "old",
    }).request(1));
}

test "restriction actions distinguish clear mute and ban" {
    const channel: InputPeer = .{ .channel = .{ .id = 9, .access_hash = -90 } };
    const user: InputPeer = .{ .user = .{ .id = 7, .access_hash = -70 } };

    const clear = try (Restriction{
        .channel = channel,
        .user = user,
        .action = .clear,
    }).request(1, 1_700_000_000);
    try std.testing.expectEqual(@as(u32, 0), clear.banned_rights.flags);
    try std.testing.expectEqual(@as(i32, 0), clear.banned_rights.until_date);

    const mute = try (Restriction{
        .channel = channel,
        .user = user,
        .action = .{ .mute = .{ .until = 1_700_000_120 } },
    }).request(1, 1_700_000_000);
    try std.testing.expect(!mute.banned_rights.view_messages);
    try std.testing.expect(mute.banned_rights.send_messages);
    try std.testing.expectEqual(@as(i32, 1_700_000_120), mute.banned_rights.until_date);

    const ban = try (Restriction{
        .channel = channel,
        .user = user,
        .action = .{ .ban = .forever },
    }).request(1, 1_700_000_000);
    try std.testing.expect(ban.banned_rights.view_messages);
    try std.testing.expect(ban.banned_rights.send_messages);
    try std.testing.expectEqual(@as(i32, 0), ban.banned_rights.until_date);
}

test "temporary restrictions use safe bounds around Telegram's automatic forever range" {
    const base: Restriction = .{
        .channel = .{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = .{ .user = .{ .id = 7, .access_hash = -70 } },
        .action = .{ .mute = .{ .until = 1_700_000_000 + 60 } },
    };
    _ = try base.request(1, 1_700_000_000);

    try std.testing.expectError(error.InvalidDuration, (Restriction{
        .channel = base.channel,
        .user = base.user,
        .action = .{ .mute = .{ .until = 1_700_000_059 } },
    }).request(1, 1_700_000_000));
    try std.testing.expectError(error.InvalidDuration, (Restriction{
        .channel = base.channel,
        .user = base.user,
        .action = .{ .mute = .{ .until = 1_700_000_000 + 365 * 24 * 60 * 60 + 1 } },
    }).request(1, 1_700_000_000));
}

test "rank and restriction identities are bounded and typed" {
    const common = .{
        .channel = InputPeer{ .channel = .{ .id = 9, .access_hash = -90 } },
        .user = InputPeer{ .user = .{ .id = 7, .access_hash = -70 } },
        .rights = Rights{ .grant = .{ .delete_messages = true } },
    };
    try std.testing.expectError(error.InvalidRank, (Admin{
        .channel = common.channel,
        .user = common.user,
        .rights = common.rights,
        .rank = "",
    }).request(1));
    try std.testing.expectError(error.InvalidRank, (Admin{
        .channel = common.channel,
        .user = common.user,
        .rights = common.rights,
        .rank = "12345678901234567",
    }).request(1));
    try std.testing.expectError(error.InvalidTarget, (Restriction{
        .channel = common.channel,
        .user = common.channel,
        .action = .clear,
    }).request(1, 1_700_000_000));
    try std.testing.expectError(error.CannotRestrictSelf, (Restriction{
        .channel = common.channel,
        .user = .{ .user = .{ .id = 1, .access_hash = -70 } },
        .action = .clear,
    }).request(1, 1_700_000_000));
}
