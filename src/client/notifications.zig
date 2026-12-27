//! Notification overrides for one dialog or forum topic on a user account.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const InputPeer = zmt.api.messages.InputPeer;
const peers = @import("peers.zig");

pub const Target = struct {
    peer: InputPeer,
    /// Omit for the whole dialog. Telegram checks forum support on supergroups
    /// and on bots with threaded mode enabled.
    top_msg_id: ?i32 = null,

    fn toTl(self: Target) !full.InputNotifyPeer {
        try peers.validate(self.peer);
        if (self.top_msg_id) |id| {
            try peers.validateTopic(self.peer, id);
            return .{ .inputNotifyForumTopic = .{
                .peer = self.peer.toTl(),
                .top_msg_id = id,
            } };
        }
        return .{ .inputNotifyPeer = .{ .peer = self.peer.toTl() } };
    }

    pub fn request(self: Target) !full.AccountGetNotifySettings {
        return .{ .peer = try self.toTl() };
    }
};

/// Send the desired overrides together. Null omits a field and false sets it
/// explicitly. An empty object sends zero flags to request inherited defaults.
/// The client never fetches or merges previous settings.
pub const Settings = struct {
    show_previews: ?bool = null,
    silent: ?bool = null,
    /// Absolute Unix time in seconds. Zero explicitly unmutes the dialog or topic.
    mute_until: ?i32 = null,
    sound: ?full.NotificationSound = null,
    stories_muted: ?bool = null,
    stories_hide_sender: ?bool = null,
    stories_sound: ?full.NotificationSound = null,
};

fn validateSound(sound: ?full.NotificationSound) !void {
    switch (sound orelse return) {
        .notificationSoundDefault, .notificationSoundNone => {},
        .notificationSoundRingtone => |tone| {
            if (tone.id <= 0) return error.InvalidNotificationSound;
        },
        .notificationSoundLocal => |local| {
            if (local.data.len == 0) return error.InvalidNotificationSound;
            const limits: zmt.api.ResponseLimits = .{};
            for ([_][]const u8{ local.title, local.data }) |value| {
                if (value.len > limits.max_string_bytes or !std.unicode.utf8ValidateSlice(value) or
                    std.mem.indexOfScalar(u8, value, 0) != null)
                    return error.InvalidNotificationSound;
            }
        },
    }
}

/// Local sound strings must remain valid until request encoding finishes.
pub fn updateRequest(target: Target, settings: Settings) !full.AccountUpdateNotifySettings {
    const peer = try target.toTl();
    if ((settings.mute_until orelse 0) < 0) return error.InvalidMuteUntil;
    try validateSound(settings.sound);
    try validateSound(settings.stories_sound);

    var flags: u32 = 0;
    if (settings.show_previews != null) flags |= 1 << 0;
    if (settings.silent != null) flags |= 1 << 1;
    if (settings.mute_until != null) flags |= 1 << 2;
    if (settings.sound != null) flags |= 1 << 3;
    if (settings.stories_muted != null) flags |= 1 << 6;
    if (settings.stories_hide_sender != null) flags |= 1 << 7;
    if (settings.stories_sound != null) flags |= 1 << 8;
    return .{
        .peer = peer,
        .settings = .{
            .flags = flags,
            .show_previews = settings.show_previews,
            .silent = settings.silent,
            .mute_until = settings.mute_until,
            .sound = settings.sound,
            .stories_muted = settings.stories_muted,
            .stories_hide_sender = settings.stories_hide_sender,
            .stories_sound = settings.stories_sound,
        },
    };
}

/// Preserve each platform's sound. Local sound strings borrow body.
pub fn decode(body: []const u8) !full.PeerNotifySettings {
    const settings = try full.PeerNotifySettings.decode(body, .{});
    if ((settings.mute_until orelse 0) < 0) return error.InvalidMuteUntil;
    try validateSound(settings.ios_sound);
    try validateSound(settings.android_sound);
    try validateSound(settings.other_sound);
    try validateSound(settings.stories_ios_sound);
    try validateSound(settings.stories_android_sound);
    try validateSound(settings.stories_other_sound);
    return settings;
}

const testing = std.testing;
const channel: InputPeer = .{ .channel = .{ .id = 42, .access_hash = -76 } };
const user: InputPeer = .{ .user = .{ .id = 56, .access_hash = 17 } };
const local_sound: full.NotificationSound = .{
    .notificationSoundLocal = .{ .title = "Chime", .data = "chime.aac" },
};
const ringtone: full.NotificationSound = .{ .notificationSoundRingtone = .{ .id = 37 } };
const no_sound: full.NotificationSound = .{ .notificationSoundNone = .{} };
const default_sound: full.NotificationSound = .{ .notificationSoundDefault = .{} };

fn encodeTest(value: anytype, storage: []u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try value.encode(&writer);
    return writer.written();
}

test "notification reads and writes share the exact dialog or forum topic target" {
    var storage: [128]u8 = undefined;
    for ([_]InputPeer{ .self, user, .{ .chat = 17 }, channel }) |peer| {
        const dialog: Target = .{ .peer = peer };
        const body = try encodeTest(try dialog.request(), &storage);
        const get = try full.AccountGetNotifySettings.decode(body, .{});
        try testing.expectEqualDeep(peer.toTl(), get.peer.inputNotifyPeer.peer);
        const update = try updateRequest(dialog, .{});
        try testing.expectEqualDeep(get.peer, update.peer);
        try testing.expectEqualDeep(full.InputPeerNotifySettings{ .flags = 0 }, update.settings);
    }

    for ([_]InputPeer{ channel, user }) |peer| {
        const topic: Target = .{ .peer = peer, .top_msg_id = 1 };
        const get = try topic.request();
        const body = try encodeTest(try updateRequest(topic, .{ .silent = false }), &storage);
        const update = try full.AccountUpdateNotifySettings.decode(body, .{});
        try testing.expectEqualDeep(peer.toTl(), get.peer.inputNotifyForumTopic.peer);
        try testing.expectEqual(1, get.peer.inputNotifyForumTopic.top_msg_id);
        try testing.expectEqualDeep(get.peer, update.peer);
        try testing.expectEqual(2, update.settings.flags);
        try testing.expectEqual(false, update.settings.silent.?);
        try testing.expectEqual(null, update.settings.mute_until);
    }
}

test "notification topic errors never fall back to the whole dialog" {
    for ([_]i32{ 0, -1 }) |id| {
        const target: Target = .{ .peer = channel, .top_msg_id = id };
        try testing.expectError(error.InvalidMessageId, target.request());
        try testing.expectError(error.InvalidMessageId, updateRequest(target, .{}));
    }
    for ([_]Target{
        .{ .peer = .{ .chat = 0 } },
        .{ .peer = .self, .top_msg_id = 2 },
        .{ .peer = .{ .chat = 1 }, .top_msg_id = 2 },
    }) |target| {
        try testing.expectError(error.InvalidPeer, target.request());
        try testing.expectError(error.InvalidPeer, updateRequest(target, .{}));
    }
}

test "notification overrides preserve explicit false, zero and independent sounds" {
    var storage: [256]u8 = undefined;
    const target: Target = .{ .peer = user };
    const request = try updateRequest(target, .{
        .show_previews = false,
        .silent = true,
        .mute_until = 0,
        .sound = local_sound,
        .stories_muted = false,
        .stories_hide_sender = true,
        .stories_sound = ringtone,
    });
    const body = try encodeTest(request, &storage);
    const update = try full.AccountUpdateNotifySettings.decode(body, .{});
    try testing.expectEqualDeep(full.InputPeerNotifySettings{
        .flags = 0x1cf,
        .show_previews = false,
        .silent = true,
        .mute_until = 0,
        .sound = local_sound,
        .stories_muted = false,
        .stories_hide_sender = true,
        .stories_sound = ringtone,
    }, update.settings);

    const muted = try updateRequest(target, .{
        .mute_until = std.math.maxInt(i32),
        .sound = no_sound,
        .stories_sound = default_sound,
    });
    const muted_body = try encodeTest(muted, &storage);
    const decoded = try full.AccountUpdateNotifySettings.decode(muted_body, .{});
    try testing.expectEqual(0x10c, decoded.settings.flags);
    try testing.expectEqualDeep(muted.settings, decoded.settings);
}

test "notification settings keep every platform sound and require exactly one result" {
    var storage: [256]u8 = undefined;
    const settings: full.PeerNotifySettings = .{
        .flags = 0x7ff,
        .show_previews = false,
        .silent = true,
        .mute_until = 0,
        .ios_sound = local_sound,
        .android_sound = no_sound,
        .other_sound = ringtone,
        .stories_muted = true,
        .stories_hide_sender = false,
        .stories_ios_sound = default_sound,
        .stories_android_sound = ringtone,
        .stories_other_sound = local_sound,
    };
    const body = try encodeTest(settings, &storage);
    try testing.expectEqualDeep(settings, try decode(body));
    try testing.expectError(error.EndOfInput, decode(body[0 .. body.len - 1]));
    try testing.expectError(error.TrailingData, decode(storage[0 .. body.len + 1]));
    try testing.expectError(error.UnexpectedConstructor, decode("\x00\x00\x00\x00"));
}

test "notification settings reject negative times and invalid sound identifiers" {
    const target: Target = .{ .peer = user };
    var storage: [128]u8 = undefined;
    const invalid_time: full.PeerNotifySettings = .{ .flags = 4, .mute_until = -1 };
    try testing.expectError(error.InvalidMuteUntil, decode(try encodeTest(invalid_time, &storage)));
    try testing.expectError(error.InvalidMuteUntil, updateRequest(target, .{ .mute_until = -1 }));

    for ([_]full.NotificationSound{
        .{ .notificationSoundRingtone = .{ .id = 0 } },
        .{ .notificationSoundRingtone = .{ .id = -1 } },
        .{ .notificationSoundLocal = .{ .title = "Tone", .data = "" } },
        .{ .notificationSoundLocal = .{ .title = "\xff", .data = "tone" } },
        .{ .notificationSoundLocal = .{ .title = "Tone", .data = "t\x00ne" } },
    }) |sound| {
        try testing.expectError(error.InvalidNotificationSound, updateRequest(target, .{
            .sound = sound,
        }));
        try testing.expectError(error.InvalidNotificationSound, updateRequest(target, .{
            .stories_sound = sound,
        }));
        const result: full.PeerNotifySettings = .{ .flags = 1 << 10, .stories_other_sound = sound };
        const body = try encodeTest(result, &storage);
        try testing.expectError(error.InvalidNotificationSound, decode(body));
    }
}
