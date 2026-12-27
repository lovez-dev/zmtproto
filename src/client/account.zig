//! User-only account management. Decoded slices and vectors borrow the response.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const peers = @import("peers.zig");

/// Omit a field to leave it unchanged. Empty last names and bios clear them.
pub const ProfileUpdate = struct {
    first_name: ?[]const u8 = null,
    last_name: ?[]const u8 = null,
    about: ?[]const u8 = null,

    pub fn request(self: ProfileUpdate) !full.AccountUpdateProfile {
        var flags: u32 = 0;
        if (self.first_name) |value| {
            if (std.mem.trim(u8, value, " \t\r\n").len == 0) return error.InvalidProfile;
            try validateText(value, 64);
            flags |= 1;
        }
        if (self.last_name) |value| {
            try validateText(value, 64);
            flags |= 2;
        }
        if (self.about) |value| {
            try validateText(value, 140);
            flags |= 4;
        }
        if (flags == 0) return error.InvalidProfile;
        return .{
            .flags = flags,
            .first_name = self.first_name,
            .last_name = self.last_name,
            .about = self.about,
        };
    }
};

fn validateText(value: []const u8, max: usize) !void {
    if (value.len > max * 4 or std.mem.indexOfScalar(u8, value, 0) != null)
        return error.InvalidProfile;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
    if (try std.unicode.utf8CountCodepoints(value) > max) return error.InvalidProfile;
}

pub fn decodeProfile(body: []const u8, own_id: i64) !peers.Profile {
    const result = try full.User.decode(body, .{});
    if (result != .user or own_id <= 0) return error.UnexpectedAccountIdentity;
    const user = result.user;
    if (!user.self or user.id != own_id or user.bot or user.min or user.deleted)
        return error.UnexpectedAccountIdentity;
    return user;
}

pub fn checkRequest(name: []const u8) !full.AccountCheckUsername {
    const value = (try peers.usernameRequest(name)).username;
    if (value.len < 5 or !std.ascii.isAlphabetic(value[0]) or value[value.len - 1] == '_')
        return error.InvalidUsername;
    return .{ .username = value };
}

/// Only the literal empty string removes the current basic username.
pub fn usernameRequest(name: []const u8) !full.AccountUpdateUsername {
    return .{ .username = if (name.len == 0) "" else (try checkRequest(name)).username };
}

/// The file must already be uploaded for this account.
pub fn uploadRequest(file: full.InputFile) !full.PhotosUploadProfilePhoto {
    switch (file) {
        inline .inputFile, .inputFileBig => |item| {
            if (item.id == 0 or item.parts <= 0 or item.parts > zmt.api.upload.max_parts or
                item.name.len == 0 or item.name.len > 255 or
                !std.unicode.utf8ValidateSlice(item.name) or
                std.mem.indexOfScalar(u8, item.name, 0) != null)
                return error.InvalidProfileFile;
        },
        .inputFileStoryDocument => return error.InvalidProfileFile,
    }
    if (file == .inputFile) {
        const md5 = file.inputFile.md5_checksum;
        if (md5.len != 0 and md5.len != 32) return error.InvalidProfileFile;
        for (md5) |digit| if (!std.ascii.isHex(digit)) return error.InvalidProfileFile;
    }
    return .{ .flags = 1, .file = file };
}

pub fn photoRequest(photo: full.InputPhoto) !full.PhotosUpdateProfilePhoto {
    if (photo != .inputPhoto or photo.inputPhoto.id == 0 or
        photo.inputPhoto.access_hash == 0 or photo.inputPhoto.file_reference.len == 0)
        return error.InvalidProfilePhoto;
    return .{ .flags = 0, .id = photo };
}

pub fn decodePhoto(body: []const u8) !full.PhotosPhoto {
    const result = try full.PhotosPhoto.decode(body, .{ .max_blob_bytes = 1024 * 1024 });
    if (result.photo != .photo or result.photo.photo.id == 0)
        return error.InvalidProfilePhoto;
    return result;
}

/// Reject repeated or contradictory exceptions without changing their order.
const Exceptions = struct {
    ids: [1024]i64 = undefined,
    count: usize = 0,

    fn add(self: *Exceptions, id: i64) !void {
        if (id <= 0 or self.count == self.ids.len) return error.InvalidPrivacyRules;
        self.ids[self.count] = id;
        self.count += 1;
    }

    fn validate(self: *Exceptions) !void {
        const ids = self.ids[0..self.count];
        std.mem.sortUnstable(i64, ids, {}, std.sort.asc(i64));
        for (ids, 0..) |id, i| {
            if (i != 0 and ids[i - 1] == id) return error.InvalidPrivacyRules;
        }
    }
};

/// A complete ordered replacement. Explicit allow-all and deny-all rules must
/// come last. The returned query borrows the rule slice and nested vectors.
pub fn privacyRequest(
    key: full.InputPrivacyKey,
    rules: []const full.InputPrivacyRule,
    own_id: i64,
) !full.AccountSetPrivacy {
    if (own_id <= 0 or rules.len == 0 or rules.len > 12) return error.InvalidPrivacyRules;
    var users: Exceptions = .{};
    var chats: Exceptions = .{};
    for (rules, 0..) |rule, i| {
        for (rules[0..i]) |previous| {
            if (@backingInt(previous) == @backingInt(rule)) return error.InvalidPrivacyRules;
        }
        switch (rule) {
            .inputPrivacyValueAllowAll, .inputPrivacyValueDisallowAll => {
                if (i + 1 != rules.len) return error.InvalidPrivacyRules;
            },
            inline .inputPrivacyValueAllowUsers, .inputPrivacyValueDisallowUsers => |value| {
                if (value.users.count == 0) return error.InvalidPrivacyRules;
                var it = value.users.iterator();
                while (try it.next()) |user| {
                    if (user != .inputUser or user.inputUser.user_id == own_id or
                        user.inputUser.access_hash == 0) return error.InvalidPrivacyRules;
                    try users.add(user.inputUser.user_id);
                }
            },
            inline .inputPrivacyValueAllowChatParticipants,
            .inputPrivacyValueDisallowChatParticipants,
            => |value| {
                if (value.chats.count == 0) return error.InvalidPrivacyRules;
                var it = value.chats.iterator();
                while (try it.next()) |chat| try chats.add(chat);
            },
            else => {},
        }
    }
    try users.validate();
    try chats.validate();
    return .{ .key = key, .rules = try full.Vector(full.InputPrivacyRule).fromSlice(rules, .{}) };
}

pub fn decodePrivacy(body: []const u8) !full.AccountPrivacyRules {
    return full.AccountPrivacyRules.decode(body, .{});
}

/// Device details may contain IP addresses and location data.
pub fn decodeDevices(body: []const u8) !full.AccountAuthorizations {
    const devices = try full.AccountAuthorizations.decode(body, .{});
    var it = devices.authorizations.iterator();
    var current = false;
    while (try it.next()) |device| {
        if (device.current) {
            if (current) return error.InvalidDevice;
            current = true;
        } else if (device.hash == 0) return error.InvalidDevice;
    }
    return devices;
}

/// Zero denotes the current authorization. Never fall back to a bulk reset.
pub fn revokeRequest(hash: i64) !full.AccountResetAuthorization {
    if (hash == 0) return error.InvalidDevice;
    return .{ .hash = hash };
}

test "profile flags distinguish omission from clearing and validate UTF-8" {
    const update = try (ProfileUpdate{ .last_name = "", .about = "hello" }).request();
    try std.testing.expectEqual(6, update.flags);
    try std.testing.expect(update.first_name == null);
    try std.testing.expectError(error.InvalidProfile, (ProfileUpdate{}).request());
    try std.testing.expectError(error.InvalidProfile, (ProfileUpdate{ .first_name = " " }).request());
    try std.testing.expectError(error.InvalidUtf8, (ProfileUpdate{ .about = "\xff" }).request());
    const long: [141]u8 = @splat('x');
    try std.testing.expectError(error.InvalidProfile, (ProfileUpdate{ .about = &long }).request());
    var bytes: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try (full.User{ .user = .{ .flags = 1024, .flags2 = 0, .id = 7, .self = true } }).encode(&writer);
    const body = bytes[0..writer.position];
    try std.testing.expectEqual(7, (try decodeProfile(body, 7)).id);
    try std.testing.expectError(error.UnexpectedAccountIdentity, decodeProfile(body, 8));
}

test "basic usernames support explicit removal without accepting malformed handles" {
    try std.testing.expectEqualStrings("ada_test", (try checkRequest("@ada_test")).username);
    try std.testing.expectEqualStrings("", (try usernameRequest("")).username);
    const long: [33]u8 = @splat('a');
    for ([_][]const u8{ "@", "abc", "_test", "12345", "test_", "test!", &long }) |name| {
        try std.testing.expectError(error.InvalidUsername, usernameRequest(name));
    }
    try std.testing.expectError(error.InvalidUsername, checkRequest(""));
}

test "profile photos require a completed upload or a reusable photo reference" {
    var file: full.InputFile = .{ .inputFile = .{
        .id = 1,
        .parts = 1,
        .name = "avatar.jpg",
        .md5_checksum = "",
    } };
    try std.testing.expectEqual(1, (try uploadRequest(file)).flags);
    file.inputFile.parts = 0;
    try std.testing.expectError(error.InvalidProfileFile, uploadRequest(file));
    try std.testing.expectError(error.InvalidProfilePhoto, photoRequest(.{ .inputPhotoEmpty = .{} }));
    const photo: full.InputPhoto = .{ .inputPhoto = .{
        .id = 21,
        .access_hash = -42,
        .file_reference = "ref",
    } };
    try std.testing.expectEqualDeep(photo, (try photoRequest(photo)).id);
}

test "privacy replacement preserves order and rejects ambiguous exceptions" {
    const key: full.InputPrivacyKey = .{ .inputPrivacyKeyAbout = .{} };
    const deny: full.InputPrivacyRule = .{ .inputPrivacyValueDisallowAll = .{} };
    const users = try full.Vector(full.InputUser).fromSlice(&.{.{ .inputUser = .{
        .user_id = 10,
        .access_hash = -99,
    } }}, .{});
    const allow: full.InputPrivacyRule = .{ .inputPrivacyValueAllowUsers = .{ .users = users } };
    const block: full.InputPrivacyRule = .{ .inputPrivacyValueDisallowUsers = .{ .users = users } };
    const invalid = error.InvalidPrivacyRules;
    try std.testing.expectError(invalid, privacyRequest(key, &.{}, 9));
    try std.testing.expectError(invalid, privacyRequest(key, &.{ deny, allow }, 9));
    try std.testing.expectError(invalid, privacyRequest(key, &.{ allow, allow }, 9));
    try std.testing.expectError(invalid, privacyRequest(key, &.{ allow, block }, 9));
    try std.testing.expectError(invalid, privacyRequest(key, &.{ allow, deny }, 10));
    const rules = [_]full.InputPrivacyRule{ allow, deny };
    const request = try privacyRequest(key, &rules, 9);
    var it = request.rules.iterator();
    try std.testing.expectEqualDeep(allow, (try it.next()).?);
    try std.testing.expectEqualDeep(deny, (try it.next()).?);
}

test "device revocation accepts a signed device hash but never zero" {
    try std.testing.expectError(error.InvalidDevice, revokeRequest(0));
    try std.testing.expectEqual(-9, (try revokeRequest(-9)).hash);
}
