//! Account calls are exercised only on the synthetic user connection.
const testing = @import("std").testing;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const Writer = zmt.tl.Writer;

const file: full.InputFile = .{ .inputFile = .{
    .id = 12,
    .parts = 1,
    .name = "avatar.jpg",
    .md5_checksum = "",
} };
const photo: full.InputPhoto = .{ .inputPhoto = .{
    .id = 21,
    .access_hash = -123,
    .file_reference = "\x00\xff",
} };
const key: full.InputPrivacyKey = .{ .inputPrivacyKeyAbout = .{} };
const rules = [_]full.InputPrivacyRule{
    .{ .inputPrivacyValueAllowContacts = .{} },
    .{ .inputPrivacyValueDisallowAll = .{} },
};

const avatar = "\xff\xd8\xff\xd9";
const Step = enum {
    profile,
    check,
    username,
    upload,
    part,
    apply_avatar,
    set,
    privacy,
    replace,
    devices,
    revoke,
};

pub fn count(bot: bool) usize {
    return if (bot) 0 else @typeInfo(Step).@"enum".field_names.len;
}

fn writeProfile(writer: *Writer, name: ?[]const u8) !void {
    try (full.User{ .user = .{
        .flags = (1 << 10) | (1 << 1) | @as(u32, if (name != null) 1 << 3 else 0),
        .flags2 = 0,
        .id = 200,
        .self = true,
        .first_name = "Ada",
        .username = name,
    } }).encode(writer);
}

fn writePhoto(writer: *Writer, id: i64) !void {
    try (full.PhotosPhoto{
        .photo = .{ .photo = .{
            .flags = 0,
            .id = id,
            .access_hash = -123,
            .file_reference = "\x00\xff",
            .date = 1234,
            .sizes = try full.Vector(full.PhotoSize).fromSlice(&.{}, .{}),
            .dc_id = 2,
        } },
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    }).encode(writer);
}

fn writePrivacy(writer: *Writer, values: []const full.PrivacyRule) !void {
    try (full.AccountPrivacyRules{
        .rules = try full.Vector(full.PrivacyRule).fromSlice(values, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
    }).encode(writer);
}

fn device(current: bool, hash: i64) full.Authorization {
    return .{
        .flags = @intFromBool(current),
        .current = current,
        .hash = hash,
        .device_model = "Test",
        .platform = "Test",
        .system_version = "1",
        .api_id = 10,
        .app_name = "Test",
        .app_version = "1",
        .date_created = 10,
        .date_active = 11,
        .ip = "127.0.0.1",
        .country = "",
        .region = "",
    };
}

pub fn answer(index: usize, body: []const u8, writer: *Writer, bot: bool) !void {
    try testing.expect(index < count(bot));
    const step: Step = @fromBackingInt(@intCast(index));
    switch (step) {
        .profile => {
            const query = try full.AccountUpdateProfile.decode(body, .{});
            try testing.expectEqual(5, query.flags);
            try testing.expectEqualStrings("Ada", query.first_name.?);
            try testing.expect(query.last_name == null);
            try testing.expectEqualStrings("", query.about.?);
            try writeProfile(writer, null);
        },
        .check => {
            const query = try full.AccountCheckUsername.decode(body, .{});
            try testing.expectEqualStrings("ada_test", query.username);
            try writer.writeInt(u32, 0x997275b5);
        },
        .username => {
            const query = try full.AccountUpdateUsername.decode(body, .{});
            try testing.expectEqualStrings("ada_test", query.username);
            try writeProfile(writer, query.username);
        },
        .upload => {
            const query = try full.PhotosUploadProfilePhoto.decode(body, .{});
            try testing.expectEqual(1, query.flags);
            try testing.expectEqualDeep(file, query.file.?);
            try writePhoto(writer, 22);
        },
        .part => {
            const request = try full.UploadSaveFilePart.decode(body, .{});
            try testing.expect(request.file_id != 0 and request.file_part == 0);
            try testing.expectEqualSlices(u8, avatar, request.bytes);
            try writer.writeInt(u32, 0x997275b5);
        },
        .apply_avatar => {
            const request = try full.PhotosUploadProfilePhoto.decode(body, .{});
            const input = request.file.?.inputFile;
            try testing.expect(request.flags == 1 and input.id != 0 and input.parts == 1);
            try testing.expectEqualStrings("avatar.jpg", input.name);
            try testing.expectEqual(32, input.md5_checksum.len);
            try writePhoto(writer, 23);
        },
        .set => {
            const query = try full.PhotosUpdateProfilePhoto.decode(body, .{});
            try testing.expectEqual(0, query.flags);
            try testing.expectEqualDeep(photo, query.id);
            try writePhoto(writer, 21);
        },
        .privacy => {
            const query = try full.AccountGetPrivacy.decode(body, .{});
            try testing.expectEqualDeep(key, query.key);
            try writePrivacy(writer, &.{.{ .privacyValueAllowAll = .{} }});
        },
        .replace => {
            const query = try full.AccountSetPrivacy.decode(body, .{});
            try testing.expectEqualDeep(key, query.key);
            var it = query.rules.iterator();
            for (rules) |rule| try testing.expectEqualDeep(rule, (try it.next()).?);
            try testing.expect(try it.next() == null);
            try writePrivacy(writer, &.{
                .{ .privacyValueAllowContacts = .{} },
                .{ .privacyValueDisallowAll = .{} },
            });
        },
        .devices => {
            _ = try full.AccountGetAuthorizations.decode(body, .{});
            const devices = [_]full.Authorization{ device(true, 0), device(false, -42) };
            try (full.AccountAuthorizations{
                .authorization_ttl_days = 90,
                .authorizations = try full.Vector(full.Authorization).fromSlice(&devices, .{}),
            }).encode(writer);
        },
        .revoke => {
            const query = try full.AccountResetAuthorization.decode(body, .{});
            try testing.expectEqual(-42, query.hash);
            try writer.writeInt(u32, 0xbc799737);
        },
    }
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [1024]u8 = undefined;
    const out = &output;
    var dir = testing.tmpDir(.{});
    defer dir.cleanup();
    const source = try dir.dir.createFile(testing.io, "photo.jpg", .{ .read = true });
    defer source.close(testing.io);
    try source.writeStreamingAll(testing.io, avatar);
    try source.sync(testing.io);
    if (bot) {
        const err = error.UserAccountRequired;
        try testing.expectError(err, session.updateProfile(.{ .about = "" }, out, deadline));
        try testing.expectError(err, session.checkUsername("ada_test", deadline));
        try testing.expectError(err, session.updateUsername("ada_test", out, deadline));
        try testing.expectError(err, session.uploadProfilePhoto(file, out, deadline));
        try testing.expectError(err, session.uploadProfilePhotoFile(source, out, deadline));
        try testing.expectError(err, session.setProfilePhoto(photo, out, deadline));
        try testing.expectError(err, session.getPrivacy(key, out, deadline));
        try testing.expectError(err, session.setPrivacy(key, &rules, out, deadline));
        try testing.expectError(err, session.getDevices(out, deadline));
        try testing.expectError(err, session.revokeDevice(-42, deadline));
        return;
    }
    try testing.expectError(error.InvalidProfile, session.updateProfile(.{}, out, deadline));
    try testing.expectError(error.InvalidUsername, session.checkUsername("abc", deadline));
    try testing.expectError(error.InvalidPrivacyRules, session.setPrivacy(key, &.{}, out, deadline));
    try testing.expectError(error.InvalidDevice, session.revokeDevice(0, deadline));
    const profile = try session.updateProfile(.{ .first_name = "Ada", .about = "" }, out, deadline);
    try testing.expectEqualStrings("Ada", profile.first_name.?);
    try testing.expect(try session.checkUsername("@ada_test", deadline));
    const renamed = try session.updateUsername("ada_test", out, deadline);
    try testing.expectEqualStrings("ada_test", renamed.username.?);
    try testing.expectEqual(22, (try session.uploadProfilePhoto(file, out, deadline)).photo.photo.id);
    try testing.expectError(error.DeadlineExceeded, session.uploadProfilePhotoFile(source, out, 0));
    const result = try session.uploadProfilePhotoFile(source, out, deadline);
    try testing.expectEqual(23, result.photo.photo.id);
    try testing.expectEqual(21, (try session.setProfilePhoto(photo, out, deadline)).photo.photo.id);
    const before = try session.getPrivacy(key, out, deadline);
    try testing.expectEqual(1, before.rules.count);
    const after = try session.setPrivacy(key, &rules, out, deadline);
    try testing.expectEqual(2, after.rules.count);
    const devices = try session.getDevices(out, deadline);
    try testing.expectEqual(90, devices.authorization_ttl_days);
    var it = devices.authorizations.iterator();
    try testing.expect((try it.next()).?.current);
    const other = (try it.next()).?;
    try testing.expect(!other.current);
    try testing.expect(!try session.revokeDevice(other.hash, deadline));
}

test "device list fixture distinguishes the current device from a revocable one" {
    var bytes: [512]u8 = undefined;
    var writer: Writer = .{ .output = &bytes };
    const index = @backingInt(Step.devices);
    try answer(index, &.{ 0x58, 0xc1, 0x20, 0xe3 }, &writer, false);
    const devices = try full.AccountAuthorizations.decode(bytes[0..writer.position], .{});
    var it = devices.authorizations.iterator();
    try testing.expect((try it.next()).?.current);
    try testing.expectEqual(-42, (try it.next()).?.hash);
    try testing.expect(try it.next() == null);
}
