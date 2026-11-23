const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");

// Fixed wire fields use the pinned upstream IDs and numeric masks directly.
fn writeUser(w: *tl.Writer) !void {
    try w.writeInt(u32, api.constructor_ids.user);
    try w.writeInt(u32, 0x4044446b); // hash, name, username, photo, status, self, bot, restricted, language, emoji
    try w.writeInt(u32, 0x00201321); // usernames, story, colors, active users, linked community
    try w.writeInt(i64, 42);
    try w.writeInt(i64, -17);
    try w.writeString("Test Bot");
    try w.writeString("test_bot");
    try w.writeInt(u32, api.constructor_ids.userProfilePhoto);
    try w.writeInt(u32, 3);
    try w.writeInt(i64, 44);
    try w.writeBytes(&.{ 0xaa, 0xbb });
    try w.writeInt(i32, 2);
    try w.writeInt(u32, api.constructor_ids.userStatusOnline);
    try w.writeInt(i32, 1234);
    try w.writeInt(i32, 9);
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.restrictionReason);
    try w.writeString("all");
    try w.writeString("test");
    try w.writeString("Synthetic restriction");
    try w.writeString("en");
    try w.writeInt(u32, api.constructor_ids.emojiStatus);
    try w.writeInt(u32, 1);
    try w.writeInt(i64, 45);
    try w.writeInt(i32, 5678);
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.username);
    try w.writeInt(u32, 2);
    try w.writeString("alias_bot");
    try w.writeInt(u32, api.constructor_ids.recentStory);
    try w.writeInt(u32, 3);
    try w.writeInt(i32, 10);
    try w.writeInt(u32, api.constructor_ids.peerColor);
    try w.writeInt(u32, 1);
    try w.writeInt(i32, 11);
    try w.writeInt(u32, api.constructor_ids.peerColorCollectible);
    try w.writeInt(u32, 3);
    try w.writeInt(i64, 46);
    try w.writeInt(i64, 47);
    try w.writeInt(i64, 48);
    try w.writeInt(i32, 12);
    try w.writeIntVector(i32, &.{13});
    try w.writeInt(i32, 14);
    try w.writeIntVector(i32, &.{ 15, 16 });
    try w.writeInt(i32, 17);
    try w.writeInt(i64, 49);
}

test "users.getUsers validates boxed users with nested optional objects and vectors" {
    var storage: [512]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeVectorHeader(2);
    try w.writeInt(u32, api.constructor_ids.userEmpty);
    try w.writeInt(i64, 41);
    try writeUser(&w);
    const body = try w.written();
    const users = try api.full.UsersGetUsers.Result.decode(body, .{});
    try std.testing.expectEqual(@as(u32, 2), users.count);
    var it = users.iterator();
    try std.testing.expectEqual(@as(i64, 41), (try it.next()).?.userEmpty.id);
    const bot = (try it.next()).?.user;
    try std.testing.expect((try it.next()) == null);
    try std.testing.expect(bot.self and bot.bot and bot.restricted and !bot.contact);
    try std.testing.expectEqual(@as(i64, 42), bot.id);
    try std.testing.expectEqual(@as(?i64, -17), bot.access_hash);
    try std.testing.expectEqualStrings("Test Bot", bot.first_name.?);
    try std.testing.expectEqualStrings("test_bot", bot.username.?);
    try std.testing.expect(bot.last_name == null);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, bot.photo.?.userProfilePhoto.stripped_thumb.?);
    try std.testing.expectEqual(@as(i32, 1234), bot.status.?.userStatusOnline.expires);
    try std.testing.expectEqual(@as(?i32, 9), bot.bot_info_version);
    var restrictions = bot.restriction_reason.?.iterator();
    try std.testing.expectEqualStrings("test", (try restrictions.next()).?.reason);
    try std.testing.expectEqualStrings("en", bot.lang_code.?);
    try std.testing.expectEqual(@as(?i32, 5678), bot.emoji_status.?.emojiStatus.until);
    var aliases = bot.usernames.?.iterator();
    const alias = (try aliases.next()).?;
    try std.testing.expect(alias.active);
    try std.testing.expectEqualStrings("alias_bot", alias.username);
    try std.testing.expectEqual(@as(?i32, 10), bot.stories_max_id.?.max_id);
    try std.testing.expectEqual(@as(?i32, 11), bot.color.?.peerColor.color);
    var dark_colors = bot.profile_color.?.peerColorCollectible.dark_colors.?.iterator();
    try std.testing.expectEqual(@as(?i32, 15), try dark_colors.next());
    try std.testing.expectEqual(@as(?i32, 16), try dark_colors.next());
    try std.testing.expectEqual(@as(?i32, 17), bot.bot_active_users);
    try std.testing.expectEqual(@as(?i64, 49), bot.linked_community_id);
    try std.testing.expectError(error.LengthLimit, api.full.UsersGetUsers.Result.decode(body, .{ .max_vector_items = 1 }));
    try std.testing.expectError(error.LengthLimit, api.full.UsersGetUsers.Result.decode(body, .{ .max_string_bytes = 7 }));
    try std.testing.expectError(error.LengthLimit, api.full.UsersGetUsers.Result.decode(body, .{ .max_blob_bytes = 1 }));
    for (0..body.len) |len| {
        var reader: tl.Reader = .{ .input = body[0..len] };
        try std.testing.expectError(error.EndOfInput, api.full.UsersGetUsers.Result.decodePrefix(&reader, .{}));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    try w.writeInt(u32, 0);
    try std.testing.expectError(error.TrailingData, api.full.UsersGetUsers.Result.decode(try w.written(), .{}));
}

test "authorization optional fields follow schema order and borrow token bytes" {
    const body = [_]u8{
        0xd4, 0xc0, 0xa2, 0x2e, 7,    0,    0,    0,
        30,   0,    0,    0,    4,    0,    0,    0,
        2,    0xab, 0xcd, 0,    0x7a, 0x4b, 0xbc, 0xd3,
        42,   0,    0,    0,    0,    0,    0,    0,
    };
    const auth = (try api.full.AuthAuthorization.decode(&body, .{})).authorization;
    try std.testing.expect(auth.setup_password_required);
    try std.testing.expectEqual(@as(?i32, 30), auth.otherwise_relogin_days);
    try std.testing.expectEqual(@as(?i32, 4), auth.tmp_sessions);
    try std.testing.expectEqualSlices(u8, body[17..19], auth.future_auth_token.?);
    try std.testing.expectEqual(@intFromPtr(&body[17]), @intFromPtr(auth.future_auth_token.?.ptr));
    try std.testing.expectEqual(@as(i64, 42), auth.user.userEmpty.id);
    try std.testing.expectError(error.LengthLimit, api.full.AuthAuthorization.decode(&body, .{ .max_blob_bytes = 1 }));

    var invalid = body;
    invalid[4] |= 8;
    try std.testing.expectError(error.UnknownFlags, api.full.AuthAuthorization.decode(&invalid, .{}));
    invalid = body;
    invalid[20] = 0;
    try std.testing.expectError(error.UnexpectedConstructor, api.full.AuthAuthorization.decode(&invalid, .{}));
}

test "sign-up response decodes terms and nested message entities" {
    var storage: [128]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, api.constructor_ids.@"auth.authorizationSignUpRequired");
    try w.writeInt(u32, 0);
    const without_terms = try api.full.AuthAuthorization.decode(try w.written(), .{});
    try std.testing.expect(without_terms.authorizationSignUpRequired.terms_of_service == null);
    std.mem.writeInt(u32, storage[4..8], 1, .little);
    try w.writeInt(u32, api.constructor_ids.@"help.termsOfService");
    try w.writeInt(u32, 3);
    try w.writeInt(u32, api.constructor_ids.dataJSON);
    try w.writeString("{}");
    try w.writeString("Terms");
    try w.writeVectorHeader(1);
    try w.writeInt(u32, api.constructor_ids.messageEntityTextUrl);
    try w.writeInt(i32, 0);
    try w.writeInt(i32, 5);
    try w.writeString("https://example.com");
    try w.writeInt(i32, 18);
    const auth = try api.full.AuthAuthorization.decode(try w.written(), .{});
    const terms = auth.authorizationSignUpRequired.terms_of_service.?;
    try std.testing.expect(terms.popup);
    try std.testing.expectEqualStrings("{}", terms.id.data);
    try std.testing.expectEqualStrings("Terms", terms.text);
    try std.testing.expectEqual(@as(?i32, 18), terms.min_age_confirm);
    var entities = terms.entities.iterator();
    const link = (try entities.next()).?.messageEntityTextUrl;
    try std.testing.expectEqual(@as(i32, 5), link.length);
    try std.testing.expectEqualStrings("https://example.com", link.url);
}

test "user decoder rejects unknown second-word flags and invalid vector headers" {
    const unknown = [_]u8{ 0x83, 0xcc, 0xb8, 0xb1, 0, 0, 0, 0, 0x40, 0, 0, 0 };
    try std.testing.expectError(error.UnknownFlags, api.full.User.decode(&unknown, .{}));
    const negative_count = [_]u8{ 0x15, 0xc4, 0xb5, 0x1c, 0xff, 0xff, 0xff, 0xff };
    try std.testing.expectError(error.InvalidLength, api.full.UsersGetUsers.Result.decode(&negative_count, .{}));
    const empty = [_]u8{ 0x15, 0xc4, 0xb5, 0x1c, 0, 0, 0, 0 };
    const users = try api.full.UsersGetUsers.Result.decode(&empty, .{ .max_vector_items = 0 });
    var it = users.iterator();
    try std.testing.expect((try it.next()) == null);
}
