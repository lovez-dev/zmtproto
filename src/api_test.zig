const std = @import("std");
const tl = @import("tl/root.zig");
const api = @import("api/generated.zig");

test "inputUser constructors encode independent golden bytes and decode" {
    var bytes: [32]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try (api.full.InputUser{ .inputUserSelf = .{} }).encode(&writer);
    try std.testing.expectEqualSlices(u8, &.{ 0x3f, 0xb1, 0xc1, 0xf7 }, (try writer.written())[0..4]);

    writer.position = 0;
    try (api.full.InputUser{ .inputUser = .{ .user_id = 0x0807060504030201, .access_hash = -2 } }).encode(&writer);
    const user_golden = [_]u8{ 0xc6, 0x58, 0x11, 0xf2, 1, 2, 3, 4, 5, 6, 7, 8, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    try std.testing.expectEqualSlices(u8, &user_golden, try writer.written());
    const user = try api.full.InputUser.decode(&user_golden, .{});
    try std.testing.expectEqual(@as(i64, 0x0807060504030201), user.inputUser.user_id);
    try std.testing.expectEqual(@as(i64, -2), user.inputUser.access_hash);
}

test "users.getUsers encodes boxed vector golden bytes and decodes a borrowed view" {
    const input_users = [_]api.full.InputUser{.{ .inputUserSelf = .{} }};
    const request = api.full.UsersGetUsers{
        .id = try api.full.Vector(api.full.InputUser).fromSlice(&input_users, .{}),
    };
    var bytes: [32]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const golden = [_]u8{ 0x48, 0xa5, 0x91, 0x0d, 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0, 0x3f, 0xb1, 0xc1, 0xf7 };
    try std.testing.expectEqualSlices(u8, &golden, try writer.written());
    const decoded = try api.full.UsersGetUsers.decode(&golden, .{});
    try std.testing.expectEqual(@as(usize, 1), decoded.id.count);
    var it = decoded.id.iterator();
    try std.testing.expect((try it.next()).? == .inputUserSelf);

    var reader: tl.Reader = .{ .input = &golden };
    try std.testing.expectError(error.LengthLimit, api.full.UsersGetUsers.decodePrefix(&reader, .{ .max_vector_items = 0 }));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "bot authorization strings are borrowed, bounded, and transactional" {
    const request = api.full.AuthImportBotAuthorization{ .flags = 1, .api_id = 7, .api_hash = "h", .bot_auth_token = "t" };
    var bytes: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const golden = [_]u8{ 0x2c, 0xff, 0xa3, 0x67, 1, 0, 0, 0, 7, 0, 0, 0, 1, 'h', 0, 0, 1, 't', 0, 0 };
    try std.testing.expectEqualSlices(u8, &golden, try writer.written());
    const decoded = try api.full.AuthImportBotAuthorization.decode(&golden, .{});
    try std.testing.expectEqualSlices(u8, "h", decoded.api_hash);
    try std.testing.expectEqualSlices(u8, "t", decoded.bot_auth_token);

    var reader: tl.Reader = .{ .input = &golden };
    try std.testing.expectError(error.LengthLimit, api.full.AuthImportBotAuthorization.decodePrefix(&reader, .{ .max_string_bytes = 0 }));
    try std.testing.expectEqual(@as(usize, 0), reader.position);

    for (0..golden.len) |end| {
        var truncated: tl.Reader = .{ .input = golden[0..end] };
        try std.testing.expectError(error.EndOfInput, api.full.AuthImportBotAuthorization.decodePrefix(&truncated, .{}));
        try std.testing.expectEqual(@as(usize, 0), truncated.position);
    }
}
