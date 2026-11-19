const std = @import("std");
const tl = @import("tl/root.zig");
const api = @import("api/generated.zig");

test "inputUser constructors encode independent golden bytes and decode" {
    var bytes: [32]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try (api.InputUser{ .self = {} }).encode(&writer);
    try std.testing.expectEqualSlices(u8, &.{ 0x3f, 0xb1, 0xc1, 0xf7 }, (try writer.written())[0..4]);

    writer.position = 0;
    try (api.InputUser{ .user = .{ .user_id = 0x0807060504030201, .access_hash = -2 } }).encode(&writer);
    const user_golden = [_]u8{ 0xc6, 0x58, 0x11, 0xf2, 1, 2, 3, 4, 5, 6, 7, 8, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    try std.testing.expectEqualSlices(u8, &user_golden, try writer.written());
    var reader: tl.Reader = .{ .input = &user_golden };
    const user = try api.InputUser.decode(&reader);
    try reader.finish();
    try std.testing.expectEqual(@as(i64, 0x0807060504030201), user.user.user_id);
    try std.testing.expectEqual(@as(i64, -2), user.user.access_hash);
}

test "users.getUsers encodes boxed vector golden bytes and decodes into caller storage" {
    const request = api.UsersGetUsers{ .id = &.{.{ .self = {} }} };
    var bytes: [32]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const golden = [_]u8{ 0x48, 0xa5, 0x91, 0x0d, 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0, 0x3f, 0xb1, 0xc1, 0xf7 };
    try std.testing.expectEqualSlices(u8, &golden, try writer.written());
    var items: [1]api.InputUser = undefined;
    var reader: tl.Reader = .{ .input = &golden };
    const decoded = try api.UsersGetUsers.decode(&reader, &items);
    try reader.finish();
    try std.testing.expectEqual(@as(usize, 1), decoded.id.len);
    try std.testing.expect(decoded.id[0] == .self);

    var too_small: [0]api.InputUser = .{};
    reader.position = 0;
    try std.testing.expectError(error.LengthLimit, api.UsersGetUsers.decode(&reader, &too_small));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "bot authorization strings are borrowed, bounded, and transactional" {
    const request = api.ImportBotAuthorization{ .flags = 1, .api_id = 7, .api_hash = "h", .bot_auth_token = "t" };
    var bytes: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const golden = [_]u8{ 0x2c, 0xff, 0xa3, 0x67, 1, 0, 0, 0, 7, 0, 0, 0, 1, 'h', 0, 0, 1, 't', 0, 0 };
    try std.testing.expectEqualSlices(u8, &golden, try writer.written());
    var reader: tl.Reader = .{ .input = &golden };
    const decoded = try api.ImportBotAuthorization.decode(&reader, 8);
    try reader.finish();
    try std.testing.expectEqualSlices(u8, "h", decoded.api_hash);
    try std.testing.expectEqualSlices(u8, "t", decoded.bot_auth_token);
    reader.position = 0;
    try std.testing.expectError(error.LengthLimit, api.ImportBotAuthorization.decode(&reader, 0));

    for (0..golden.len) |end| {
        var truncated: tl.Reader = .{ .input = golden[0..end] };
        try std.testing.expectError(error.EndOfInput, api.ImportBotAuthorization.decode(&truncated, 8));
        try std.testing.expectEqual(@as(usize, 0), truncated.position);
    }
}
