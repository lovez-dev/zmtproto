const std = @import("std");
const api = @import("generated.zig");
const tl = @import("../tl/root.zig");

fn isHelper(comptime name: []const u8) bool {
    return std.mem.eql(u8, name, "readValue") or std.mem.eql(u8, name, "writeValue");
}
test "all full-schema decoders reject truncated constructor IDs" {
    @setEvalBranchQuota(1000000);
    inline for (@typeInfo(api.full).@"struct".decls) |declaration| {
        if (comptime isHelper(declaration.name)) continue;
        const T = @field(api.full, declaration.name);
        try std.testing.expectError(error.EndOfInput, T.decode("", .{}));
        var bytes: [1]u8 = undefined;
        var writer: tl.Writer = .{ .output = &bytes };
        const candidate: ?T = T.decode("", .{}) catch null;
        if (candidate) |value| try value.encode(&writer);
    }
}

test "full user decoder preserves empty user ID" {
    const body = [_]u8{ 0x7a, 0x4b, 0xbc, 0xd3, 42, 0, 0, 0, 0, 0, 0, 0 };
    const value = try api.full.User.decode(&body, .{});
    try std.testing.expectEqual(@as(i64, 42), value.userEmpty.id);
    const trailing = body ++ .{0};
    try std.testing.expectError(error.TrailingData, api.full.User.decode(&trailing, .{}));
}

test "full decoder rejects unknown flags without advancing reader" {
    var bytes: [32]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, api.constructor_ids.emojiStatus);
    try writer.writeInt(u32, @as(u32, 1) << 30);
    var reader: tl.Reader = .{ .input = try writer.written() };
    try std.testing.expectError(error.UnknownFlags, api.full.EmojiStatus.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "full method encodes authorization with transactional output" {
    const request: api.full.AuthImportBotAuthorization = .{
        .flags = 0,
        .api_id = 42,
        .api_hash = "sample-hash",
        .bot_auth_token = "42:sample-token",
    };
    var bytes: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const decoded = try api.full.AuthImportBotAuthorization.decode(try writer.written(), .{});
    try std.testing.expectEqualStrings(request.api_hash, decoded.api_hash);
    try std.testing.expectEqualStrings(request.bot_auth_token, decoded.bot_auth_token);
    var short: [4]u8 = undefined;
    var limited: tl.Writer = .{ .output = &short };
    try std.testing.expectError(error.NoSpace, request.encode(&limited));
    try std.testing.expectEqual(@as(usize, 0), limited.position);
}

test "recursive object depth and vector limits remain bounded" {
    const response = @import("response_tl.zig");
    const user_body = [_]u8{ 0x7a, 0x4b, 0xbc, 0xd3, 42, 0, 0, 0, 0, 0, 0, 0 };
    var reader: tl.Reader = .{ .input = &user_body };
    try std.testing.expectError(error.DepthLimit, response.Object(api.full.User).decodePrefix(&reader, .{ .max_depth = 0 }));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    const view = try response.Object(api.full.User).decodePrefix(&reader, .{ .max_depth = 1 });
    try std.testing.expectEqual(@as(i64, 42), (try view.value()).userEmpty.id);
    const vector_body = [_]u8{ 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0 } ++ user_body;
    const V = response.Vector(response.Object(api.full.User));
    const vector = try V.decode(&vector_body, .{});
    var iterator = vector.iterator();
    try std.testing.expectEqual(@as(i64, 42), (try (try iterator.next()).?.value()).userEmpty.id);
    try std.testing.expect((try iterator.next()) == null);
    try std.testing.expectError(error.LengthLimit, V.decode(&vector_body, .{ .max_vector_items = 0 }));
}
