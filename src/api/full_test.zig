const std = @import("std");
const api = @import("generated.zig");
const tl = @import("../tl/root.zig");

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

test "direct nested objects enforce depth without advancing a failed reader" {
    var bytes: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try (api.full.MessagesReadHistory{ .peer = .{ .inputPeerSelf = .{} }, .max_id = 42 }).encode(&writer);
    var reader: tl.Reader = .{ .input = try writer.written() };
    try std.testing.expectError(error.DepthLimit, api.full.MessagesReadHistory.decodePrefix(&reader, .{ .max_depth = 0 }));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    const value = try api.full.MessagesReadHistory.decodePrefix(&reader, .{ .max_depth = 1 });
    try std.testing.expect(value.peer == .inputPeerSelf);
    try std.testing.expectEqual(@as(i32, 42), value.max_id);
}

test "typed boxed and bare vectors encode without allocations and roll back on failure" {
    const response = @import("response_tl.zig");
    const items = [_]i32{ 7, 11 };
    inline for (.{ true, false }) |boxed| {
        const V = if (boxed) response.Vector(i32) else response.BareVector(i32);
        const vector = try V.fromSlice(&items, .{});
        var bytes: [32]u8 = undefined;
        var writer: tl.Writer = .{ .output = &bytes };
        try vector.encode(&writer);
        const decoded = try V.decode(try writer.written(), .{});
        var iterator = decoded.iterator();
        for (items) |item| try std.testing.expectEqual(item, (try iterator.next()).?);
        try std.testing.expect((try iterator.next()) == null);
        var short: [4]u8 = undefined;
        var limited: tl.Writer = .{ .output = &short };
        try std.testing.expectError(error.NoSpace, vector.encode(&limited));
        try std.testing.expectEqual(@as(usize, 0), limited.position);
        try std.testing.expectError(error.LengthLimit, V.fromSlice(&items, .{ .max_vector_items = 1 }));
        try std.testing.expectError(error.TrailingData, V.fromBytes(&.{ 7, 0, 0, 0, 8 }, 1, .{}));
    }
}

test "recursive typed vectors cannot exhaust the encoder stack" {
    const response = @import("response_tl.zig");
    var items: [1]api.full.RichText = undefined;
    items[0] = .{ .textConcat = .{ .texts = try response.Vector(api.full.RichText).fromSlice(&items, .{ .max_depth = 4 }) } };
    var bytes: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try std.testing.expectError(error.DepthLimit, items[0].encodeWithLimits(&writer, .{ .max_depth = 4 }));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
}
