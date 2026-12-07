const std = @import("std");
const zmt = @import("zmtproto");
const bot = zmt.auth.bot;

const credentials: bot.Credentials = .{
    .api_id = 42,
    .api_hash = "synthetic-hash",
    .bot_token = "42:synthetic-token",
};
const user = [_]u8{
    0x83, 0xcc, 0xb8, 0xb1, 0,  0x44, 0, 0, // user, self and bot
    0,    0,    0,    0,    42, 0,    0, 0,
    0, 0, 0, 0, 3, 0, 0, 0, // bot_info_version
};
const authorization = [_]u8{ 0xd4, 0xc0, 0xa2, 0x2e, 0, 0, 0, 0 } ++ user;
const self_result = [_]u8{ 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0 } ++ user;

test "connection initialization has the layer and a directly embedded query" {
    var storage: [128]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    const connection: zmt.api.connection.Init = .{
        .api_id = 42,
        .device_model = "d",
        .system_version = "s",
        .app_version = "a",
    };
    const input_users = [_]zmt.api.full.InputUser{.{ .inputUserSelf = .{} }};
    const query = zmt.api.full.UsersGetUsers{ .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}) };
    try connection.encode(&writer, query);
    const expected = [_]u8{
        0x0d, 0x0d, 0x9b, 0xda, 234, 0, 0, 0, // invokeWithLayer
        0xa9, 0x5e, 0xcd, 0xc1, 0, 0,   0, 0, // initConnection, flags=0
        42,   0,    0,    0,    1, 'd', 0, 0,
        1,    's',  0,    0,    1, 'a', 0, 0,
        2,    'e',  'n',  0,    0, 0,   0, 0,
        2,    'e',  'n',  0,    0x48, 0xa5, 0x91, 0x0d, // users.getUsers
        0x15, 0xc4, 0xb5, 0x1c, 1,    0,    0,    0,
        0x3f, 0xb1, 0xc1, 0xf7,
    };
    try std.testing.expectEqualSlices(u8, &expected, try writer.written());
    writer.position = 0;
    var invalid = connection;
    invalid.device_model = &@as([zmt.api.connection.max_metadata_bytes + 1]u8, @splat('x'));
    try std.testing.expectError(error.LengthLimit, invalid.encode(&writer, query));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
}

test "probe authorizes then requests self and validates both decoded identities" {
    var flow: bot.Flow = .authorize;
    var storage: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try flow.encode(credentials, &writer);
    var reader: zmt.tl.Reader = .{ .input = try writer.written() };
    try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
    try std.testing.expectEqual(@as(u32, 0xda9b0d0d), try reader.readInt(u32));
    try std.testing.expectEqual(@as(i32, 234), try reader.readInt(i32));
    try std.testing.expectEqual(@as(u32, 0xc1cd5ea9), try reader.readInt(u32));
    try std.testing.expectEqual(@as(u32, 0), try reader.readInt(u32));
    try std.testing.expectEqual(credentials.api_id, try reader.readInt(i32));
    for (0..6) |_| _ = try reader.readString(256);
    const request = try zmt.api.full.AuthImportBotAuthorization.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expectEqual(@as(i32, 0), request.flags);
    try std.testing.expectEqual(credentials.api_id, request.api_id);
    try std.testing.expectEqualStrings(credentials.api_hash, request.api_hash);
    try std.testing.expectEqualStrings(credentials.bot_token, request.bot_auth_token);

    try std.testing.expectError(error.BotRpcError, flow.accept(.{ .rpc_error = .{ .code = 400, .message = "synthetic" } }));
    try std.testing.expect(flow == .authorize);
    const signup = [_]u8{ 0x9a, 0x7e, 0x74, 0x44, 0, 0, 0, 0 };
    try std.testing.expectError(error.UnexpectedSignUp, flow.accept(.{ .success = &signup }));
    try std.testing.expect(flow == .authorize);
    try flow.accept(.{ .success = &authorization });
    try std.testing.expectEqual(@as(i64, 42), flow.get_me);

    writer.position = 0;
    try flow.encode(credentials, &writer);
    reader = .{ .input = try writer.written() };
    try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
    const self_query = try zmt.api.full.UsersGetUsers.decodePrefix(&reader, .{});
    try reader.finish();
    try std.testing.expectEqual(@as(usize, 1), self_query.id.count);
    var self_query_ids = self_query.id.iterator();
    try std.testing.expect((try self_query_ids.next()).? == .inputUserSelf);

    var mismatch = self_result;
    mismatch[20] = 43;
    try std.testing.expectError(error.UnexpectedBotIdentity, flow.accept(.{ .success = &mismatch }));
    mismatch = self_result;
    mismatch[13] = 0x40; // bot without self
    try std.testing.expectError(error.UnexpectedBotIdentity, flow.accept(.{ .success = &mismatch }));
    try std.testing.expectEqual(@as(i64, 42), flow.get_me);
    try flow.accept(.{ .success = &self_result });
    try std.testing.expect(flow == .done);
    try std.testing.expectError(error.ProbeComplete, flow.encode(credentials, &writer));
}

test "bot credentials are validated before opening the probe connection" {
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try std.testing.expectError(error.MissingApiId, bot.Credentials.fromEnvironment(&env));
    try env.put("ZMTPROTO_API_ID", "-1");
    try std.testing.expectError(error.InvalidApiId, bot.Credentials.fromEnvironment(&env));
    try env.put("ZMTPROTO_API_ID", "42");
    try std.testing.expectError(error.MissingApiHash, bot.Credentials.fromEnvironment(&env));
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try std.testing.expectError(error.MissingBotToken, bot.Credentials.fromEnvironment(&env));
    try env.put("ZMTPROTO_BOT_TOKEN", "not-a-token");
    try std.testing.expectError(error.InvalidBotToken, bot.Credentials.fromEnvironment(&env));
    try env.put("ZMTPROTO_BOT_TOKEN", credentials.bot_token);
    const result = try bot.Credentials.fromEnvironment(&env);
    try std.testing.expectEqual(credentials.api_id, result.api_id);
    try std.testing.expectEqualStrings(credentials.bot_token, result.bot_token);
}
