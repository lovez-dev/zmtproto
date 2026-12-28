const std = @import("std");
const zmt = @import("zmtproto");
const Flow = zmt.auth.bot.Flow;

const auth_result = [_]u8{
    0xd4, 0xc0, 0xa2, 0x2e, 0,  0,    0, 0,
    0x83, 0xcc, 0xb8, 0xb1, 0,  0x44, 0, 0,
    0,    0,    0,    0,    42, 0,    0, 0,
    0,    0,    0,    0,    1,  0,    0, 0,
};
const self_result = [_]u8{ 0x15, 0xc4, 0xb5, 0x1c, 1, 0, 0, 0 } ++ auth_result[8..].*;

test "bot initialization, authorization and self query cross encrypted RPC boundaries" {
    var key: [256]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    defer std.crypto.secureZero(u8, &key);
    const now: zmt.mtproto.message_id.Time = .{ .unix_seconds = 1000, .nanoseconds = 0 };
    const base: u64 = @as(u64, 1000) << 32;
    var state = try zmt.mtproto.rpc_session.State(8, 8, 4, 1).init(9, 7, 1000, now);
    var flow: Flow = .authorize;
    var storage: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &storage);
    var wire: [1024]u8 = undefined;
    var plaintext: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &plaintext);
    var scratch: [1]zmt.mtproto.client_session.Event = undefined;
    var output: [1]zmt.mtproto.rpc_session.Event = undefined;
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "synthetic", .bot_token = "42:synthetic" };

    for ([_][]const u8{ &auth_result, &self_result }, 0..) |result, index| {
        var writer: zmt.tl.Writer = .{ .output = &storage };
        try flow.encode(credentials, &writer);
        const header = try state.allocateRequest(now, index, 100);
        const request_wire = try zmt.mtproto.encrypted.encode(.{
            .auth_key_id = zmt.crypto.kdf.authKeyId(&key),
            .header = header,
            .body = try writer.written(),
        }, &key, .client_to_server, &@as([32]u8, @splat(1)), &wire);
        const request = try zmt.mtproto.encrypted.decode(request_wire, &key, zmt.crypto.kdf.authKeyId(&key), &plaintext, .{
            .direction = .client_to_server,
            .server_time = 1000,
            .expected_session = 9,
        });
        var reader: zmt.tl.Reader = .{ .input = request.body };
        try std.testing.expectEqual(@as(u32, 0xbf9459b7), try reader.readInt(u32));
        if (index == 0) {
            try std.testing.expectEqual(@as(u32, 0xda9b0d0d), try reader.readInt(u32));
            try std.testing.expectEqual(@as(i32, 238), try reader.readInt(i32));
            try std.testing.expectEqual(@as(u32, 0xc1cd5ea9), try reader.readInt(u32));
            try std.testing.expectEqual(@as(u32, 0), try reader.readInt(u32));
            try std.testing.expectEqual(@as(i32, 42), try reader.readInt(i32));
            for (0..2) |_| _ = try reader.readString(256);
            try std.testing.expectEqualStrings(zmt.version, try reader.readString(256));
            for (0..3) |_| _ = try reader.readString(256);
            const auth = try zmt.api.full.AuthImportBotAuthorization.decodePrefix(&reader, .{});
            try std.testing.expectEqualStrings(credentials.bot_token, auth.bot_auth_token);
        } else {
            const query = try zmt.api.full.UsersGetUsers.decodePrefix(&reader, .{});
            try std.testing.expectEqual(@as(usize, 1), query.id.count);
            var query_ids = query.id.iterator();
            try std.testing.expect((try query_ids.next()).? == .inputUserSelf);
        }
        try reader.finish();

        const body = try zmt.mtproto.service.encode(.{ .rpc_result = .{
            .request_message_id = header.message_id.value,
            .result = result,
        } }, &storage, .{});
        const server_id = base + 1 + @as(u64, index) * 4;
        const response_wire = try zmt.mtproto.encrypted.encode(.{
            .auth_key_id = zmt.crypto.kdf.authKeyId(&key),
            .header = .{ .session_id = 9, .server_salt = 7, .message_id = .{ .value = server_id }, .sequence_no = @intCast(index * 2 + 1) },
            .body = body,
        }, &key, .server_to_client, &@as([32]u8, @splat(2)), &wire);
        const response = try zmt.mtproto.encrypted.decode(response_wire, &key, zmt.crypto.kdf.authKeyId(&key), &plaintext, .{
            .direction = .server_to_client,
            .server_time = 1000,
            .expected_session = 9,
        });
        const events = try state.receiveAuthenticated(response, now, index + 1, &scratch, &output);
        try flow.accept(events[0].response.?.completed);
        std.crypto.secureZero(u8, &plaintext);
        try std.testing.expectEqual(@as(usize, 0), state.pendingCount());
        try std.testing.expectEqualSlices(u64, &.{server_id}, state.session.ackIds());
        try state.session.commitAcks(1);
    }
    try std.testing.expect(flow == .done);
}
