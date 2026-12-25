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

test "layer 234 user sidebar flag decodes without accepting unknown second word bits" {
    var bytes: [20]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0xb1b8cc83);
    try writer.writeInt(u32, 0);
    try writer.writeInt(u32, @as(u32, 1) << 22);
    try writer.writeInt(i64, 42);
    const user = try api.full.User.decode(try writer.written(), .{});
    try std.testing.expect(user.user.bot_forum_sidebar);
    try std.testing.expectEqual(@as(i64, 42), user.user.id);

    std.mem.writeInt(u32, bytes[8..12], @as(u32, 1) << 23, .little);
    var reader: tl.Reader = .{ .input = &bytes };
    try std.testing.expectError(error.UnknownFlags, api.full.User.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 234 config presence flag keeps following limits aligned and rejects unknown bits" {
    var bytes: [256]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0xcc1a241e);
    try writer.writeInt(u32, @as(u32, 1) << 17);
    try writer.writeInt(i32, 1000); // date
    try writer.writeInt(i32, 2000); // expires
    try writer.writeInt(u32, 0xbc799737); // boolFalse
    try writer.writeInt(i32, 2); // this_dc
    try writer.writeVectorHeader(0); // dc_options
    try writer.writeString("example.invalid");
    // Seventeen chat/notification limits, followed by four call timeouts.
    for (0..21) |index| {
        try writer.writeInt(i32, @intCast(index + 1));
    }
    try writer.writeString("https://example.invalid/");
    try writer.writeInt(i32, 1024); // caption_length_max
    try writer.writeInt(i32, 4096); // message_length_max
    try writer.writeInt(i32, 2); // webfile_dc_id
    const body = try writer.written();
    const config = try api.full.Config.decode(body, .{});
    try std.testing.expect(config.fpnv_allowed);
    try std.testing.expectEqual(@as(i32, 2), config.this_dc);
    try std.testing.expectEqual(@as(i32, 17), config.channels_read_media_period);
    try std.testing.expectEqual(@as(i32, 21), config.call_packet_timeout_ms);
    try std.testing.expectEqual(@as(i32, 1024), config.caption_length_max);
    try std.testing.expectEqual(@as(i32, 4096), config.message_length_max);
    try std.testing.expectEqual(@as(i32, 2), config.webfile_dc_id);

    std.mem.writeInt(u32, bytes[4..8], @as(u32, 1) << 18, .little);
    var reader: tl.Reader = .{ .input = body };
    try std.testing.expectError(error.UnknownFlags, api.full.Config.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 234 wallet spam flag preserves transaction fields and rejects unknown bits" {
    var bytes: [80]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0x952dc143);
    try writer.writeInt(u32, @as(u32, 1) << 8);
    try writer.writeString("tx-1");
    try writer.writeInt(i64, 25);
    try writer.writeInt(i64, 1);
    try writer.writeInt(i32, 1000);
    try writer.writeInt(u32, 0x728bed5a); // walletTransactionPeerUnsupported
    const body = try writer.written();
    const transaction = try api.full.WalletTransaction.decode(body, .{});
    try std.testing.expect(transaction.suspected_spam);
    try std.testing.expectEqualStrings("tx-1", transaction.id);
    try std.testing.expectEqual(@as(i64, 25), transaction.amount);
    try std.testing.expect(transaction.peer == .walletTransactionPeerUnsupported);

    std.mem.writeInt(u32, bytes[4..8], @as(u32, 1) << 9, .little);
    var reader: tl.Reader = .{ .input = body };
    try std.testing.expectError(
        error.UnknownFlags,
        api.full.WalletTransaction.decodePrefix(&reader, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 234 resale filters retain gift paging fields and transactional encoding" {
    var bytes: [40]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, 0x7a5fa236);
    try writer.writeInt(u32, 0xc0); // ton_only, fragment_only
    try writer.writeInt(i64, 7);
    try writer.writeString("next");
    try writer.writeInt(i32, 3);
    const body = try writer.written();
    const request = try api.full.PaymentsGetResaleStarGifts.decode(body, .{});
    try std.testing.expect(request.ton_only);
    try std.testing.expect(request.fragment_only);
    try std.testing.expectEqual(@as(i64, 7), request.gift_id);
    try std.testing.expectEqualStrings("next", request.offset);
    try std.testing.expectEqual(@as(i32, 3), request.limit);

    var output: [40]u8 = undefined;
    var encoded: tl.Writer = .{ .output = &output };
    try request.encode(&encoded);
    try std.testing.expectEqualSlices(u8, body, try encoded.written());
    var short: [4]u8 = undefined;
    var limited: tl.Writer = .{ .output = &short };
    try std.testing.expectError(error.NoSpace, request.encode(&limited));
    try std.testing.expectEqual(@as(usize, 0), limited.position);

    std.mem.writeInt(u32, bytes[4..8], @as(u32, 1) << 8, .little);
    var reader: tl.Reader = .{ .input = body };
    try std.testing.expectError(
        error.UnknownFlags,
        api.full.PaymentsGetResaleStarGifts.decodePrefix(&reader, .{}),
    );
    try std.testing.expectEqual(@as(usize, 0), reader.position);
}

test "layer 238 joinChannel encodes the news flag before the boxed channel" {
    const expected = [_]u8{
        0x0c, 0xb5, 0x6c, 0x41, // channels.joinChannel
        0x01, 0x00, 0x00, 0x00, // for_news
        0x86, 0x1e, 0x8c, 0xee, // inputChannelEmpty
    };
    var request: api.full.ChannelsJoinChannel = .{
        .flags = 1,
        .for_news = true,
        .channel = .{ .inputChannelEmpty = .{} },
    };
    var output: [expected.len]u8 = undefined;
    var writer: tl.Writer = .{ .output = &output };
    try request.encode(&writer);
    try std.testing.expectEqualSlices(u8, &expected, try writer.written());

    request.for_news = false;
    writer.position = 0;
    try std.testing.expectError(error.InvalidFlags, request.encode(&writer));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
}

test "layer 238 feed settings are required even for a not-modified result" {
    const body = [_]u8{
        0xe2, 0x96, 0xa1, 0xc7, // feed.feedMessagesNotModified
        0xfe, 0x51, 0x12, 0x72, // feedSettings
        0x10, 0x00, 0x00, 0x00, // expanded_view
        0x15, 0xc4, 0xb5, 0x1c, // filter_ids
        0x01, 0x00, 0x00, 0x00,
        0x07, 0x00, 0x00, 0x00,
    };
    const Result = api.full.FeedGetFeed.Result;
    const result = try Result.decode(&body, .{});
    const settings = result.feedMessagesNotModified.settings;
    try std.testing.expect(settings.expanded_view);
    var ids = settings.filter_ids.iterator();
    try std.testing.expectEqual(@as(?i32, 7), try ids.next());
    try std.testing.expect(try ids.next() == null);

    var reader: tl.Reader = .{ .input = body[0..4] };
    try std.testing.expectError(error.EndOfInput, Result.decodePrefix(&reader, .{}));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    try std.testing.expectError(error.LengthLimit, Result.decode(&body, .{ .max_vector_items = 0 }));
}
