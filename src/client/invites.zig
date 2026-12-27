//! Invite link parsing and Layer 238 join or export request codecs.
const std = @import("std");
const api = @import("zmtproto").api;
const tl = @import("zmtproto").tl;

const full = api.full;
const peers = @import("peers.zig");

const max_hash_length = 64;
const updates_join_ok = api.constructor_ids.@"messages.chatInviteJoinResultOk";
const updates_join_web_view = api.constructor_ids.@"messages.chatInviteJoinResultWebView";

fn isUrlSafe(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
}

fn validateHash(value: []const u8) ![]const u8 {
    if (value.len == 0 or value.len > max_hash_length) return error.InvalidInviteHash;

    for (value) |character| {
        if (!isUrlSafe(character)) return error.InvalidInviteHash;
    }

    return value;
}

/// Extracts an invite hash without normalizing or contacting Telegram.
/// Accepted inputs are a bare URL safe hash, `https://t.me/+HASH`, and
/// `https://t.me/joinchat/HASH`. The returned slice borrows `link`.
pub fn hash(link: []const u8) ![]const u8 {
    const plus_prefix = "https://t.me/+";
    const joinchat_prefix = "https://t.me/joinchat/";

    if (std.mem.startsWith(u8, link, plus_prefix)) {
        return validateHash(link[plus_prefix.len..]);
    }

    if (std.mem.startsWith(u8, link, joinchat_prefix)) {
        return validateHash(link[joinchat_prefix.len..]);
    }

    return validateHash(link);
}

/// Builds `channels.joinChannel` for a channel peer. The Layer 238 `for_news`
/// flag is intentionally left disabled; callers must opt into that behavior at
/// a higher level if Telegram exposes it for the operation.
pub fn joinRequest(channel: api.messages.InputPeer) !full.ChannelsJoinChannel {
    return .{
        .flags = 0,
        .for_news = false,
        .channel = try peers.inputChannel(channel),
    };
}

pub const Join = union(enum) {
    joined: api.updates.Updates,
    web_view: struct {
        bot_id: i64,
        query_id: i64,
        users: full.Vector(full.User),
    },
};

/// Decodes the boxed `messages.chatInviteJoinResult` result while keeping the
/// project-specific Updates decoder for the `ok` branch. WebView metadata is
/// decoded by the generated full codec and is never executed or followed.
pub fn decodeJoin(body: []const u8) !Join {
    var reader: tl.Reader = .{ .input = body };
    const tag = try reader.readInt(u32);

    if (tag == updates_join_ok) {
        const updates = try api.updates.Updates.decodePrefix(&reader, api.messages.response_limits);
        try reader.finish();
        return .{ .joined = updates };
    }

    if (tag == updates_join_web_view) {
        const decoded = try full.MessagesChatInviteJoinResult.decode(body, .{});
        return switch (decoded) {
            .chatInviteJoinResultWebView => |value| .{ .web_view = .{
                .bot_id = value.bot_id,
                .query_id = value.query_id,
                .users = value.users,
            } },
            else => error.UnexpectedConstructor,
        };
    }

    return error.UnexpectedConstructor;
}

pub const Export = struct {
    peer: api.messages.InputPeer,
    expire_date: ?i32 = null,
    usage_limit: ?i32 = null,
    request_needed: bool = false,
    title: ?[]const u8 = null,

    /// Builds an export request without revoke, payment, or implicit join flags.
    pub fn request(self: Export) !full.MessagesExportChatInvite {
        switch (self.peer) {
            .chat => try peers.validate(self.peer),
            .channel => _ = try peers.inputChannel(self.peer),
            else => return error.InvalidPeer,
        }
        if (self.expire_date) |date| {
            if (date <= 0) return error.InvalidExpireDate;
        }
        if (self.usage_limit) |limit| {
            if (limit <= 0 or limit > 99_999 or self.request_needed) return error.InvalidUsageLimit;
        }
        if (self.title) |value| {
            if (value.len == 0 or value.len > 128) return error.InvalidInviteTitle;
            if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
            if (try std.unicode.utf8CountCodepoints(value) > 32) return error.InvalidInviteTitle;
        }

        var flags: u32 = 0;
        if (self.expire_date != null) flags |= 1 << 0;
        if (self.usage_limit != null) flags |= 1 << 1;
        if (self.request_needed) flags |= 1 << 3;
        if (self.title != null) flags |= 1 << 4;

        return .{
            .flags = flags,
            .request_needed = self.request_needed,
            .peer = self.peer.toTl(),
            .expire_date = self.expire_date,
            .usage_limit = self.usage_limit,
            .title = self.title,
        };
    }
};

pub fn decodeExport(body: []const u8) !@FieldType(full.ExportedChatInvite, "chatInviteExported") {
    const decoded = try full.ExportedChatInvite.decode(body, .{});
    return switch (decoded) {
        .chatInviteExported => |value| value,
        else => error.UnexpectedInvite,
    };
}

test "join decoder retains multibyte text in successful updates" {
    const words: [1500][3]u8 = @splat("文".*);
    const text = std.mem.asBytes(&words);
    const update: full.Updates = .{ .updateShortChatMessage = .{
        .flags = 0,
        .id = 7,
        .from_id = 11,
        .chat_id = 12,
        .message = text,
        .pts = 2,
        .pts_count = 1,
        .date = 100,
    } };
    var storage: [5000]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try writer.writeInt(u32, updates_join_ok);
    try update.encode(&writer);
    const joined = try decodeJoin(try writer.written());
    try std.testing.expectEqualStrings(text, joined.joined.short_chat_message.message);
}

test "invite hashes accept supported forms and borrow the original input" {
    const cases = .{
        .{ "abcdef_012", "abcdef_012" },
        .{ "https://t.me/+Ab-c_9", "Ab-c_9" },
        .{ "https://t.me/joinchat/Ab-c_9", "Ab-c_9" },
    };

    inline for (cases) |case| {
        try std.testing.expectEqualStrings(case[1], try hash(case[0]));
    }
}

test "invite hashes reject noncanonical URLs, unsafe bytes and length boundaries" {
    try std.testing.expectError(error.InvalidInviteHash, hash(""));
    try std.testing.expectError(error.InvalidInviteHash, hash("https://t.me/+"));

    for ([_][]const u8{
        "http://t.me/+abc",
        "https://t.me/abc",
        "https://t.me/+abc/extra",
        "https://t.me/joinchat/abc/extra",
        "https://t.me/+abc?start=1",
        "https://t.me/+abc#fragment",
        "https://evil.t.me/+abc",
        "abc/def",
        "abc.def",
        "abc+def",
        "abc def",
        "中文",
    }) |invalid| {
        try std.testing.expectError(error.InvalidInviteHash, hash(invalid));
    }

    const maximum: [max_hash_length]u8 = @splat('a');
    _ = try hash(&maximum);
    var too_long: [max_hash_length + 1]u8 = undefined;
    @memset(&too_long, 'a');
    try std.testing.expectError(error.InvalidInviteHash, hash(&too_long));
}

test "join request requires a positive channel with an access hash" {
    const channel: api.messages.InputPeer = .{ .channel = .{ .id = 41, .access_hash = -7 } };
    const request = try joinRequest(channel);
    try std.testing.expectEqual(@as(u32, 0), request.flags);
    try std.testing.expect(!request.for_news);
    try std.testing.expectEqual(@as(i64, 41), request.channel.inputChannel.channel_id);
    try std.testing.expectEqual(@as(i64, -7), request.channel.inputChannel.access_hash);

    var storage: [64]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try request.encode(&writer);
    const decoded = try full.ChannelsJoinChannel.decode(try writer.written(), .{});
    try std.testing.expectEqual(@as(u32, 0), decoded.flags);
    try std.testing.expect(decoded.channel.inputChannel.channel_id == 41);

    for ([_]api.messages.InputPeer{
        .{ .user = .{ .id = 41, .access_hash = 7 } },
        .{ .channel = .{ .id = 0, .access_hash = 7 } },
        .{ .channel = .{ .id = 41, .access_hash = 0 } },
    }) |invalid| try std.testing.expectError(error.InvalidChannel, joinRequest(invalid));
}

fn emptyUpdatesBody(storage: []u8) ![]const u8 {
    var writer: tl.Writer = .{ .output = storage };
    try writer.writeInt(u32, updates_join_ok);
    try writer.writeInt(u32, api.constructor_ids.updates);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 100);
    try writer.writeInt(i32, 4);
    return writer.written();
}

test "join decoder uses hand-written Updates for ok and full validation for WebView" {
    var updates_storage: [64]u8 = undefined;
    const updates_body = try emptyUpdatesBody(&updates_storage);
    const joined = try decodeJoin(updates_body);
    try std.testing.expect(joined == .joined);
    try std.testing.expect(joined.joined == .updates);

    var web_view_storage: [128]u8 = undefined;
    var web_view_writer: tl.Writer = .{ .output = &web_view_storage };
    const web_view: full.MessagesChatInviteJoinResult = .{ .chatInviteJoinResultWebView = .{
        .bot_id = 12,
        .query_id = -13,
        .users = .{ .count = 0, .limits = .{} },
    } };
    try web_view.encode(&web_view_writer);
    const decoded = try decodeJoin(try web_view_writer.written());
    try std.testing.expect(decoded == .web_view);
    try std.testing.expectEqual(@as(i64, 12), decoded.web_view.bot_id);
    try std.testing.expectEqual(@as(i64, -13), decoded.web_view.query_id);
    try std.testing.expectEqual(@as(u32, 0), decoded.web_view.users.count);

    var trailing = [_]u8{ 0, 0, 0, 0 };

    try std.testing.expectError(error.UnexpectedConstructor, decodeJoin(&trailing));
}

test "export request sets only requested optional flags and exported decoder rejects public invites" {
    const request: Export = .{
        .peer = .{ .channel = .{ .id = 41, .access_hash = -7 } },
        .expire_date = 1_700_000_000,
        .request_needed = true,
        .title = "review",
    };
    const query = try request.request();
    try std.testing.expectEqual(@as(u32, 0x19), query.flags);
    try std.testing.expect(!query.legacy_revoke_permanent);
    try std.testing.expect(query.request_needed);

    var query_storage: [128]u8 = undefined;
    var query_writer: tl.Writer = .{ .output = &query_storage };
    try query.encode(&query_writer);
    const decoded_query = try full.MessagesExportChatInvite.decode(try query_writer.written(), .{});
    try std.testing.expectEqual(@as(i64, 41), decoded_query.peer.inputPeerChannel.channel_id);
    try std.testing.expectEqual(@as(?i32, 1_700_000_000), decoded_query.expire_date);
    try std.testing.expect(decoded_query.usage_limit == null);
    try std.testing.expectEqualStrings("review", decoded_query.title.?);

    const exported: full.ExportedChatInvite = .{ .chatInviteExported = .{
        .flags = 1 << 2,
        .link = "https://t.me/+abc",
        .admin_id = 9,
        .date = 10,
        .usage_limit = 2,
    } };
    var exported_storage: [256]u8 = undefined;
    var exported_writer: tl.Writer = .{ .output = &exported_storage };
    try exported.encode(&exported_writer);
    const decoded_export = try decodeExport(try exported_writer.written());
    try std.testing.expectEqualStrings("https://t.me/+abc", decoded_export.link);
    try std.testing.expectEqual(@as(?i32, 2), decoded_export.usage_limit);
    try std.testing.expect(!decoded_export.request_needed);

    const public_invite: full.ExportedChatInvite = .{ .chatInvitePublicJoinRequests = .{} };
    var public_storage: [8]u8 = undefined;
    var public_writer: tl.Writer = .{ .output = &public_storage };
    try public_invite.encode(&public_writer);
    try std.testing.expectError(error.UnexpectedInvite, decodeExport(try public_writer.written()));
    try std.testing.expectError(error.InvalidPeer, (Export{ .peer = .self }).request());
    try std.testing.expectError(error.InvalidUsageLimit, (Export{
        .peer = request.peer,
        .usage_limit = 0,
    }).request());
    try std.testing.expectError(error.InvalidUsageLimit, (Export{
        .peer = request.peer,
        .request_needed = true,
        .usage_limit = 10,
    }).request());
    try std.testing.expectError(error.InvalidExpireDate, (Export{
        .peer = request.peer,
        .expire_date = 0,
    }).request());
}
