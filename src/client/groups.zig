//! Channel and group metadata helpers for the high-level client.
const std = @import("std");
const zmtproto = @import("zmtproto");
const api = zmtproto.api;
const full = api.full;
const InputPeer = api.messages.InputPeer;
const peers = @import("peers.zig");

const max_page_limit: i32 = 200;
const max_page_offset: i32 = std.math.maxInt(i32) - max_page_limit;

pub const Filter = enum {
    recent,
    admins,
    bots,
    search,
};

pub const Members = struct {
    channel: InputPeer,
    offset: i32 = 0,
    limit: i32 = 50,
    filter: Filter = .recent,
    query: []const u8 = "",

    pub fn request(self: Members) !full.ChannelsGetParticipants {
        const channel = try peers.inputChannel(self.channel);
        try validatePage(self.offset, self.limit);
        if (self.filter != .search and self.query.len != 0) return error.InvalidFilter;

        const filter: full.ChannelParticipantsFilter = switch (self.filter) {
            .recent => .{ .channelParticipantsRecent = .{} },
            .admins => .{ .channelParticipantsAdmins = .{} },
            .bots => .{ .channelParticipantsBots = .{} },
            .search => blk: {
                if (self.query.len == 0 or self.query.len > 256) return error.InvalidFilter;
                if (!std.unicode.utf8ValidateSlice(self.query)) return error.InvalidUtf8;
                break :blk .{ .channelParticipantsSearch = .{ .q = self.query } };
            },
        };

        return .{
            .channel = channel,
            .filter = filter,
            .offset = self.offset,
            .limit = self.limit,
            .hash = 0,
        };
    }
};

pub const Page = struct {
    participants: full.Vector(full.ChannelParticipant),
    chats: full.Vector(full.Chat),
    users: full.Vector(full.User),
    total: i32,
    next_offset: ?i32,

    pub fn decode(body: []const u8, options: Members) !Page {
        try validatePage(options.offset, options.limit);
        _ = try peers.inputChannel(options.channel);

        const result = try full.ChannelsGetParticipants.Result.decode(body, .{});
        const payload = switch (result) {
            .channelParticipants => |value| value,
            .channelParticipantsNotModified => return error.NotModified,
        };

        if (payload.count < 0 or payload.count < options.offset) return error.InvalidCount;
        if (payload.participants.count > @as(u32, @intCast(options.limit)))
            return error.InvalidPagination;
        if (payload.participants.count == 0 and payload.count > options.offset)
            return error.InvalidPagination;

        const item_count: i32 = @intCast(payload.participants.count);
        // validatePage reserves room for a full page even at the largest offset.
        const next = options.offset + item_count;
        if (next > payload.count) return error.InvalidPagination;

        return .{
            .participants = payload.participants,
            .chats = payload.chats,
            .users = payload.users,
            .total = payload.count,
            .next_offset = if (next < payload.count) next else null,
        };
    }
};

pub fn memberRequest(channel: InputPeer, participant: InputPeer) !full.ChannelsGetParticipant {
    const input_channel = try peers.inputChannel(channel);
    if (participant != .self) {
        _ = peers.inputUser(participant) catch return error.InvalidParticipant;
    }
    return .{ .channel = input_channel, .participant = participant.toTl() };
}

pub fn decodeMember(
    body: []const u8,
    participant: InputPeer,
    own_id: i64,
) !full.ChannelsChannelParticipant {
    if (own_id <= 0) return error.InvalidIdentity;
    const expected_id = if (participant == .self) own_id else blk: {
        const user = peers.inputUser(participant) catch return error.InvalidParticipant;
        break :blk user.inputUser.user_id;
    };

    const result = try full.ChannelsGetParticipant.Result.decode(body, .{});
    try validateParticipant(result.participant, expected_id, own_id);
    return result;
}

pub fn decodeInfo(body: []const u8, peer: InputPeer) !full.MessagesChatFull {
    const result = try full.MessagesChatFull.decode(body, .{});
    switch (peer) {
        .chat => |chat_id| {
            if (chat_id <= 0) return error.InvalidChannel;
            const value = result.full_chat;
            if (value != .chatFull or value.chatFull.id != chat_id)
                return error.UnexpectedChatFull;
            const participant_chat_id = switch (value.chatFull.participants) {
                inline else => |participants| participants.chat_id,
            };
            if (participant_chat_id != chat_id) return error.UnexpectedParticipants;
        },
        .channel => |channel| {
            _ = try peers.inputChannel(peer);
            const value = result.full_chat;
            if (value != .channelFull or value.channelFull.id != channel.id)
                return error.UnexpectedChatFull;
        },
        else => return error.InvalidChannel,
    }
    return result;
}

fn validatePage(offset: i32, limit: i32) !void {
    if (offset < 0 or offset > max_page_offset) return error.InvalidOffset;
    if (limit < 1 or limit > max_page_limit) return error.InvalidLimit;
}

fn validateParticipant(value: full.ChannelParticipant, expected_id: i64, own_id: i64) !void {
    const id = switch (value) {
        .channelParticipant => |item| item.user_id,
        .channelParticipantCreator => |item| item.user_id,
        .channelParticipantSelf => |item| blk: {
            if (item.user_id != own_id) return error.UnexpectedParticipant;
            break :blk item.user_id;
        },
        .channelParticipantAdmin => |item| blk: {
            if (item.self and item.user_id != own_id) return error.UnexpectedParticipant;
            break :blk item.user_id;
        },
        inline .channelParticipantBanned, .channelParticipantLeft => |item| blk: {
            if (item.peer != .peerUser) return error.UnexpectedParticipant;
            break :blk item.peer.peerUser.user_id;
        },
    };
    if (id != expected_id) return error.UnexpectedParticipant;
}

test "member requests enforce channel and participant references" {
    const channel: InputPeer = .{ .channel = .{ .id = 9, .access_hash = 10 } };
    const participant: InputPeer = .{ .user = .{ .id = 11, .access_hash = 12 } };

    const request = try memberRequest(channel, participant);
    try std.testing.expectEqual(@as(i64, 9), request.channel.inputChannel.channel_id);
    try std.testing.expectEqual(@as(i64, 11), request.participant.inputPeerUser.user_id);
    try std.testing.expectError(error.InvalidChannel, memberRequest(.{ .chat = 9 }, participant));
    try std.testing.expect((try memberRequest(channel, .self)).participant == .inputPeerSelf);
    try std.testing.expectError(error.InvalidParticipant, memberRequest(channel, channel));
}

test "member filters and page bounds are encoded without a caller hash" {
    const channel: InputPeer = .{ .channel = .{ .id = 9, .access_hash = 10 } };
    const request = try (Members{
        .channel = channel,
        .filter = .search,
        .query = "alice",
        .offset = 20,
        .limit = 25,
    }).request();
    try std.testing.expectEqual(@as(i32, 20), request.offset);
    try std.testing.expectEqual(@as(i32, 25), request.limit);
    try std.testing.expectEqual(@as(i64, 0), request.hash);
    try std.testing.expectEqualStrings("alice", request.filter.channelParticipantsSearch.q);

    for ([_]i32{ 0, 201 }) |limit| {
        const invalid: Members = .{ .channel = channel, .limit = limit };
        try std.testing.expectError(error.InvalidLimit, invalid.request());
    }
    for ([_]i32{ -1, std.math.maxInt(i32) }) |offset| {
        const invalid: Members = .{ .channel = channel, .offset = offset };
        try std.testing.expectError(error.InvalidOffset, invalid.request());
    }
    var search: Members = .{ .channel = channel, .filter = .search };
    try std.testing.expectError(error.InvalidFilter, search.request());
    search.query = "\xff";
    try std.testing.expectError(error.InvalidUtf8, search.request());
    search.filter = .recent;
    try std.testing.expectError(error.InvalidFilter, search.request());
}

test "page decoding rejects not modified, negative totals and impossible pagination" {
    const channel: InputPeer = .{ .channel = .{ .id = 9, .access_hash = 10 } };
    var storage: [64]u8 = undefined;
    var writer: zmtproto.tl.Writer = .{ .output = &storage };
    try writer.writeInt(u32, 0xf0173fe9);
    const not_modified = try writer.written();
    try std.testing.expectError(
        error.NotModified,
        Page.decode(not_modified, .{ .channel = channel }),
    );

    writer.position = 0;
    try writer.writeInt(u32, 0x9ab0feaf);
    try writer.writeInt(i32, -1);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    const negative = try writer.written();
    try std.testing.expectError(
        error.InvalidCount,
        Page.decode(negative, .{ .channel = channel }),
    );
    writer.position = 0;
    try writer.writeInt(u32, 0x9ab0feaf);
    try writer.writeInt(i32, 1);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    const empty = try writer.written();
    try std.testing.expectError(
        error.InvalidPagination,
        Page.decode(empty, .{ .channel = channel }),
    );
}

test "participant decoding binds every simple participant to the requested user" {
    const participant: InputPeer = .{ .user = .{ .id = 11, .access_hash = 12 } };
    const result: full.ChannelsChannelParticipant = .{
        .participant = .{ .channelParticipant = .{
            .flags = 0,
            .user_id = 11,
            .date = 1,
        } },
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
    };
    var storage: [256]u8 = undefined;
    var writer: zmtproto.tl.Writer = .{ .output = &storage };
    try result.encode(&writer);
    const body = try writer.written();
    const decoded = try decodeMember(body, participant, 11);
    try std.testing.expectEqual(@as(i64, 11), decoded.participant.channelParticipant.user_id);
    _ = try decodeMember(body, .self, 11);
    try std.testing.expectError(error.UnexpectedParticipant, decodeMember(body, .self, 12));

    try std.testing.expectError(error.UnexpectedParticipant, decodeMember(body, .{
        .user = .{ .id = 12, .access_hash = 13 },
    }, 11));
}
