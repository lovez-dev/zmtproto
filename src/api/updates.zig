//! Bounded layer-232 text and selected service updates. Views retain their input; unknown flags fail closed.

const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const Error = response.Error;
const Limits = response.Limits;
const Vector = response.Vector;

fn has(flags: u32, comptime bit: u5) bool {
    return flags & (@as(u32, 1) << bit) != 0;
}

pub const Peer = union(enum) {
    user: i64,
    chat: i64,
    channel: i64,

    pub fn decodePrefix(reader: *tl.Reader, _: Limits) Error!Peer {
        var r = reader.*;
        const value: Peer = switch (try r.readInt(u32)) {
            0x59511722 => .{ .user = try r.readInt(i64) },
            0x36c6019a => .{ .chat = try r.readInt(i64) },
            0xa2a5371e => .{ .channel = try r.readInt(i64) },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }
};

pub const ForwardHeader = struct {
    flags: u32,
    from_id: ?Peer,
    from_name: ?[]const u8,
    date: i32,
    channel_post: ?i32,
    post_author: ?[]const u8,
    saved_from_peer: ?Peer,
    saved_from_msg_id: ?i32,
    saved_from_id: ?Peer,
    saved_from_name: ?[]const u8,
    saved_date: ?i32,
    psa_type: ?[]const u8,

    fn decode(r: *tl.Reader, limits: Limits) Error!ForwardHeader {
        if (try r.readInt(u32) != 0x4e4df4bb) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 0xffd) != 0) return error.UnknownFlags;
        return .{
            .flags = flags,
            .from_id = if (has(flags, 0)) try Peer.decodePrefix(r, limits) else null,
            .from_name = if (has(flags, 5)) try r.readString(limits.max_string_bytes) else null,
            .date = try r.readInt(i32),
            .channel_post = if (has(flags, 2)) try r.readInt(i32) else null,
            .post_author = if (has(flags, 3)) try r.readString(limits.max_string_bytes) else null,
            .saved_from_peer = if (has(flags, 4)) try Peer.decodePrefix(r, limits) else null,
            .saved_from_msg_id = if (has(flags, 4)) try r.readInt(i32) else null,
            .saved_from_id = if (has(flags, 8)) try Peer.decodePrefix(r, limits) else null,
            .saved_from_name = if (has(flags, 9)) try r.readString(limits.max_string_bytes) else null,
            .saved_date = if (has(flags, 10)) try r.readInt(i32) else null,
            .psa_type = if (has(flags, 6)) try r.readString(limits.max_string_bytes) else null,
        };
    }
};

pub const ReplyHeader = union(enum) {
    message: struct {
        flags: u32,
        message_id: ?i32,
        peer_id: ?Peer,
        from: ?ForwardHeader,
        top_id: ?i32,
        quote_text: ?[]const u8,
        quote_entities: ?Vector(api.MessageEntity),
        quote_offset: ?i32,
        todo_item_id: ?i32,
        poll_option: ?[]const u8,
    },
    story: struct { peer: Peer, story_id: i32 },

    fn decode(r: *tl.Reader, limits: Limits) Error!ReplyHeader {
        const tag = try r.readInt(u32);
        if (tag == 0x0e5af939) return .{ .story = .{ .peer = try Peer.decodePrefix(r, limits), .story_id = try r.readInt(i32) } };
        if (tag != 0xddb5ab75) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        // Rich quotes and embedded reply media require additional schema families.
        if (flags & ~@as(u32, 0x3eff) != 0) return error.UnknownFlags;
        return .{ .message = .{
            .flags = flags,
            .message_id = if (has(flags, 4)) try r.readInt(i32) else null,
            .peer_id = if (has(flags, 0)) try Peer.decodePrefix(r, limits) else null,
            .from = if (has(flags, 5)) try ForwardHeader.decode(r, limits) else null,
            .top_id = if (has(flags, 1)) try r.readInt(i32) else null,
            .quote_text = if (has(flags, 6)) try r.readString(limits.max_string_bytes) else null,
            .quote_entities = if (has(flags, 7)) try Vector(api.MessageEntity).decodePrefix(r, limits) else null,
            .quote_offset = if (has(flags, 10)) try r.readInt(i32) else null,
            .todo_item_id = if (has(flags, 11)) try r.readInt(i32) else null,
            .poll_option = if (has(flags, 12)) try r.readBytes(limits.max_blob_bytes) else null,
        } };
    }
};

pub const TextMessage = struct {
    flags: u32,
    flags2: u32,
    id: i32,
    from_id: ?Peer,
    from_boosts_applied: ?i32,
    from_rank: ?[]const u8,
    peer_id: Peer,
    saved_peer_id: ?Peer,
    fwd_from: ?ForwardHeader,
    via_bot_id: ?i64,
    via_business_bot_id: ?i64,
    guestchat_via_from: ?Peer,
    reply_to: ?ReplyHeader,
    date: i32,
    message: []const u8,
    entities: ?Vector(api.MessageEntity),
    views: ?i32,
    forwards: ?i32,
    edit_date: ?i32,
    post_author: ?[]const u8,
    grouped_id: ?i64,
    restriction_reason: ?Vector(api.RestrictionReason),
    ttl_period: ?i32,
    quick_reply_shortcut_id: ?i32,
    effect: ?i64,
    report_delivery_until_date: ?i32,
    paid_message_stars: ?i64,
    schedule_repeat_period: ?i32,
    summary_from_language: ?[]const u8,

    fn decode(r: *tl.Reader, limits: Limits) Error!TextMessage {
        const flags = try r.readInt(u32);
        const flags2 = try r.readInt(u32);
        // Excludes reply markup, replies counters and reactions; media is empty-only.
        const allowed: u32 = 0x7fffffbe & ~@as(u32, (1 << 12) | (1 << 20) | (1 << 23));
        const allowed2: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 19);
        if (flags & ~allowed != 0 or flags2 & ~allowed2 != 0) return error.UnknownFlags;
        const id = try r.readInt(i32);
        const from = if (has(flags, 8)) try Peer.decodePrefix(r, limits) else null;
        const boosts = if (has(flags, 29)) try r.readInt(i32) else null;
        const rank = if (has(flags2, 12)) try r.readString(limits.max_string_bytes) else null;
        const peer = try Peer.decodePrefix(r, limits);
        const saved = if (has(flags, 28)) try Peer.decodePrefix(r, limits) else null;
        const forward = if (has(flags, 2)) try ForwardHeader.decode(r, limits) else null;
        const via_bot = if (has(flags, 11)) try r.readInt(i64) else null;
        const via_business = if (has(flags2, 0)) try r.readInt(i64) else null;
        const guest = if (has(flags2, 19)) try Peer.decodePrefix(r, limits) else null;
        const reply = if (has(flags, 3)) try ReplyHeader.decode(r, limits) else null;
        const date = try r.readInt(i32);
        const text = try r.readString(limits.max_string_bytes);
        if (has(flags, 9) and try r.readInt(u32) != 0x3ded6320) return error.UnexpectedConstructor;
        return .{
            .flags = flags,
            .flags2 = flags2,
            .id = id,
            .from_id = from,
            .from_boosts_applied = boosts,
            .from_rank = rank,
            .peer_id = peer,
            .saved_peer_id = saved,
            .fwd_from = forward,
            .via_bot_id = via_bot,
            .via_business_bot_id = via_business,
            .guestchat_via_from = guest,
            .reply_to = reply,
            .date = date,
            .message = text,
            .entities = if (has(flags, 7)) try Vector(api.MessageEntity).decodePrefix(r, limits) else null,
            .views = if (has(flags, 10)) try r.readInt(i32) else null,
            .forwards = if (has(flags, 10)) try r.readInt(i32) else null,
            .edit_date = if (has(flags, 15)) try r.readInt(i32) else null,
            .post_author = if (has(flags, 16)) try r.readString(limits.max_string_bytes) else null,
            .grouped_id = if (has(flags, 17)) try r.readInt(i64) else null,
            .restriction_reason = if (has(flags, 22)) try Vector(api.RestrictionReason).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
            .quick_reply_shortcut_id = if (has(flags, 30)) try r.readInt(i32) else null,
            .effect = if (has(flags2, 2)) try r.readInt(i64) else null,
            .report_delivery_until_date = if (has(flags2, 5)) try r.readInt(i32) else null,
            .paid_message_stars = if (has(flags2, 6)) try r.readInt(i64) else null,
            .schedule_repeat_period = if (has(flags2, 10)) try r.readInt(i32) else null,
            .summary_from_language = if (has(flags2, 11)) try r.readString(limits.max_string_bytes) else null,
        };
    }
};

pub const MessageAction = union(enum) {
    set_messages_ttl: struct { period: i32, auto_setting_from: ?i64 },
    channel_create: struct { title: []const u8 },

    fn decode(r: *tl.Reader, limits: Limits) Error!MessageAction {
        return switch (try r.readInt(u32)) {
            0x3c134d7b => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                break :blk MessageAction{ .set_messages_ttl = .{
                    .period = try r.readInt(i32),
                    .auto_setting_from = if (has(flags, 0)) try r.readInt(i64) else null,
                } };
            },
            // messageActionChannelCreate is the first service message every
            // channel history carries, so the channel diff cannot decode
            // without it.
            0x95d2ac92 => .{ .channel_create = .{ .title = try r.readString(limits.max_string_bytes) } },
            else => return error.UnexpectedConstructor,
        };
    }
};

pub const ServiceMessage = struct {
    flags: u32,
    id: i32,
    from_id: ?Peer,
    peer_id: Peer,
    saved_peer_id: ?Peer,
    reply_to: ?ReplyHeader,
    date: i32,
    action: MessageAction,
    ttl_period: ?i32,

    fn decode(r: *tl.Reader, limits: Limits) Error!ServiceMessage {
        const flags = try r.readInt(u32);
        // Reactions require another schema family; presence-only bit 9 has no payload.
        const allowed: u32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 13) | (1 << 14) | (1 << 19) | (1 << 25) | (1 << 28);
        if (flags & ~allowed != 0) return error.UnknownFlags;
        return .{
            .flags = flags,
            .id = try r.readInt(i32),
            .from_id = if (has(flags, 8)) try Peer.decodePrefix(r, limits) else null,
            .peer_id = try Peer.decodePrefix(r, limits),
            .saved_peer_id = if (has(flags, 28)) try Peer.decodePrefix(r, limits) else null,
            .reply_to = if (has(flags, 3)) try ReplyHeader.decode(r, limits) else null,
            .date = try r.readInt(i32),
            .action = try MessageAction.decode(r, limits),
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        };
    }
};

pub const Message = union(enum) {
    empty: struct { id: i32, peer: ?Peer },
    text: TextMessage,
    service: ServiceMessage,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Message {
        var r = reader.*;
        const value: Message = switch (try r.readInt(u32)) {
            0x90a6ca84 => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                break :blk .{ .empty = .{ .id = try r.readInt(i32), .peer = if (has(flags, 0)) try Peer.decodePrefix(&r, limits) else null } };
            },
            0x7600b9d3 => .{ .text = try TextMessage.decode(&r, limits) },
            0x7a800e0a => .{ .service = try ServiceMessage.decode(&r, limits) },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }
};

fn skipChatPhoto(reader: *tl.Reader, limits: Limits) Error!void {
    var r = reader.*;
    switch (try r.readInt(u32)) {
        0x37c1011c => {}, // chatPhotoEmpty
        0x1c6e1c11 => { // chatPhoto
            const flags = try r.readInt(u32);
            if (flags & ~@as(u32, 3) != 0) return error.UnknownFlags;
            _ = try r.readInt(i64); // photo_id
            if (has(flags, 1)) _ = try r.readBytes(limits.max_blob_bytes);
            _ = try r.readInt(i32); // dc_id
        },
        else => return error.UnexpectedConstructor,
    }
    reader.* = r;
}

/// chatAdminRights#5fb224d5 carries only presence flags, so the wire shape is
/// tag plus one int. Unknown permission bits still fail closed: a later layer
/// that attaches payload to a new bit must not silently shift the stream.
fn skipChatAdminRights(reader: *tl.Reader) Error!void {
    var r = reader.*;
    if (try r.readInt(u32) != 0x5fb224d5) return error.UnexpectedConstructor;
    const flags = try r.readInt(u32);
    const allowed: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
    if (flags & ~allowed != 0) return error.UnknownFlags;
    reader.* = r;
}

/// chatBannedRights#9f120418 is one flags:int plus the required until_date:int.
/// Its permission bits fail closed for the same reason as chatAdminRights.
fn skipChatBannedRights(reader: *tl.Reader) Error!void {
    var r = reader.*;
    if (try r.readInt(u32) != 0x9f120418) return error.UnexpectedConstructor;
    const flags = try r.readInt(u32);
    const allowed: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 10) | (1 << 15) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26) | (1 << 27) | (1 << 28);
    if (flags & ~allowed != 0) return error.UnknownFlags;
    _ = try r.readInt(i32); // until_date
    reader.* = r;
}

pub const Chat = union(enum) {
    empty: i64,
    forbidden: struct { id: i64, title: []const u8 },
    channel_forbidden: struct { flags: u32, id: i64, access_hash: i64, title: []const u8, until_date: ?i32 },
    channel: struct { flags: u32, flags2: u32, id: i64, access_hash: i64, title: []const u8, date: i32, participants_count: ?i32 },

    /// True for real channels and channel-forbidden placeholders.
    pub fn isChannel(self: Chat) bool {
        return switch (self) {
            .channel, .channel_forbidden => true,
            else => false,
        };
    }

    /// The channel ID when this chat is a channel, otherwise null.
    pub fn channelId(self: Chat) ?i64 {
        return switch (self) {
            .channel => |v| v.id,
            .channel_forbidden => |v| v.id,
            else => null,
        };
    }

    /// The access hash for a decodable channel, otherwise null.
    pub fn channelAccessHash(self: Chat) ?i64 {
        return switch (self) {
            .channel => |v| if (v.access_hash != 0) v.access_hash else null,
            else => null,
        };
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Chat {
        var r = reader.*;
        const value: Chat = switch (try r.readInt(u32)) {
            0x29562865 => .{ .empty = try r.readInt(i64) },
            0x6592a1a7 => .{ .forbidden = .{ .id = try r.readInt(i64), .title = try r.readString(limits.max_string_bytes) } },
            0x17d493d5 => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, (1 << 5) | (1 << 8) | (1 << 10) | (1 << 16)) != 0) return error.UnknownFlags;
                break :blk .{ .channel_forbidden = .{ .flags = flags, .id = try r.readInt(i64), .access_hash = try r.readInt(i64), .title = try r.readString(limits.max_string_bytes), .until_date = if (has(flags, 16)) try r.readInt(i32) else null } };
            },
            0x7ad15240 => blk: {
                // Real channel. Every optional field is consumed with its exact
                // wire shape; flag bits this layer does not define fail closed.
                const flags = try r.readInt(u32);
                const flags_allowed: u32 = (1 << 0) | (1 << 2) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26) | (1 << 27) | (1 << 28) | (1 << 29) | (1 << 30);
                if (flags & ~flags_allowed != 0) return error.UnknownFlags;
                const flags2 = try r.readInt(u32);
                const flags2_allowed: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22);
                if (flags2 & ~flags2_allowed != 0) return error.UnknownFlags;
                const id = try r.readInt(i64);
                const access_hash: i64 = if (has(flags, 13)) try r.readInt(i64) else 0;
                const title = try r.readString(limits.max_string_bytes);
                if (has(flags, 6)) _ = try r.readString(limits.max_string_bytes); // username
                try skipChatPhoto(&r, limits);
                const date = try r.readInt(i32);
                if (has(flags, 9)) _ = try Vector(api.RestrictionReason).decodePrefix(&r, limits);
                if (has(flags, 14)) try skipChatAdminRights(&r);
                if (has(flags, 15)) try skipChatBannedRights(&r);
                if (has(flags, 18)) try skipChatBannedRights(&r);
                const participants_count: ?i32 = if (has(flags, 17)) try r.readInt(i32) else null;
                if (has(flags2, 0)) _ = try Vector(api.Username).decodePrefix(&r, limits);
                if (has(flags2, 4)) _ = try api.RecentStory.decodePrefix(&r, limits);
                if (has(flags2, 7)) _ = try api.PeerColor.decodePrefix(&r, limits);
                if (has(flags2, 8)) _ = try api.PeerColor.decodePrefix(&r, limits);
                if (has(flags2, 9)) _ = try api.EmojiStatus.decodePrefix(&r, limits);
                if (has(flags2, 10)) _ = try r.readInt(i32); // level
                if (has(flags2, 11)) _ = try r.readInt(i32); // subscription_until_date
                if (has(flags2, 13)) _ = try r.readInt(i64); // bot_verification_icon
                if (has(flags2, 14)) _ = try r.readInt(i64); // send_paid_messages_stars
                if (has(flags2, 18)) _ = try r.readInt(i64); // linked_monoforum_id
                if (has(flags2, 20)) _ = try r.readInt(i64); // linked_community_id
                if (has(flags2, 22)) _ = try r.readInt(i32); // pinned_msg_id
                break :blk .{ .channel = .{
                    .flags = flags,
                    .flags2 = flags2,
                    .id = id,
                    .access_hash = access_hash,
                    .title = title,
                    .date = date,
                    .participants_count = participants_count,
                } };
            },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }
};

pub const Update = union(enum) {
    new_message: NewMessage,
    edit_message: NewMessage,
    message_id: struct { id: i32, random_id: i64 },
    delete_messages: struct { messages: Vector(i32), pts: i32, pts_count: i32 },
    read_history_inbox: struct { folder_id: ?i32, peer: Peer, top_msg_id: ?i32, max_id: i32, still_unread_count: i32, pts: i32, pts_count: i32 },
    read_history_outbox: struct { peer: Peer, max_id: i32, pts: i32, pts_count: i32 },
    read_messages_contents: struct { messages: Vector(i32), pts: i32, pts_count: i32, date: ?i32 },
    user_typing: struct { user_id: i64, top_msg_id: ?i32, action: enum { typing, cancel } },
    user_status: struct { user_id: i64, status: api.UserStatus },
    new_channel_message: struct { message: Message, pts: i32, pts_count: i32 },
    edit_channel_message: struct { message: Message, pts: i32, pts_count: i32 },
    delete_channel_messages: struct { channel_id: i64, messages: Vector(i32), pts: i32, pts_count: i32 },
    channel_too_long: struct { channel_id: i64, pts: ?i32 },
    channel: struct { channel_id: i64 },

    pub const NewMessage = struct { message: Message, pts: i32, pts_count: i32 };

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Update {
        var r = reader.*;
        const value: Update = switch (try r.readInt(u32)) {
            0x1f2b0afd => .{ .new_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0xe40370a3 => .{ .edit_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0x4e90bfd6 => .{ .message_id = .{ .id = try r.readInt(i32), .random_id = try r.readInt(i64) } },
            0xa20db0e5 => .{ .delete_messages = .{ .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0x9e84bc99 => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 3) != 0) return error.UnknownFlags;
                break :blk .{ .read_history_inbox = .{ .folder_id = if (has(flags, 0)) try r.readInt(i32) else null, .peer = try Peer.decodePrefix(&r, limits), .top_msg_id = if (has(flags, 1)) try r.readInt(i32) else null, .max_id = try r.readInt(i32), .still_unread_count = try r.readInt(i32), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } };
            },
            0x2f2f21bf => .{ .read_history_outbox = .{ .peer = try Peer.decodePrefix(&r, limits), .max_id = try r.readInt(i32), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0xf8227181 => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                break :blk .{ .read_messages_contents = .{ .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32), .date = if (has(flags, 0)) try r.readInt(i32) else null } };
            },
            0x2a17bf5c => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                const user_id = try r.readInt(i64);
                const top = if (has(flags, 0)) try r.readInt(i32) else null;
                break :blk .{ .user_typing = .{ .user_id = user_id, .top_msg_id = top, .action = switch (try r.readInt(u32)) {
                    0x16bf744e => .typing,
                    0xfd5ec8f5 => .cancel,
                    else => return error.UnexpectedConstructor,
                } } };
            },
            0xe5bdf8de => .{ .user_status = .{ .user_id = try r.readInt(i64), .status = try api.UserStatus.decodePrefix(&r, limits) } },
            0x62ba04d9 => .{ .new_channel_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0x1b3f4df7 => .{ .edit_channel_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0xc32d5b12 => .{ .delete_channel_messages = .{ .channel_id = try r.readInt(i64), .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            0x108d941f => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                const channel_id = try r.readInt(i64);
                break :blk .{ .channel_too_long = .{ .channel_id = channel_id, .pts = if (has(flags, 0)) try r.readInt(i32) else null } };
            },
            0x635b4c09 => .{ .channel = .{ .channel_id = try r.readInt(i64) } },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }
};

pub const ShortMessage = struct {
    out: bool,
    mentioned: bool,
    media_unread: bool,
    silent: bool,
    id: i32,
    user_id: i64,
    chat_id: ?i64 = null,
    message: []const u8,
    pts: i32,
    pts_count: i32,
    date: i32,
    fwd_from: ?ForwardHeader,
    via_bot_id: ?i64,
    reply_to: ?ReplyHeader,
    entities: ?Vector(api.MessageEntity),
    ttl_period: ?i32,
};

pub const Updates = union(enum) {
    too_long,
    short_sent_message: struct { out: bool, id: i32, pts: i32, pts_count: i32, date: i32, entities: ?Vector(api.MessageEntity), ttl_period: ?i32 },
    short_message: ShortMessage,
    /// user_id carries from_id; chat_id identifies the group.
    short_chat_message: ShortMessage,
    short: struct { update: Update, date: i32 },
    updates: Container,
    combined: Container,

    pub const Container = struct { updates: Vector(Update), users: Vector(api.User), chats: Vector(Chat), date: i32, seq_start: ?i32, seq: i32 };

    pub fn isConstructor(tag: u32) bool {
        return switch (tag) {
            0xe317af7e, 0x9015e101, 0x313bc7f8, 0x4d6deea5, 0x78d4dec1, 0x74ae4240, 0x725b04c3 => true,
            else => false,
        };
    }

    pub fn decode(body: []const u8, limits: Limits) Error!Updates {
        var reader: tl.Reader = .{ .input = body };
        const value = try decodePrefix(&reader, limits);
        try reader.finish();
        return value;
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Updates {
        var r = reader.*;
        const value = try parse(&r, limits);
        reader.* = r;
        return value;
    }

    fn parse(r: *tl.Reader, limits: Limits) Error!Updates {
        const tag = try r.readInt(u32);
        if (tag == 0xe317af7e) return .too_long;
        if (tag == 0x78d4dec1) return .{ .short = .{ .update = try Update.decodePrefix(r, limits), .date = try r.readInt(i32) } };
        if (tag == 0x74ae4240 or tag == 0x725b04c3) {
            const value: Container = .{
                .updates = try Vector(Update).decodePrefix(r, limits),
                .users = try Vector(api.User).decodePrefix(r, limits),
                .chats = try Vector(Chat).decodePrefix(r, limits),
                .date = try r.readInt(i32),
                .seq_start = if (tag == 0x725b04c3) try r.readInt(i32) else null,
                .seq = try r.readInt(i32),
            };
            return if (tag == 0x725b04c3) .{ .combined = value } else .{ .updates = value };
        }
        if (tag != 0x9015e101 and tag != 0x313bc7f8 and tag != 0x4d6deea5) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        const common: u32 = 2 | 128 | (1 << 25);
        const allowed = if (tag == 0x9015e101) common else common | 16 | 32 | 8192 | 2048 | 4 | 8;
        if (flags & ~allowed != 0) return error.UnknownFlags;
        const id = try r.readInt(i32);
        if (tag == 0x9015e101) return .{ .short_sent_message = .{
            .out = has(flags, 1),
            .id = id,
            .pts = try r.readInt(i32),
            .pts_count = try r.readInt(i32),
            .date = try r.readInt(i32),
            .entities = if (has(flags, 7)) try Vector(api.MessageEntity).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        } };
        const value: ShortMessage = .{
            .out = has(flags, 1),
            .mentioned = has(flags, 4),
            .media_unread = has(flags, 5),
            .silent = has(flags, 13),
            .id = id,
            .user_id = try r.readInt(i64),
            .chat_id = if (tag == 0x4d6deea5) try r.readInt(i64) else null,
            .message = try r.readString(limits.max_string_bytes),
            .pts = try r.readInt(i32),
            .pts_count = try r.readInt(i32),
            .date = try r.readInt(i32),
            .fwd_from = if (has(flags, 2)) try ForwardHeader.decode(r, limits) else null,
            .via_bot_id = if (has(flags, 11)) try r.readInt(i64) else null,
            .reply_to = if (has(flags, 3)) try ReplyHeader.decode(r, limits) else null,
            .entities = if (has(flags, 7)) try Vector(api.MessageEntity).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        };
        return if (tag == 0x4d6deea5) .{ .short_chat_message = value } else .{ .short_message = value };
    }
};
