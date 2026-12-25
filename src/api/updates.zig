//! Bounded layer-238 updates and messages. All views borrow caller-owned input.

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

    pub fn fromTl(value: api.full.Peer) Peer {
        return switch (value) {
            .peerUser => |peer| .{ .user = peer.user_id },
            .peerChat => |peer| .{ .chat = peer.chat_id },
            .peerChannel => |peer| .{ .channel = peer.channel_id },
        };
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Peer {
        return fromTl(try api.full.Peer.decodePrefix(reader, limits));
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
    imported: bool = false,
    saved_out: bool = false,

    fn decode(r: *tl.Reader, limits: Limits) Error!ForwardHeader {
        if (try r.readInt(u32) != api.constructor_ids.messageFwdHeader) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 0xffd) != 0) return error.UnknownFlags;
        return .{
            .flags = flags,
            .imported = has(flags, 7),
            .saved_out = has(flags, 11),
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
        reply_media: ?Media = null,
        top_id: ?i32,
        quote_text: ?[]const u8,
        quote_entities: ?Vector(api.full.MessageEntity),
        quote_offset: ?i32,
        todo_item_id: ?i32,
        poll_option: ?[]const u8,
        quote_rich: ?Vector(api.full.RichText) = null,
        reply_to_scheduled: bool = false,
        forum_topic: bool = false,
        quote: bool = false,
        reply_to_ephemeral: bool = false,
    },
    story: struct { peer: Peer, story_id: i32 },

    fn decode(r: *tl.Reader, limits: Limits) Error!ReplyHeader {
        const tag = try r.readInt(u32);
        if (tag == api.constructor_ids.messageReplyStoryHeader) return .{ .story = .{ .peer = try Peer.decodePrefix(r, limits), .story_id = try r.readInt(i32) } };
        if (tag != api.constructor_ids.messageReplyHeader) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 0x7fff) != 0) return error.UnknownFlags;
        return .{ .message = .{
            .flags = flags,
            .reply_to_scheduled = has(flags, 2),
            .forum_topic = has(flags, 3),
            .quote = has(flags, 9),
            .reply_to_ephemeral = has(flags, 13),
            .message_id = if (has(flags, 4)) try r.readInt(i32) else null,
            .peer_id = if (has(flags, 0)) try Peer.decodePrefix(r, limits) else null,
            .from = if (has(flags, 5)) try ForwardHeader.decode(r, limits) else null,
            .reply_media = if (has(flags, 8)) try Media.decodePrefix(r, limits) else null,
            .top_id = if (has(flags, 1)) try r.readInt(i32) else null,
            .quote_text = if (has(flags, 6)) try r.readString(limits.max_string_bytes) else null,
            .quote_entities = if (has(flags, 7)) try Vector(api.full.MessageEntity).decodePrefix(r, limits) else null,
            .quote_offset = if (has(flags, 10)) try r.readInt(i32) else null,
            .todo_item_id = if (has(flags, 11)) try r.readInt(i32) else null,
            .poll_option = if (has(flags, 12)) try r.readBytes(limits.max_blob_bytes) else null,
            .quote_rich = if (has(flags, 14))
                try Vector(api.full.RichText).decodePrefix(r, limits)
            else
                null,
        } };
    }
};

/// A fully validated media object borrowing caller-owned receive storage.
pub const Media = response.Object(api.full.MessageMedia);

fn decodeMedia(reader: *tl.Reader, limits: Limits) Error!?Media {
    var peek = reader.*;
    const tag = try peek.readInt(u32);
    const value = try Media.decodePrefix(reader, limits);
    return if (tag == api.constructor_ids.messageMediaEmpty) null else value;
}

/// Shared message fields; Message.text has no nonempty media, while Message.media may carry a caption.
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
    entities: ?Vector(api.full.MessageEntity),
    views: ?i32,
    forwards: ?i32,
    edit_date: ?i32,
    post_author: ?[]const u8,
    grouped_id: ?i64,
    restriction_reason: ?Vector(api.full.RestrictionReason),
    ttl_period: ?i32,
    quick_reply_shortcut_id: ?i32,
    effect: ?i64,
    report_delivery_until_date: ?i32,
    paid_message_stars: ?i64,
    schedule_repeat_period: ?i32,
    summary_from_language: ?[]const u8,
    media: ?Media = null,
    reply_markup: ?response.Object(api.full.ReplyMarkup) = null,
    replies: ?response.Object(api.full.MessageReplies) = null,
    reactions: ?response.Object(api.full.MessageReactions) = null,
    out: bool = false,
    mentioned: bool = false,
    media_unread: bool = false,
    silent: bool = false,
    post: bool = false,
    from_scheduled: bool = false,
    legacy: bool = false,
    edit_hide: bool = false,
    pinned: bool = false,
    noforwards: bool = false,
    invert_media: bool = false,
    offline: bool = false,
    video_processing_pending: bool = false,
    paid_suggested_post_stars: bool = false,
    paid_suggested_post_ton: bool = false,
    factcheck: ?response.Object(api.full.FactCheck) = null,
    suggested_post: ?response.Object(api.full.SuggestedPost) = null,
    rich_message: ?response.Object(api.full.RichMessage) = null,

    fn decode(r: *tl.Reader, limits: Limits) Error!TextMessage {
        const flags = try r.readInt(u32);
        const flags2 = try r.readInt(u32);
        // The exact layer-238 Message flag masks.
        const allowed: u32 = 0x7fffeffe;
        const allowed2: u32 = 0x83fff;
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
        const media = if (has(flags, 9)) try decodeMedia(r, limits) else null;
        return .{
            .flags = flags,
            .flags2 = flags2,
            .out = has(flags, 1),
            .mentioned = has(flags, 4),
            .media_unread = has(flags, 5),
            .silent = has(flags, 13),
            .post = has(flags, 14),
            .from_scheduled = has(flags, 18),
            .legacy = has(flags, 19),
            .edit_hide = has(flags, 21),
            .pinned = has(flags, 24),
            .noforwards = has(flags, 26),
            .invert_media = has(flags, 27),
            .offline = has(flags2, 1),
            .video_processing_pending = has(flags2, 4),
            .paid_suggested_post_stars = has(flags2, 8),
            .paid_suggested_post_ton = has(flags2, 9),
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
            .media = media,
            .reply_markup = if (has(flags, 6))
                try response.Object(api.full.ReplyMarkup).decodePrefix(r, limits)
            else
                null,
            .entities = if (has(flags, 7)) try Vector(api.full.MessageEntity).decodePrefix(r, limits) else null,
            .views = if (has(flags, 10)) try r.readInt(i32) else null,
            .forwards = if (has(flags, 10)) try r.readInt(i32) else null,
            .replies = if (has(flags, 23))
                try response.Object(api.full.MessageReplies).decodePrefix(r, limits)
            else
                null,
            .edit_date = if (has(flags, 15)) try r.readInt(i32) else null,
            .post_author = if (has(flags, 16)) try r.readString(limits.max_string_bytes) else null,
            .grouped_id = if (has(flags, 17)) try r.readInt(i64) else null,
            .reactions = if (has(flags, 20))
                try response.Object(api.full.MessageReactions).decodePrefix(r, limits)
            else
                null,
            .restriction_reason = if (has(flags, 22)) try Vector(api.full.RestrictionReason).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
            .quick_reply_shortcut_id = if (has(flags, 30)) try r.readInt(i32) else null,
            .effect = if (has(flags2, 2)) try r.readInt(i64) else null,
            .factcheck = if (has(flags2, 3))
                try response.Object(api.full.FactCheck).decodePrefix(r, limits)
            else
                null,
            .report_delivery_until_date = if (has(flags2, 5)) try r.readInt(i32) else null,
            .paid_message_stars = if (has(flags2, 6)) try r.readInt(i64) else null,
            .suggested_post = if (has(flags2, 7))
                try response.Object(api.full.SuggestedPost).decodePrefix(r, limits)
            else
                null,
            .schedule_repeat_period = if (has(flags2, 10)) try r.readInt(i32) else null,
            .summary_from_language = if (has(flags2, 11)) try r.readString(limits.max_string_bytes) else null,
            .rich_message = if (has(flags2, 13))
                try response.Object(api.full.RichMessage).decodePrefix(r, limits)
            else
                null,
        };
    }
};

pub const MessageAction = union(enum) {
    set_messages_ttl: struct { period: i32, auto_setting_from: ?i64 },
    channel_create: struct { title: []const u8 },
    other: response.Object(api.full.MessageAction),

    fn decode(r: *tl.Reader, limits: Limits) Error!MessageAction {
        return switch (try r.readInt(u32)) {
            api.constructor_ids.messageActionSetMessagesTTL => blk: {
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
            api.constructor_ids.messageActionChannelCreate => .{ .channel_create = .{ .title = try r.readString(limits.max_string_bytes) } },
            else => blk: {
                r.position -= 4; // Generated decoding includes the constructor.
                break :blk .{ .other = try response.Object(api.full.MessageAction).decodePrefix(
                    r,
                    limits,
                ) };
            },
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
    reactions: ?response.Object(api.full.MessageReactions) = null,
    out: bool = false,
    mentioned: bool = false,
    media_unread: bool = false,
    reactions_are_possible: bool = false,
    silent: bool = false,
    post: bool = false,
    legacy: bool = false,

    fn decode(r: *tl.Reader, limits: Limits) Error!ServiceMessage {
        const flags = try r.readInt(u32);
        const allowed: u32 = 0x1218633a;
        if (flags & ~allowed != 0) return error.UnknownFlags;
        return .{
            .flags = flags,
            .out = has(flags, 1),
            .mentioned = has(flags, 4),
            .media_unread = has(flags, 5),
            .reactions_are_possible = has(flags, 9),
            .silent = has(flags, 13),
            .post = has(flags, 14),
            .legacy = has(flags, 19),
            .id = try r.readInt(i32),
            .from_id = if (has(flags, 8)) try Peer.decodePrefix(r, limits) else null,
            .peer_id = try Peer.decodePrefix(r, limits),
            .saved_peer_id = if (has(flags, 28)) try Peer.decodePrefix(r, limits) else null,
            .reply_to = if (has(flags, 3)) try ReplyHeader.decode(r, limits) else null,
            .date = try r.readInt(i32),
            .action = try MessageAction.decode(r, limits),
            .reactions = if (has(flags, 20))
                try response.Object(api.full.MessageReactions).decodePrefix(r, limits)
            else
                null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        };
    }
};

pub const Message = union(enum) {
    empty: struct { id: i32, peer: ?Peer },
    text: TextMessage,
    /// A supported nonempty media object, including any caption; text-only handlers ignore it.
    media: TextMessage,
    service: ServiceMessage,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Message {
        var r = reader.*;
        const value: Message = switch (try r.readInt(u32)) {
            api.constructor_ids.messageEmpty => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                break :blk .{ .empty = .{ .id = try r.readInt(i32), .peer = if (has(flags, 0)) try Peer.decodePrefix(&r, limits) else null } };
            },
            api.constructor_ids.message => blk: {
                const message = try TextMessage.decode(&r, limits);
                break :blk if (message.media != null) .{ .media = message } else .{ .text = message };
            },
            api.constructor_ids.messageService => .{ .service = try ServiceMessage.decode(&r, limits) },
            else => return error.UnexpectedConstructor,
        };
        reader.* = r;
        return value;
    }
};

pub const Chat = union(enum) {
    empty: i64,
    /// The complete ordinary-group payload, including its optional migration target.
    group: @TypeOf(@as(api.full.Chat, undefined).chat),
    forbidden: struct { id: i64, title: []const u8 },
    channel_forbidden: struct { flags: u32, id: i64, access_hash: i64, title: []const u8, until_date: ?i32 },
    channel: struct { flags: u32, flags2: u32, id: i64, access_hash: i64, title: []const u8, date: i32, participants_count: ?i32 },
    community: @TypeOf(@as(api.full.Chat, undefined).community),
    community_forbidden: @TypeOf(@as(api.full.Chat, undefined).communityForbidden),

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
        const decoded = try api.full.Chat.decodePrefix(&r, limits);
        const value: Chat = switch (decoded) {
            .chatEmpty => |v| .{ .empty = v.id },
            .chat => |v| .{ .group = v },
            .chatForbidden => |v| .{ .forbidden = .{ .id = v.id, .title = v.title } },
            .community => |v| .{ .community = v },
            .communityForbidden => |v| .{ .community_forbidden = v },
            .channelForbidden => |v| .{ .channel_forbidden = .{
                .flags = v.flags,
                .id = v.id,
                .access_hash = v.access_hash,
                .title = v.title,
                .until_date = v.until_date,
            } },
            .channel => |v| .{ .channel = .{
                .flags = v.flags,
                .flags2 = v.flags2,
                .id = v.id,
                .access_hash = v.access_hash orelse 0,
                .title = v.title,
                .date = v.date,
                .participants_count = v.participants_count,
            } },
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
    user_status: struct { user_id: i64, status: api.full.UserStatus },
    message_poll: struct {
        flags: u32,
        peer: ?Peer,
        msg_id: ?i32,
        top_msg_id: ?i32,
        poll_id: i64,
        poll: ?response.Object(api.full.Poll),
        results: response.Object(api.full.PollResults),
    },
    message_poll_vote: struct {
        poll_id: i64,
        peer: Peer,
        options: Vector([]const u8),
        positions: Vector(i32),
        qts: i32,
    },
    message_reactions: struct {
        flags: u32,
        peer: Peer,
        msg_id: i32,
        top_msg_id: ?i32,
        saved_peer_id: ?Peer,
        reactions: response.Object(api.full.MessageReactions),
    },
    bot_message_reaction: struct {
        peer: Peer,
        msg_id: i32,
        date: i32,
        actor: Peer,
        old_reactions: Vector(api.full.Reaction),
        new_reactions: Vector(api.full.Reaction),
        qts: i32,
    },
    bot_message_reactions: struct {
        peer: Peer,
        msg_id: i32,
        date: i32,
        reactions: Vector(api.full.ReactionCount),
        qts: i32,
    },
    new_channel_message: struct { message: Message, pts: i32, pts_count: i32 },
    edit_channel_message: struct { message: Message, pts: i32, pts_count: i32 },
    delete_channel_messages: struct { channel_id: i64, messages: Vector(i32), pts: i32, pts_count: i32 },
    channel_too_long: struct {
        channel_id: i64,
        pts: ?i32,
        last_msg_id: ?i32 = null,
        last_msg_date: ?i32 = null,
        /// A snapshot for display, not a new message or proof of recovery.
        last_message: ?Message = null,
    },
    channel: struct { channel_id: i64 },
    /// A known generated Update, fully validated before publication.
    other: response.Object(api.full.Update),

    pub const NewMessage = struct { message: Message, pts: i32, pts_count: i32 };

    pub const Cursor = union(enum) {
        none,
        pts: struct { pts: i32, count: i32 },
        qts: i32,
        channel: struct { id: i64, pts: i32, count: i32 },
    };

    /// Reads ordering metadata without advancing any runtime state. Channel-too-long
    /// is a recovery signal handled by the channel runtime, not an ordered event.
    pub fn cursor(self: Update) Error!Cursor {
        return switch (self) {
            .channel_too_long => .none,
            inline .new_channel_message, .edit_channel_message => |v| .{ .channel = .{
                .id = try messageChannel(v.message),
                .pts = v.pts,
                .count = v.pts_count,
            } },
            .other => |object| switch (try object.value()) {
                .updateChannelTooLong => .none,
                inline .updateNewChannelMessage, .updateEditChannelMessage => |v| .{ .channel = .{
                    .id = try generatedMessageChannel(v.message),
                    .pts = v.pts,
                    .count = v.pts_count,
                } },
                .updateMessageWidgetData => |v| switch (v.peer) {
                    .peerChannel => |peer| .{ .channel = .{
                        .id = peer.channel_id,
                        .pts = v.pts,
                        .count = v.pts_count,
                    } },
                    else => payloadCursor(v),
                },
                inline else => |v| payloadCursor(v),
            },
            inline else => |v| payloadCursor(v),
        };
    }

    fn payloadCursor(value: anytype) Cursor {
        const T = @TypeOf(value);
        // Channel participant updates carry qts despite also having channel_id.
        if (@hasField(T, "qts")) return .{ .qts = value.qts };
        if (@hasField(T, "pts")) {
            const count = if (@hasField(T, "pts_count")) value.pts_count else 0;
            if (@hasField(T, "channel_id")) return .{ .channel = .{
                .id = value.channel_id,
                .pts = value.pts,
                .count = count,
            } };
            return .{ .pts = .{ .pts = value.pts, .count = count } };
        }
        return .none;
    }

    fn messageChannel(message: Message) Error!i64 {
        const peer = switch (message) {
            .empty => |v| v.peer orelse return error.InvalidFlags,
            .text, .media => |v| v.peer_id,
            .service => |v| v.peer_id,
        };
        return switch (peer) {
            .channel => |id| id,
            else => error.InvalidFlags,
        };
    }

    fn generatedMessageChannel(message: api.full.Message) Error!i64 {
        const peer = switch (message) {
            .messageEmpty => |v| v.peer_id orelse return error.InvalidFlags,
            .message => |v| v.peer_id,
            .messageService => |v| v.peer_id,
        };
        return switch (peer) {
            .peerChannel => |v| v.channel_id,
            else => error.InvalidFlags,
        };
    }

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!Update {
        var r = reader.*;
        const value: Update = switch (try r.readInt(u32)) {
            api.constructor_ids.updateNewMessage => .{ .new_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateEditMessage => .{ .edit_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateMessageID => .{ .message_id = .{ .id = try r.readInt(i32), .random_id = try r.readInt(i64) } },
            api.constructor_ids.updateDeleteMessages => .{ .delete_messages = .{ .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateReadHistoryInbox => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 3) != 0) return error.UnknownFlags;
                break :blk .{ .read_history_inbox = .{ .folder_id = if (has(flags, 0)) try r.readInt(i32) else null, .peer = try Peer.decodePrefix(&r, limits), .top_msg_id = if (has(flags, 1)) try r.readInt(i32) else null, .max_id = try r.readInt(i32), .still_unread_count = try r.readInt(i32), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } };
            },
            api.constructor_ids.updateReadHistoryOutbox => .{ .read_history_outbox = .{ .peer = try Peer.decodePrefix(&r, limits), .max_id = try r.readInt(i32), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateReadMessagesContents => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                break :blk .{ .read_messages_contents = .{ .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32), .date = if (has(flags, 0)) try r.readInt(i32) else null } };
            },
            api.constructor_ids.updateUserTyping => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 1) != 0) return error.UnknownFlags;
                const user_id = try r.readInt(i64);
                const top = if (has(flags, 0)) try r.readInt(i32) else null;
                const action = try api.full.SendMessageAction.decodePrefix(&r, limits);
                break :blk switch (action) {
                    .sendMessageTypingAction => .{ .user_typing = .{
                        .user_id = user_id,
                        .top_msg_id = top,
                        .action = .typing,
                    } },
                    .sendMessageCancelAction => .{ .user_typing = .{
                        .user_id = user_id,
                        .top_msg_id = top,
                        .action = .cancel,
                    } },
                    else => blk_other: {
                        r = reader.*;
                        break :blk_other .{ .other = try response.Object(api.full.Update).decodePrefix(
                            &r,
                            limits,
                        ) };
                    },
                };
            },
            api.constructor_ids.updateUserStatus => .{ .user_status = .{ .user_id = try r.readInt(i64), .status = try api.full.UserStatus.decodePrefix(&r, limits) } },
            api.constructor_ids.updateMessagePoll => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 7) != 0) return error.UnknownFlags;
                break :blk .{ .message_poll = .{
                    .flags = flags,
                    .peer = if (has(flags, 1)) try Peer.decodePrefix(&r, limits) else null,
                    .msg_id = if (has(flags, 1)) try r.readInt(i32) else null,
                    .top_msg_id = if (has(flags, 2)) try r.readInt(i32) else null,
                    .poll_id = try r.readInt(i64),
                    .poll = if (has(flags, 0))
                        try response.Object(api.full.Poll).decodePrefix(&r, limits)
                    else
                        null,
                    .results = try response.Object(api.full.PollResults).decodePrefix(&r, limits),
                } };
            },
            api.constructor_ids.updateMessagePollVote => .{ .message_poll_vote = .{
                .poll_id = try r.readInt(i64),
                .peer = try Peer.decodePrefix(&r, limits),
                .options = try Vector([]const u8).decodePrefix(&r, limits),
                .positions = try Vector(i32).decodePrefix(&r, limits),
                .qts = try r.readInt(i32),
            } },
            api.constructor_ids.updateMessageReactions => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 3) != 0) return error.UnknownFlags;
                break :blk .{ .message_reactions = .{
                    .flags = flags,
                    .peer = try Peer.decodePrefix(&r, limits),
                    .msg_id = try r.readInt(i32),
                    .top_msg_id = if (has(flags, 0)) try r.readInt(i32) else null,
                    .saved_peer_id = if (has(flags, 1)) try Peer.decodePrefix(&r, limits) else null,
                    .reactions = try response.Object(api.full.MessageReactions).decodePrefix(
                        &r,
                        limits,
                    ),
                } };
            },
            api.constructor_ids.updateBotMessageReaction => .{ .bot_message_reaction = .{
                .peer = try Peer.decodePrefix(&r, limits),
                .msg_id = try r.readInt(i32),
                .date = try r.readInt(i32),
                .actor = try Peer.decodePrefix(&r, limits),
                .old_reactions = try Vector(api.full.Reaction).decodePrefix(&r, limits),
                .new_reactions = try Vector(api.full.Reaction).decodePrefix(&r, limits),
                .qts = try r.readInt(i32),
            } },
            api.constructor_ids.updateBotMessageReactions => .{ .bot_message_reactions = .{
                .peer = try Peer.decodePrefix(&r, limits),
                .msg_id = try r.readInt(i32),
                .date = try r.readInt(i32),
                .reactions = try Vector(api.full.ReactionCount).decodePrefix(&r, limits),
                .qts = try r.readInt(i32),
            } },
            api.constructor_ids.updateNewChannelMessage => .{ .new_channel_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateEditChannelMessage => .{ .edit_channel_message = .{ .message = try Message.decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateDeleteChannelMessages => .{ .delete_channel_messages = .{ .channel_id = try r.readInt(i64), .messages = try Vector(i32).decodePrefix(&r, limits), .pts = try r.readInt(i32), .pts_count = try r.readInt(i32) } },
            api.constructor_ids.updateChannelTooLong => blk: {
                const flags = try r.readInt(u32);
                if (flags & ~@as(u32, 7) != 0) return error.UnknownFlags;
                const channel_id = try r.readInt(i64);
                break :blk .{ .channel_too_long = .{
                    .channel_id = channel_id,
                    .pts = if (has(flags, 0)) try r.readInt(i32) else null,
                    .last_msg_id = if (has(flags, 1)) try r.readInt(i32) else null,
                    .last_msg_date = if (has(flags, 1)) try r.readInt(i32) else null,
                    .last_message = if (has(flags, 2)) try Message.decodePrefix(&r, limits) else null,
                } };
            },
            api.constructor_ids.updateChannel => .{ .channel = .{ .channel_id = try r.readInt(i64) } },
            else => blk: {
                r.position -= 4; // Restore the tag for the generated decoder.
                break :blk .{ .other = try response.Object(api.full.Update).decodePrefix(
                    &r,
                    limits,
                ) };
            },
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
    entities: ?Vector(api.full.MessageEntity),
    ttl_period: ?i32,
};

pub const Updates = union(enum) {
    too_long,
    short_sent_message: struct {
        out: bool,
        id: i32,
        pts: i32,
        pts_count: i32,
        date: i32,
        media: ?Media = null,
        entities: ?Vector(api.full.MessageEntity),
        ttl_period: ?i32,
    },
    short_message: ShortMessage,
    /// user_id carries from_id; chat_id identifies the group.
    short_chat_message: ShortMessage,
    short: struct { update: Update, date: i32 },
    updates: Container,
    combined: Container,

    pub const Container = struct { updates: Vector(Update), users: Vector(api.full.User), chats: Vector(Chat), date: i32, seq_start: ?i32, seq: i32 };

    pub fn isConstructor(tag: u32) bool {
        return switch (tag) {
            api.constructor_ids.updatesTooLong, api.constructor_ids.updateShortSentMessage, api.constructor_ids.updateShortMessage, api.constructor_ids.updateShortChatMessage, api.constructor_ids.updateShort, api.constructor_ids.updates, api.constructor_ids.updatesCombined => true,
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
        if (tag == api.constructor_ids.updatesTooLong) return .too_long;
        if (tag == api.constructor_ids.updateShort) return .{ .short = .{ .update = try Update.decodePrefix(r, limits), .date = try r.readInt(i32) } };
        if (tag == api.constructor_ids.updates or tag == api.constructor_ids.updatesCombined) {
            const value: Container = .{
                .updates = try Vector(Update).decodePrefix(r, limits),
                .users = try Vector(api.full.User).decodePrefix(r, limits),
                .chats = try Vector(Chat).decodePrefix(r, limits),
                .date = try r.readInt(i32),
                .seq_start = if (tag == api.constructor_ids.updatesCombined) try r.readInt(i32) else null,
                .seq = try r.readInt(i32),
            };
            return if (tag == api.constructor_ids.updatesCombined) .{ .combined = value } else .{ .updates = value };
        }
        if (tag != api.constructor_ids.updateShortSentMessage and tag != api.constructor_ids.updateShortMessage and tag != api.constructor_ids.updateShortChatMessage) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        const common: u32 = 2 | 128 | (1 << 25);
        const allowed = if (tag == api.constructor_ids.updateShortSentMessage)
            common | (1 << 9)
        else
            common | 16 | 32 | 8192 | 2048 | 4 | 8;
        if (flags & ~allowed != 0) return error.UnknownFlags;
        const id = try r.readInt(i32);
        if (tag == api.constructor_ids.updateShortSentMessage) return .{ .short_sent_message = .{
            .out = has(flags, 1),
            .id = id,
            .pts = try r.readInt(i32),
            .pts_count = try r.readInt(i32),
            .date = try r.readInt(i32),
            .media = if (has(flags, 9)) try decodeMedia(r, limits) else null,
            .entities = if (has(flags, 7)) try Vector(api.full.MessageEntity).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        } };
        const value: ShortMessage = .{
            .out = has(flags, 1),
            .mentioned = has(flags, 4),
            .media_unread = has(flags, 5),
            .silent = has(flags, 13),
            .id = id,
            .user_id = try r.readInt(i64),
            .chat_id = if (tag == api.constructor_ids.updateShortChatMessage) try r.readInt(i64) else null,
            .message = try r.readString(limits.max_string_bytes),
            .pts = try r.readInt(i32),
            .pts_count = try r.readInt(i32),
            .date = try r.readInt(i32),
            .fwd_from = if (has(flags, 2)) try ForwardHeader.decode(r, limits) else null,
            .via_bot_id = if (has(flags, 11)) try r.readInt(i64) else null,
            .reply_to = if (has(flags, 3)) try ReplyHeader.decode(r, limits) else null,
            .entities = if (has(flags, 7)) try Vector(api.full.MessageEntity).decodePrefix(r, limits) else null,
            .ttl_period = if (has(flags, 25)) try r.readInt(i32) else null,
        };
        return if (tag == api.constructor_ids.updateShortChatMessage) .{ .short_chat_message = value } else .{ .short_message = value };
    }
};
