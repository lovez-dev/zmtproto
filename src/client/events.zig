//! Synchronous, allocation-free views of decoded Telegram updates.

const std = @import("std");
const full = @import("zmtproto").api.full;
const message_limits = @import("zmtproto").api.messages.response_limits;
const updates = @import("zmtproto").api.updates;
const sync = @import("zmtproto").api.update_sync;
const ChannelPage = @import("zmtproto").api.channel_sync.Difference.Page;
const Source = @import("media_source.zig").Source;

fn messageSender(value: *const updates.TextMessage) ?updates.Peer {
    // An incoming private message may omit from_id when the peer identifies the sender.
    if (!value.out and value.peer_id == .user) return value.from_id orelse value.peer_id;
    return value.from_id;
}

/// A new or edited text message. The peer identifies the dialog, not necessarily the author.
pub const Text = struct {
    id: i32,
    peer: updates.Peer,
    sender: ?updates.Peer,
    date: i32,
    text: []const u8,
    entities: ?full.Vector(full.MessageEntity) = null,
    outgoing: bool,
    edited: bool,

    fn fromMessage(value: *const updates.TextMessage, edited: bool) Text {
        return .{
            .id = value.id,
            .peer = value.peer_id,
            .sender = messageSender(value),
            .date = value.date,
            .text = value.message,
            .entities = value.entities,
            .outgoing = value.out,
            .edited = edited,
        };
    }
};

/// Borrowed caption and nonempty media, including types with no downloadable file.
pub const Media = struct {
    id: i32,
    peer: updates.Peer,
    sender: ?updates.Peer,
    date: i32,
    caption: []const u8,
    entities: ?full.Vector(full.MessageEntity) = null,
    grouped_id: ?i64 = null,
    outgoing: bool,
    edited: bool,
    media: updates.Media,
    protected: bool = false,

    /// Copy the returned source into caller-owned storage before leaving the callback.
    pub fn source(self: Media) !Source {
        if (self.protected) return error.ProtectedMedia;
        return Source.fromMedia(try self.media.value());
    }
};

/// Account deletions do not identify a dialog. The ID vector borrows the update.
pub const Delete = struct {
    channel_id: ?i64,
    ids: full.Vector(i32),
};

/// Service actions borrow the update. Only an explicit from_id identifies the
/// sender. Users named by the action can be the subjects of a change.
pub const Service = struct {
    id: i32,
    peer: updates.Peer,
    sender: ?updates.Peer,
    saved_peer: ?updates.Peer = null,
    date: i32,
    outgoing: bool,
    edited: bool,
    reply_to: ?updates.ReplyHeader,
    ttl_period: ?i32 = null,
    action: full.MessageAction,

    fn fromMessage(value: *const updates.ServiceMessage, edited: bool) !Service {
        return .{
            .id = value.id,
            .peer = value.peer_id,
            .sender = value.from_id,
            .saved_peer = value.saved_peer_id,
            .date = value.date,
            .outgoing = value.out,
            .edited = edited,
            .reply_to = value.reply_to,
            .ttl_period = value.ttl_period,
            .action = switch (value.action) {
                .channel_create => |v| .{ .messageActionChannelCreate = .{ .title = v.title } },
                .set_messages_ttl => |v| .{ .messageActionSetMessagesTTL = .{
                    .flags = @intFromBool(v.auto_setting_from != null),
                    .period = v.period,
                    .auto_setting_from = v.auto_setting_from,
                } },
                .other => |v| try v.value(),
            },
        };
    }
};

/// Transient activity. Actions may contain borrowed draft text or interaction data.
pub const ChatAction = struct {
    peer: updates.Peer,
    sender: updates.Peer,
    top_msg_id: ?i32 = null,
    action: full.SendMessageAction,

    pub fn fromUpdate(item: *const updates.Update) !?ChatAction {
        switch (item.*) {
            .user_typing => |v| return private(v.user_id, v.top_msg_id, switch (v.action) {
                .typing => .{ .sendMessageTypingAction = .{} },
                .cancel => .{ .sendMessageCancelAction = .{} },
            }),
            .other => |object| {
                var reader: @import("zmtproto").tl.Reader = .{ .input = object.bytes };
                switch (try reader.readInt(u32)) {
                    ids.updateUserTyping, ids.updateChatUserTyping, ids.updateChannelUserTyping => {},
                    else => return null,
                }
                return switch (try object.value()) {
                    .updateUserTyping => |v| private(v.user_id, v.top_msg_id, v.action),
                    .updateChatUserTyping => |v| .{
                        .peer = .{ .chat = v.chat_id },
                        .sender = updates.Peer.fromTl(v.from_id),
                        .action = v.action,
                    },
                    .updateChannelUserTyping => |v| .{
                        .peer = .{ .channel = v.channel_id },
                        .sender = updates.Peer.fromTl(v.from_id),
                        .top_msg_id = v.top_msg_id,
                        .action = v.action,
                    },
                    else => unreachable,
                };
            },
            else => return null,
        }
    }

    fn private(id: i64, top: ?i32, action: full.SendMessageAction) ChatAction {
        return .{
            .peer = .{ .user = id },
            .sender = .{ .user = id },
            .top_msg_id = top,
            .action = action,
        };
    }
};

/// A borrowed message reaction update. Only actor changes identify the reacting peer.
/// Snapshots and aggregate counts can be repeated and replace prior display data.
pub const Reaction = union(enum) {
    snapshot: @FieldType(updates.Update, "message_reactions"),
    actor: @FieldType(updates.Update, "bot_message_reaction"),
    counts: @FieldType(updates.Update, "bot_message_reactions"),

    fn fromUpdate(item: *const updates.Update) ?Reaction {
        return switch (item.*) {
            .message_reactions => |v| .{ .snapshot = v },
            .bot_message_reaction => |v| .{ .actor = v },
            .bot_message_reactions => |v| .{ .counts = v },
            else => null,
        };
    }
};

/// Use the same per-item decision for preflight and event delivery. An old seq can
/// contain fresh account pts/qts. It cannot establish freshness for other items;
/// watched channel texts are published only from channel differences.
pub fn advanceLiveItem(
    state: *sync.State,
    item: updates.Update,
    sequence: sync.Decision,
) !sync.Decision {
    if (sequence == .gap) return .gap;
    return switch (try item.cursor()) {
        .pts => |v| sync.advancePts(state, v.pts, v.count),
        .qts => |v| sync.advanceQts(state, v),
        .none, .channel => sequence,
    };
}

/// An inclusive read boundary. Inbox refers to incoming messages read by this
/// account. Outbox is the server's read boundary for outgoing messages.
pub const Read = struct {
    peer: updates.Peer,
    direction: enum { inbox, outbox },
    max_id: i32,
    still_unread_count: ?i32 = null,
    top_msg_id: ?i32 = null,
    saved_peer_id: ?updates.Peer = null,

    pub fn fromUpdate(item: *const updates.Update) !?Read {
        switch (item.*) {
            .read_history_inbox => |v| return .{
                .peer = v.peer,
                .direction = .inbox,
                .max_id = v.max_id,
                .still_unread_count = v.still_unread_count,
                .top_msg_id = v.top_msg_id,
            },
            .read_history_outbox => |v| return .{
                .peer = v.peer,
                .direction = .outbox,
                .max_id = v.max_id,
            },
            .other => |object| {
                // Skip unrelated generated updates without decoding their payloads again.
                var reader: @import("zmtproto").tl.Reader = .{ .input = object.bytes };
                switch (try reader.readInt(u32)) {
                    ids.updateReadChannelInbox,
                    ids.updateReadChannelOutbox,
                    ids.updateReadChannelDiscussionInbox,
                    ids.updateReadChannelDiscussionOutbox,
                    ids.updateReadMonoForumInbox,
                    ids.updateReadMonoForumOutbox,
                    => return channelRead(try object.value()),
                    else => return null,
                }
            },
            else => return null,
        }
    }

    fn channelRead(value: @import("zmtproto").api.full.Update) ?Read {
        return switch (value) {
            .updateReadChannelInbox => |v| .{
                .peer = .{ .channel = v.channel_id },
                .direction = .inbox,
                .max_id = v.max_id,
                .still_unread_count = v.still_unread_count,
            },
            .updateReadChannelOutbox => |v| .{
                .peer = .{ .channel = v.channel_id },
                .direction = .outbox,
                .max_id = v.max_id,
            },
            inline .updateReadChannelDiscussionInbox,
            .updateReadChannelDiscussionOutbox,
            => |v, tag| .{
                .peer = .{ .channel = v.channel_id },
                .direction = if (tag == .updateReadChannelDiscussionInbox) .inbox else .outbox,
                .max_id = v.read_max_id,
                .top_msg_id = v.top_msg_id,
            },
            inline .updateReadMonoForumInbox, .updateReadMonoForumOutbox => |v, tag| .{
                .peer = .{ .channel = v.channel_id },
                .direction = if (tag == .updateReadMonoForumInbox) .inbox else .outbox,
                .max_id = v.read_max_id,
                .saved_peer_id = updates.Peer.fromTl(v.saved_peer_id),
            },
            else => null,
        };
    }
};

/// A borrowed draft snapshot. A draftMessageEmpty clears the previous draft.
pub const Draft = struct {
    peer: updates.Peer,
    top_msg_id: ?i32,
    saved_peer_id: ?updates.Peer,
    draft: full.DraftMessage,

    pub fn fromUpdate(item: *const updates.Update) !?Draft {
        if (item.* != .other) return null;
        var reader: @import("zmtproto").tl.Reader = .{ .input = item.other.bytes };
        if (try reader.readInt(u32) != ids.updateDraftMessage) return null;
        const value = (try item.other.value()).updateDraftMessage;
        return .{
            .peer = updates.Peer.fromTl(value.peer),
            .top_msg_id = value.top_msg_id,
            .saved_peer_id = if (value.saved_peer_id) |peer| updates.Peer.fromTl(peer) else null,
            .draft = value.draft,
        };
    }
};

/// Data is opaque and untrusted. Copy any bytes needed after dispatch.
pub const Callback = struct {
    query_id: i64,
    user_id: i64,
    chat_instance: i64,
    data: ?[]const u8,
    game_short_name: ?[]const u8,
    target: union(enum) {
        message: struct { peer: updates.Peer, id: i32 },
        inline_message: full.InputBotInlineMessageID,
    },
};

/// An account-qts participant change. The actor can differ from the affected user.
/// Participant records and invite details borrow the current update.
pub const Member = struct {
    peer: updates.Peer,
    actor_id: i64,
    user_id: i64,
    qts: i32,
    change: union(enum) {
        chat: @FieldType(full.Update, "updateChatParticipant"),
        channel: @FieldType(full.Update, "updateChannelParticipant"),
    },

    pub fn fromUpdate(item: *const updates.Update) !?Member {
        if (item.* != .other) return null;
        var reader: @import("zmtproto").tl.Reader = .{ .input = item.other.bytes };
        const change: @FieldType(Member, "change") = switch (try reader.readInt(u32)) {
            ids.updateChatParticipant => .{
                .chat = (try item.other.value()).updateChatParticipant,
            },
            ids.updateChannelParticipant => .{
                .channel = (try item.other.value()).updateChannelParticipant,
            },
            else => return null,
        };
        return switch (change) {
            inline else => |v, tag| .{
                .peer = if (tag == .chat) .{ .chat = v.chat_id } else .{ .channel = v.channel_id },
                .actor_id = v.actor_id,
                .user_id = v.user_id,
                .qts = v.qts,
                .change = change,
            },
        };
    }
};

/// A Bot request or a replaceable queue snapshot. A snapshot has no single requester.
pub const JoinRequest = union(enum) {
    request: @FieldType(full.Update, "updateBotChatInviteRequester"),
    pending: @FieldType(full.Update, "updatePendingJoinRequests"),

    pub fn fromUpdate(item: *const updates.Update) !?JoinRequest {
        if (item.* != .other) return null;
        var reader: @import("zmtproto").tl.Reader = .{ .input = item.other.bytes };
        return switch (try reader.readInt(u32)) {
            ids.updateBotChatInviteRequester => .{
                .request = (try item.other.value()).updateBotChatInviteRequester,
            },
            ids.updatePendingJoinRequests => .{
                .pending = (try item.other.value()).updatePendingJoinRequests,
            },
            else => null,
        };
    }

    pub fn peer(self: JoinRequest) updates.Peer {
        return switch (self) {
            inline else => |v| updates.Peer.fromTl(v.peer),
        };
    }

    pub fn requesterId(self: JoinRequest) ?i64 {
        return switch (self) {
            .request => |v| v.user_id,
            .pending => null,
        };
    }
};

pub const InlineQuery = @FieldType(full.Update, "updateBotInlineQuery");

pub const Poll = union(enum) {
    results: @FieldType(updates.Update, "message_poll"),
    vote: @FieldType(updates.Update, "message_poll_vote"),
};

const SkippedUpdates = std.bit_set.Static(message_limits.max_vector_items);

// Pages can omit counters and list them out of order. Sort positions only,
// keeping the first occurrence in wire order for each independent stream.
fn repeatedUpdates(page: anytype, previous_pts: ?i32, previous_qts: i32) !SkippedUpdates {
    const channel = @TypeOf(page) == ChannelPage;
    const Position = struct {
        value: i32,
        index: u16,
        qts: bool,

        fn before(_: void, a: @This(), b: @This()) bool {
            if (a.qts != b.qts) return a.qts;
            if (a.value == b.value) return a.index < b.index;
            return a.value < b.value;
        }
    };
    if (!channel and (previous_qts < 0 or page.state.qts < previous_qts))
        return error.InvalidUpdateState;
    const final_pts = if (channel) page.pts else page.state.pts;
    if (previous_pts) |pts| {
        if (pts < 0 or final_pts < pts) return error.InvalidUpdateState;
    }
    var positions: [message_limits.max_vector_items]Position = undefined;
    if (page.other_updates.count > positions.len) return error.LengthLimit;
    var skipped: SkippedUpdates = .empty;
    var count: usize = 0;
    var items = page.other_updates.iterator();
    var index: u32 = 0;
    while (try items.next()) |item| : (index += 1) {
        const cursor = try item.cursor();
        const value, const previous = switch (cursor) {
            .none => continue,
            .qts => |qts| blk: {
                if (channel) {
                    // The raw channel page retains account hints for global recovery.
                    skipped.set(index);
                    continue;
                }
                if (qts < 0 or qts > page.state.qts) return error.InvalidUpdateState;
                break :blk .{ qts, previous_qts };
            },
            inline .pts, .channel => |v, tag| blk: {
                if ((tag == .channel) != channel or previous_pts == null) continue;
                if (v.pts < 0 or v.count < 0 or v.pts > final_pts)
                    return error.InvalidUpdateState;
                // Multiple snapshots can share a counter without advancing it.
                if (v.count == 0) continue;
                break :blk .{ v.pts, previous_pts.? };
            },
        };
        if (value <= previous) {
            skipped.set(index);
            continue;
        }
        positions[count] = .{ .value = value, .index = @intCast(index), .qts = cursor == .qts };
        count += 1;
    }
    if (count < 2) return skipped;
    std.mem.sortUnstable(Position, positions[0..count], {}, Position.before);
    for (positions[1..count], 0..) |position, i| {
        const prior = positions[i];
        if (prior.qts == position.qts and prior.value == position.value) skipped.set(position.index);
    }
    return skipped;
}

pub const Handlers = struct {
    context: ?*anyopaque = null,
    on_updates: ?*const fn (?*anyopaque, updates.Updates) anyerror!void = null,
    /// Authoritative catch-up page, delivered before its typed callbacks in follow().
    on_difference: ?*const fn (?*anyopaque, sync.Difference.Page) anyerror!void = null,
    /// Watched channel ID and its authoritative borrowed page, before typed events.
    on_channel_difference: ?*const fn (?*anyopaque, i64, ChannelPage) anyerror!void = null,
    on_text: ?*const fn (?*anyopaque, Text) anyerror!void = null,
    on_media: ?*const fn (?*anyopaque, Media) anyerror!void = null,
    on_delete: ?*const fn (?*anyopaque, Delete) anyerror!void = null,
    on_service: ?*const fn (?*anyopaque, Service) anyerror!void = null,
    on_chat_action: ?*const fn (?*anyopaque, ChatAction) anyerror!void = null,
    on_member: ?*const fn (?*anyopaque, Member) anyerror!void = null,
    on_join_request: ?*const fn (?*anyopaque, JoinRequest) anyerror!void = null,
    /// Reaction events have no channel pts. Even for watched channels they can
    /// arrive on the live stream or in the account difference.
    on_reaction: ?*const fn (?*anyopaque, Reaction) anyerror!void = null,
    /// Read boundaries can repeat across push and recovery. No implicit read RPC.
    on_read: ?*const fn (?*anyopaque, Read) anyerror!void = null,
    /// Draft snapshots can repeat across pushes, recovery and getAllDrafts.
    on_draft: ?*const fn (?*anyopaque, Draft) anyerror!void = null,
    on_callback: ?*const fn (?*anyopaque, Callback) anyerror!void = null,
    on_inline_query: ?*const fn (?*anyopaque, InlineQuery) anyerror!void = null,
    on_poll: ?*const fn (?*anyopaque, Poll) anyerror!void = null,

    fn hasMessageHandlers(self: Handlers) bool {
        return self.on_text != null or self.on_media != null or self.on_service != null;
    }

    fn hasTypedHandlers(self: Handlers) bool {
        return self.hasMessageHandlers() or self.on_delete != null or self.on_reaction != null or
            self.on_read != null or self.on_draft != null or self.on_poll != null or
            self.on_callback != null or self.on_inline_query != null or
            self.on_chat_action != null or self.on_member != null or self.on_join_request != null;
    }

    /// Deliver the original envelope once, then typed events in wire order. The first
    /// error stops dispatch. All slices borrow the input; copy them before retaining them.
    pub fn dispatch(self: Handlers, value: updates.Updates) !void {
        return self.dispatchLive(value, null);
    }

    /// A checked container may mix already committed and new updates. Keep the
    /// raw envelope intact but skip previously applied events when a cursor is supplied.
    pub fn dispatchLive(
        self: Handlers,
        value: updates.Updates,
        previous: ?sync.State,
    ) !void {
        return self.dispatchEnvelope(value, previous, &.{});
    }

    pub fn dispatchEnvelope(
        self: Handlers,
        value: updates.Updates,
        previous: ?sync.State,
        watched: []const i64,
    ) !void {
        if (self.on_updates) |callback| try callback(self.context, value);
        if (!self.hasTypedHandlers()) return;
        var cursor = previous;
        switch (value) {
            .short_message, .short_chat_message => |short| {
                const on_text = self.on_text orelse return;
                if (cursor) |*state| {
                    if (try sync.advancePts(state, short.pts, short.pts_count) != .apply) return;
                }
                // In short chats user_id is from_id, even on outgoing messages. In private
                // dialogs it is the other party, so it cannot identify an outgoing sender.
                const user: updates.Peer = .{ .user = short.user_id };
                const chat = value == .short_chat_message;
                const peer: updates.Peer = if (chat)
                    .{ .chat = short.chat_id orelse return error.MissingChatId }
                else
                    user;
                try on_text(self.context, .{
                    .id = short.id,
                    .peer = peer,
                    .sender = if (chat or !short.out) user else null,
                    .date = short.date,
                    .text = short.message,
                    .entities = short.entities,
                    .outgoing = short.out,
                    .edited = false,
                });
            },
            .short => |*short| {
                if (cursor) |*state| {
                    if (try sync.advanceUpdate(state, short.update) != .apply) return;
                }
                try self.emitUpdate(&short.update, watched);
            },
            .updates, .combined => |container| {
                var items = container.updates.iterator();
                const sequence = if (previous) |state|
                    try sync.beginEnvelope(state, value)
                else
                    .apply;
                while (try items.next()) |*item| {
                    if (cursor) |*state| {
                        if (try advanceLiveItem(state, item.*, sequence) != .apply) continue;
                    }
                    try self.emitUpdate(item, watched);
                }
            },
            .too_long, .short_sent_message => {},
        }
    }

    pub fn dispatchDifference(self: Handlers, page: sync.Difference.Page) !void {
        return self.dispatchGlobal(page, &.{});
    }

    /// Difference pages cannot replay Bot queries. Only expose those typed
    /// callbacks while ordered updates and the raw envelope are deferred.
    pub fn dispatchQueries(self: Handlers, value: updates.Updates, previous: sync.State) !void {
        const queries: Handlers = .{
            .context = self.context,
            .on_callback = self.on_callback,
            .on_inline_query = self.on_inline_query,
        };
        try queries.dispatchDuringGap(value, previous, &.{});
    }

    /// Preserve wire order for transient activity, Bot queries and channel
    /// messages without a dedicated recovery cursor.
    pub fn dispatchDuringGap(
        self: Handlers,
        value: updates.Updates,
        previous: sync.State,
        watched: []const i64,
    ) !void {
        const transient = self.on_callback != null or self.on_inline_query != null or
            self.on_chat_action != null;
        if (!transient and !self.hasMessageHandlers() and self.on_delete == null) return;
        const batch = switch (value) {
            .updates, .combined => |v| v,
            else => return,
        };
        if (try sync.beginEnvelope(previous, value) == .duplicate) return;
        var items = batch.updates.iterator();
        while (try items.next()) |*item| {
            switch (item.*) {
                .user_typing, .other => try self.emitTransient(item),
                .new_channel_message, .edit_channel_message, .delete_channel_messages => {
                    try self.emitUpdate(item, watched);
                },
                else => {},
            }
        }
    }

    pub fn dispatchGlobal(self: Handlers, page: sync.Difference.Page, watched: []const i64) !void {
        if (self.on_difference) |callback| try callback(self.context, page);
        try self.pageEvents(page, watched, null);
    }

    /// Validate the whole account page before exposing it. Only typed callbacks
    /// skip qts already committed or delivered earlier in this page.
    pub fn dispatchRecovered(
        self: Handlers,
        page: sync.Difference.Page,
        watched: []const i64,
        previous_qts: i32,
    ) !void {
        const skipped = try repeatedUpdates(page, null, previous_qts);
        if (self.on_difference) |callback| try callback(self.context, page);
        try self.pageEvents(page, watched, &skipped);
    }

    /// Check both account counters before invoking the raw and typed callbacks.
    pub fn dispatchAccountSince(
        self: Handlers,
        page: sync.Difference.Page,
        watched: []const i64,
        previous: sync.State,
    ) !void {
        const skipped = try repeatedUpdates(page, previous.pts, previous.qts);
        if (self.on_difference) |callback| try callback(self.context, page);
        try self.pageEvents(page, watched, &skipped);
    }

    pub fn dispatchChannel(self: Handlers, id: i64, page: ChannelPage) !void {
        if (self.on_channel_difference) |callback| try callback(self.context, id, page);
        try self.pageEvents(page, &.{}, null);
    }

    /// Apply the saved pts only to this channel. Account qts stay in the raw page.
    pub fn dispatchChannelSince(
        self: Handlers,
        id: i64,
        page: ChannelPage,
        previous_pts: i32,
    ) !void {
        const skipped = try repeatedUpdates(page, previous_pts, 0);
        if (self.on_channel_difference) |callback| try callback(self.context, id, page);
        try self.pageEvents(page, &.{}, &skipped);
    }

    fn emitTransient(self: Handlers, item: *const updates.Update) !void {
        if (self.on_chat_action) |callback| {
            if (try ChatAction.fromUpdate(item)) |event| return callback(self.context, event);
        }
        if (item.* != .other) return;
        if (self.on_callback != null or self.on_inline_query != null) {
            var reader: @import("zmtproto").tl.Reader = .{ .input = item.other.bytes };
            switch (try reader.readInt(u32)) {
                ids.updateBotInlineQuery => if (self.on_inline_query) |callback| {
                    return callback(self.context, (try item.other.value()).updateBotInlineQuery);
                },
                ids.updateBotCallbackQuery, ids.updateInlineBotCallbackQuery => {
                    const callback = self.on_callback orelse return;
                    switch (try item.other.value()) {
                        inline .updateBotCallbackQuery, .updateInlineBotCallbackQuery => |v, tag| {
                            return callback(self.context, .{
                                .query_id = v.query_id,
                                .user_id = v.user_id,
                                .chat_instance = v.chat_instance,
                                .data = v.data,
                                .game_short_name = v.game_short_name,
                                .target = if (tag == .updateBotCallbackQuery)
                                    .{ .message = .{
                                        .peer = updates.Peer.fromTl(v.peer),
                                        .id = v.msg_id,
                                    } }
                                else
                                    .{ .inline_message = v.msg_id },
                            });
                        },
                        else => unreachable,
                    }
                },
                else => {},
            }
        }
    }

    fn emitUpdate(self: Handlers, item: *const updates.Update, watched: []const i64) !void {
        if (self.on_poll) |callback| switch (item.*) {
            .message_poll => |v| return callback(self.context, .{ .results = v }),
            .message_poll_vote => |v| return callback(self.context, .{ .vote = v }),
            else => {},
        };
        if (item.* == .other or item.* == .user_typing) try self.emitTransient(item);
        if (self.on_member) |callback| {
            if (try Member.fromUpdate(item)) |event| return callback(self.context, event);
        }
        if (self.on_join_request) |callback| {
            if (try JoinRequest.fromUpdate(item)) |event| return callback(self.context, event);
        }
        if (self.on_read) |callback| {
            if (try Read.fromUpdate(item)) |event| return callback(self.context, event);
        }
        if (self.on_draft) |callback| {
            if (try Draft.fromUpdate(item)) |event| return callback(self.context, event);
        }
        if (self.on_reaction) |callback| {
            if (Reaction.fromUpdate(item)) |event| return callback(self.context, event);
        }
        switch (item.*) {
            inline .new_message,
            .edit_message,
            .new_channel_message,
            .edit_channel_message,
            => |*v| {
                const edited = item.* == .edit_message or item.* == .edit_channel_message;
                try self.emitMessage(&v.message, edited, watched);
            },
            .delete_messages => |v| if (self.on_delete) |callback| {
                try callback(self.context, .{ .channel_id = null, .ids = v.messages });
            },
            .delete_channel_messages => |v| if (self.on_delete) |callback| {
                if (std.mem.indexOfScalar(i64, watched, v.channel_id) != null) return;
                try callback(self.context, .{ .channel_id = v.channel_id, .ids = v.messages });
            },
            else => {},
        }
    }

    fn emitMessage(
        self: Handlers,
        message: *const updates.Message,
        edited: bool,
        watched: []const i64,
    ) !void {
        if (watched.len != 0) {
            const peer = switch (message.*) {
                .empty => return,
                inline else => |*v| v.peer_id,
            };
            if (peer == .channel and std.mem.indexOfScalar(i64, watched, peer.channel) != null)
                return;
        }
        switch (message.*) {
            .empty => {},
            .service => |*v| if (self.on_service) |callback| {
                try callback(self.context, try Service.fromMessage(v, edited));
            },
            .text => |*v| if (self.on_text) |callback| {
                try callback(self.context, Text.fromMessage(v, edited));
            },
            .media => |*v| if (self.on_media) |callback| {
                try callback(self.context, .{
                    .id = v.id,
                    .peer = v.peer_id,
                    .sender = messageSender(v),
                    .date = v.date,
                    .caption = v.message,
                    .entities = v.entities,
                    .grouped_id = v.grouped_id,
                    .outgoing = v.out,
                    .edited = edited,
                    .media = v.media orelse return error.UnsupportedMedia,
                    .protected = Source.isProtected(v.*),
                });
            },
        }
    }

    fn pageEvents(
        self: Handlers,
        page: anytype,
        watched: []const i64,
        skipped: ?*const SkippedUpdates,
    ) !void {
        if (!self.hasTypedHandlers()) return;
        if (self.hasMessageHandlers()) {
            var messages = page.new_messages.iterator();
            while (try messages.next()) |*message| {
                try self.emitMessage(message, false, watched);
            }
        }
        var others = page.other_updates.iterator();
        var index: usize = 0;
        while (try others.next()) |*item| : (index += 1) {
            if (skipped) |mask| if (mask.isSet(index)) continue;
            // Channel pts cannot commit account qts. Keep these hints in the raw
            // page and deliver their typed callbacks through account recovery.
            if (@TypeOf(page) == ChannelPage and skipped == null and try item.cursor() == .qts)
                continue;
            try self.emitUpdate(item, watched);
        }
    }
};

const Recorder = struct {
    envelopes: usize = 0,
    texts: [4]Text = undefined,
    count: usize = 0,
    reject_envelope: bool = false,
    reject_text: ?usize = null,

    fn handlers(self: *Recorder) Handlers {
        return .{ .context = self, .on_updates = onUpdates, .on_text = onText };
    }

    fn onUpdates(context: ?*anyopaque, value: updates.Updates) !void {
        const self: *Recorder = @ptrCast(@alignCast(context.?));
        self.envelopes += 1;
        if (self.reject_envelope) return error.EnvelopeRejected;
        if (value == .combined) try std.testing.expectEqual(6, value.combined.seq_start.?);
    }

    fn onText(context: ?*anyopaque, event: Text) !void {
        const self: *Recorder = @ptrCast(@alignCast(context.?));
        try std.testing.expect(self.envelopes > 0);
        if (self.count == self.texts.len) return error.UnexpectedText;
        self.texts[self.count] = event;
        self.count += 1;
        if (self.count == self.reject_text) return error.TextRejected;
    }
};

test "short messages distinguish the private dialog from the group sender" {
    var short: updates.ShortMessage = .{
        .out = false,
        .mentioned = false,
        .media_unread = false,
        .silent = false,
        .id = 42,
        .user_id = 100,
        .message = "hello",
        .pts = 1,
        .pts_count = 1,
        .date = 1000,
        .fwd_from = null,
        .via_bot_id = null,
        .reply_to = null,
        .entities = null,
        .ttl_period = null,
    };
    var record: Recorder = .{};
    const handlers = record.handlers();
    try handlers.dispatch(.{ .short_message = short });
    short.out = true;
    try handlers.dispatch(.{ .short_message = short });
    short.chat_id = 200;
    try handlers.dispatch(.{ .short_chat_message = short });

    try std.testing.expectEqual(3, record.envelopes);
    try std.testing.expectEqual(3, record.count);
    const texts = record.texts;
    try std.testing.expectEqual(100, texts[0].peer.user);
    try std.testing.expectEqual(100, texts[0].sender.?.user);
    try std.testing.expect(!texts[0].outgoing and !texts[0].edited);
    try std.testing.expect(texts[0].text.ptr == short.message.ptr);
    try std.testing.expectEqual(100, texts[1].peer.user);
    try std.testing.expect(texts[1].outgoing and texts[1].sender == null);
    try std.testing.expectEqual(200, texts[2].peer.chat);
    try std.testing.expectEqual(100, texts[2].sender.?.user);
    try std.testing.expect(texts[2].outgoing);

    const previous: sync.State = .{
        .pts = short.pts,
        .date = short.date,
        .qts = 0,
        .seq = 0,
        .unread_count = 0,
    };
    try handlers.dispatchLive(.{ .short_chat_message = short }, previous);
    short.chat_id = null;
    try handlers.dispatchLive(.{ .short_message = short }, previous);
    try std.testing.expectEqual(5, record.envelopes);
    try std.testing.expectEqual(3, record.count);
}

test "service events preserve compact and generated actions, pin targets and explicit senders" {
    const Capture = struct {
        count: usize = 0,
        fn receive(raw: ?*anyopaque, event: Service) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(77, event.peer.channel);
            try std.testing.expectEqual(1000, event.date);
            try std.testing.expectEqual(self.count == 4, event.edited);
            try std.testing.expectEqual(self.count == 3, event.outgoing);
            if (event.outgoing) {
                try std.testing.expectEqual(8, event.sender.?.user);
            } else try std.testing.expect(event.sender == null);
            switch (self.count) {
                0 => try std.testing.expectEqualStrings(
                    "title",
                    event.action.messageActionChannelCreate.title,
                ),
                1, 2 => {
                    const ttl = event.action.messageActionSetMessagesTTL;
                    try std.testing.expectEqual(self.count - 1, ttl.flags);
                    try std.testing.expectEqual(60, ttl.period);
                    try std.testing.expectEqual(
                        @as(?i64, if (self.count == 2) 7 else null),
                        ttl.auto_setting_from,
                    );
                },
                3 => {
                    try std.testing.expect(event.action == .messageActionPinMessage);
                    try std.testing.expectEqual(55, event.reply_to.?.message.message_id.?);
                },
                4 => try std.testing.expectEqual(
                    false,
                    event.action.messageActionTopicEdit.closed.?,
                ),
                else => return error.UnexpectedService,
            }
            self.count += 1;
        }
    };
    var capture: Capture = .{};
    const handlers: Handlers = .{ .context = &capture, .on_service = Capture.receive };
    const actions = [_]full.MessageAction{
        .{ .messageActionChannelCreate = .{ .title = "title" } },
        .{ .messageActionSetMessagesTTL = .{ .flags = 0, .period = 60 } },
        .{ .messageActionSetMessagesTTL = .{
            .flags = 1,
            .period = 60,
            .auto_setting_from = 7,
        } },
        .messageActionPinMessage,
        .{ .messageActionTopicEdit = .{ .flags = 4, .closed = false } },
    };
    for (actions, 0..) |action, i| {
        const pin = action == .messageActionPinMessage;
        const message: full.Message = .{ .messageService = .{
            .flags = if (pin) (1 << 8) | (1 << 3) | (1 << 1) else 0,
            .id = @intCast(80 + i),
            .out = pin,
            .from_id = if (pin) .{ .peerUser = .{ .user_id = 8 } } else null,
            .peer_id = .{ .peerChannel = .{ .channel_id = 77 } },
            .date = 1000,
            .reply_to = if (pin) .{ .messageReplyHeader = .{
                .flags = 1 << 4,
                .reply_to_msg_id = 55,
            } } else null,
            .action = action,
        } };
        const update: full.Update = if (i == 4)
            .{ .updateEditChannelMessage = .{ .message = message, .pts = 25, .pts_count = 1 } }
        else
            .{ .updateNewChannelMessage = .{
                .message = message,
                .pts = @intCast(21 + i),
                .pts_count = 1,
            } };
        var bytes: [256]u8 = undefined;
        var writer: @import("zmtproto").tl.Writer = .{ .output = &bytes };
        try writer.writeInt(u32, ids.updateShort);
        try update.encode(&writer);
        try writer.writeInt(i32, 1001);
        const envelope = try updates.Updates.decode(try writer.written(), .{});
        try handlers.dispatchEnvelope(envelope, null, &.{77});
        try std.testing.expectEqual(i, capture.count);
        try handlers.dispatch(envelope);
        try std.testing.expectEqual(i + 1, capture.count);
    }
}

test "short deletions respect the supplied pts without filtering raw envelopes" {
    const Capture = struct {
        fn deleted(raw: ?*anyopaque, event: Delete) !void {
            const record: *Recorder = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(event.channel_id == null);
            record.count += 1;
        }
    };
    var record: Recorder = .{};
    var handlers = record.handlers();
    handlers.on_delete = Capture.deleted;
    const previous: sync.State = .{
        .pts = 10,
        .date = 1000,
        .qts = 0,
        .seq = 0,
        .unread_count = 0,
    };
    const messages = try full.Vector(i32).fromSlice(&.{42}, .{});
    for ([_]i32{ 10, 12, 11 }) |pts| {
        try handlers.dispatchLive(.{ .short = .{
            .date = 1001,
            .update = .{ .delete_messages = .{ .messages = messages, .pts = pts, .pts_count = 1 } },
        } }, previous);
        try std.testing.expectEqual(@as(usize, @intFromBool(pts == 11)), record.count);
    }
    try std.testing.expectEqual(3, record.envelopes);
}

const ids = @import("zmtproto").api.constructor_ids;

/// During Bot verification each receive overwrites the previous wire views.
/// Keep only subscribed queries that cannot be recovered from a difference.
pub const RestoreQueries = struct {
    const tl = @import("zmtproto").tl;
    handlers: Handlers,
    previous: ?sync.State = null,
    failed: ?*bool = null,
    writer: tl.Writer,

    pub fn collect(self: *RestoreQueries, value: updates.Updates) !void {
        if (self.handlers.on_callback == null and self.handlers.on_inline_query == null) return;
        // A failed verification must never expose the prefix that happened to fit.
        errdefer self.writer.position = 0;
        switch (value) {
            .short => |*short| try self.append(&short.update),
            .updates, .combined => |batch| {
                if (self.previous) |state| {
                    if (try sync.beginEnvelope(state, value) == .duplicate) return;
                }
                var items = batch.updates.iterator();
                while (try items.next()) |*item| try self.append(item);
            },
            else => {},
        }
    }

    fn append(self: *RestoreQueries, item: *const updates.Update) !void {
        if (item.* != .other) return;
        var reader: tl.Reader = .{ .input = item.other.bytes };
        switch (try reader.readInt(u32)) {
            ids.updateBotInlineQuery => if (self.handlers.on_inline_query == null) return,
            ids.updateBotCallbackQuery,
            ids.updateInlineBotCallbackQuery,
            => if (self.handlers.on_callback == null) return,
            else => return,
        }
        try self.writer.writeBytes(item.other.bytes);
    }

    pub fn deliver(self: *RestoreQueries) !void {
        errdefer if (self.failed) |failed| {
            failed.* = true;
        };
        var reader: tl.Reader = .{ .input = try self.writer.written() };
        while (reader.position < reader.input.len) {
            const bytes = try reader.readBytes(reader.input.len);
            const item: updates.Update = .{ .other = .{
                .bytes = bytes,
                .limits = message_limits,
            } };
            try self.handlers.emitUpdate(&item, &.{});
        }
    }
};

fn mixedUpdates(storage: []u8, tag: u32) !updates.Updates {
    var writer: @import("zmtproto").tl.Writer = .{ .output = storage };
    try writer.writeInt(u32, tag);
    const tags = [_]u32{
        ids.updateNewMessage,
        ids.updateNewMessage, // Media caption, not a text event.
        ids.updateEditMessage,
        ids.updateNewChannelMessage,
        ids.updateEditChannelMessage,
    };
    try writer.writeVectorHeader(tags.len);
    for (tags, 1..) |update, id| {
        const channel = id >= 4;
        const media = id == 2;
        const outgoing = id == 3;
        const from = id == 5;
        var flags: u32 = 0;
        if (media) flags |= 1 << 9;
        if (outgoing) flags |= 1 << 1;
        if (from) flags |= 1 << 8;
        try writer.writeInt(u32, update);
        try writer.writeInt(u32, ids.message);
        try writer.writeInt(u32, flags);
        try writer.writeInt(u32, 0); // flags2
        try writer.writeInt(i32, @intCast(id));
        if (from) {
            try writer.writeInt(u32, ids.peerUser);
            try writer.writeInt(i64, 100);
        }
        try writer.writeInt(u32, if (channel) ids.peerChannel else ids.peerUser);
        try writer.writeInt(i64, 200);
        try writer.writeInt(i32, 1000);
        try writer.writeString("hello");
        if (media) try writer.writeInt(u32, ids.messageMediaUnsupported);
        try writer.writeInt(i32, @intCast(id)); // pts
        try writer.writeInt(i32, 1); // pts_count
    }
    try writer.writeVectorHeader(0); // users
    try writer.writeVectorHeader(0); // chats
    try writer.writeInt(i32, 1001);
    if (tag == ids.updatesCombined) try writer.writeInt(i32, 6);
    try writer.writeInt(i32, 7);
    return updates.Updates.decode(try writer.written(), .{});
}

test "checked delivery filters old global texts but preserves channel events and edits" {
    var storage: [512]u8 = undefined;
    const value = try mixedUpdates(&storage, ids.updates);
    var record: Recorder = .{};
    try record.handlers().dispatchLive(value, .{
        .pts = 2,
        .qts = 0,
        .date = 1000,
        .seq = 6,
        .unread_count = 0,
    });
    try std.testing.expectEqual(1, record.envelopes);
    try std.testing.expectEqual(3, record.count);
    try std.testing.expect(record.texts[0].id == 3 and record.texts[0].edited);
    try std.testing.expect(record.texts[1].id == 4 and record.texts[2].id == 5);
}

test "a repeated combined sequence with fresh pts does not replay channel texts" {
    var storage: [512]u8 = undefined;
    const value = try mixedUpdates(&storage, ids.updatesCombined);
    var record: Recorder = .{};
    try record.handlers().dispatchLive(value, .{
        .pts = 2,
        .qts = 0,
        .date = 1002,
        .seq = 7,
        .unread_count = 0,
    });
    try std.testing.expectEqual(1, record.envelopes);
    try std.testing.expectEqual(1, record.count);
    try std.testing.expect(record.texts[0].id == 3 and record.texts[0].edited);
}

test "full and combined updates preserve wire order and skip captions" {
    var storage: [512]u8 = undefined;
    for ([_]u32{ ids.updates, ids.updatesCombined }) |tag| {
        const value = try mixedUpdates(&storage, tag);
        var record: Recorder = .{};
        try record.handlers().dispatch(value);

        try std.testing.expectEqual(1, record.envelopes);
        try std.testing.expectEqual(4, record.count);
        const texts = record.texts;
        for (texts, [_]i32{ 1, 3, 4, 5 }) |event, id| {
            try std.testing.expectEqual(id, event.id);
            try std.testing.expectEqual(1000, event.date);
            try std.testing.expectEqualStrings("hello", event.text);
            try std.testing.expectEqual(id == 3 or id == 5, event.edited);
            try std.testing.expectEqual(id == 3, event.outgoing);
        }
        try std.testing.expectEqual(200, texts[0].sender.?.user);
        try std.testing.expect(texts[1].sender == null);
        try std.testing.expectEqual(200, texts[2].peer.channel);
        try std.testing.expect(texts[2].sender == null);
        try std.testing.expectEqual(100, texts[3].sender.?.user);
    }
}

test "short update dispatches its message but not mappings, sent receipts or gaps" {
    var storage: [512]u8 = undefined;
    const value = try mixedUpdates(&storage, ids.updates);
    var items = value.updates.updates.iterator();
    const first = (try items.next()).?;
    var record: Recorder = .{};
    const handlers = record.handlers();
    try handlers.dispatch(.{ .short = .{ .update = first, .date = 1001 } });
    try handlers.dispatch(.{ .short = .{
        .update = .{ .message_id = .{ .id = 1, .random_id = 2 } },
        .date = 1001,
    } });
    try handlers.dispatch(.{ .short_sent_message = .{
        .out = true,
        .id = 1,
        .pts = 2,
        .pts_count = 1,
        .date = 1001,
        .entities = null,
        .ttl_period = null,
    } });
    try handlers.dispatch(.too_long);

    try std.testing.expectEqual(4, record.envelopes);
    try std.testing.expectEqual(1, record.count);
    try std.testing.expect(record.texts[0].text.ptr == first.new_message.message.text.message.ptr);
}

test "dispatch stops at the first rejected envelope or text" {
    var storage: [512]u8 = undefined;
    const value = try mixedUpdates(&storage, ids.updates);
    var record: Recorder = .{ .reject_envelope = true };
    try std.testing.expectError(error.EnvelopeRejected, record.handlers().dispatch(value));
    try std.testing.expectEqual(1, record.envelopes);
    try std.testing.expectEqual(0, record.count);

    record = .{ .reject_text = 2 };
    try std.testing.expectError(error.TextRejected, record.handlers().dispatch(value));
    try std.testing.expectEqual(1, record.envelopes);
    try std.testing.expectEqual(2, record.count);
    try std.testing.expectEqual(3, record.texts[1].id);
}

fn updateBatch(storage: []u8, items: []const full.Update) !updates.Updates {
    var writer: @import("zmtproto").tl.Writer = .{ .output = storage };
    try writer.writeInt(u32, ids.updates);
    try writer.writeVectorHeader(items.len);
    for (items) |item| try item.encode(&writer);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 1000);
    try writer.writeInt(i32, 2);
    return updates.Updates.decode(try writer.written(), message_limits);
}

test "member changes and requests share qts with votes and reactions across duplicate seq" {
    const Log = struct {
        next: i32 = 2,
        snapshots: usize = 0,

        fn record(raw: ?*anyopaque, qts: i32) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(self.next, qts);
            self.next += 1;
        }

        fn member(raw: ?*anyopaque, event: Member) !void {
            try std.testing.expectEqual(7, event.peer.channel);
            try std.testing.expect(event.change.channel.via_chatlist);
            try std.testing.expect(event.change.channel.new_participant == null);
            try record(raw, event.qts);
        }

        fn join(raw: ?*anyopaque, event: JoinRequest) !void {
            try std.testing.expectEqual(7, event.peer().channel);
            if (event == .request) {
                try std.testing.expectEqual(12, event.requesterId().?);
                try std.testing.expect(event.request.query_id == null);
                return record(raw, event.request.qts);
            }
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expect(event.requesterId() == null);
            try std.testing.expectEqual(0, event.pending.requests_pending);
            self.snapshots += 1;
        }

        fn vote(raw: ?*anyopaque, event: Poll) !void {
            try record(raw, event.vote.qts);
        }

        fn reaction(raw: ?*anyopaque, event: Reaction) !void {
            try record(raw, event.counts.qts);
        }
    };
    const peer: full.Peer = .{ .peerChannel = .{ .channel_id = 7 } };
    const items = [_]full.Update{
        .{ .updateMessagePollVote = .{
            .poll_id = 1,
            .peer = .{ .peerUser = .{ .user_id = 12 } },
            .options = try full.Vector([]const u8).fromSlice(&.{}, .{}),
            .positions = try full.Vector(i32).fromSlice(&.{}, .{}),
            .qts = 2,
        } },
        .{ .updateChannelParticipant = .{
            .flags = 8,
            .via_chatlist = true,
            .channel_id = 7,
            .date = 999,
            .actor_id = 8,
            .user_id = 9,
            .qts = 3,
        } },
        .{ .updateBotMessageReactions = .{
            .peer = peer,
            .msg_id = 4,
            .date = 999,
            .reactions = try full.Vector(full.ReactionCount).fromSlice(&.{}, .{}),
            .qts = 4,
        } },
        .{ .updateBotChatInviteRequester = .{
            .flags = 0,
            .peer = peer,
            .date = 999,
            .user_id = 12,
            .about = "",
            .invite = .{ .chatInvitePublicJoinRequests = .{} },
            .qts = 5,
        } },
        .{ .updatePendingJoinRequests = .{
            .peer = peer,
            .requests_pending = 0,
            .recent_requesters = try full.Vector(i64).fromSlice(&.{}, .{}),
        } },
    };
    var bytes: [512]u8 = undefined;
    const batch = try updateBatch(&bytes, &items);
    var log: Log = .{};
    const handlers: Handlers = .{
        .context = &log,
        .on_member = Log.member,
        .on_join_request = Log.join,
        .on_poll = Log.vote,
        .on_reaction = Log.reaction,
    };
    var old: sync.State = .{ .pts = 10, .qts = 1, .date = 999, .seq = 2, .unread_count = 0 };
    try handlers.dispatchDuringGap(batch, old, &.{7});
    try std.testing.expectEqual(2, log.next);
    try handlers.dispatchEnvelope(batch, old, &.{7});
    try std.testing.expectEqual(6, log.next);
    try std.testing.expectEqual(0, log.snapshots);
    old.qts = 5;
    old.seq = 1;
    try handlers.dispatchEnvelope(batch, old, &.{7});
    try std.testing.expectEqual(1, log.snapshots);

    // The raw channel page may repeat account events alongside a fresh snapshot.
    try handlers.dispatchChannel(7, .{
        .final = true,
        .pts = 20,
        .timeout = null,
        .new_messages = try full.Vector(updates.Message).fromSlice(&.{}, .{}),
        .other_updates = batch.updates.updates,
        .chats = batch.updates.chats,
        .users = batch.updates.users,
    });
    try std.testing.expectEqual(2, log.snapshots);
    try std.testing.expectEqual(6, log.next);
}

test "chat actions preserve private threads, group senders and generated actions" {
    const Log = struct {
        calls: usize = 0,

        fn receive(raw: ?*anyopaque, event: ChatAction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.calls < 3) {
                try std.testing.expectEqual(7, event.peer.user);
                try std.testing.expectEqualDeep(event.peer, event.sender);
                try std.testing.expectEqual(33, event.top_msg_id.?);
            }
            switch (self.calls) {
                0 => try std.testing.expect(event.action == .sendMessageTypingAction),
                1 => try std.testing.expect(event.action == .sendMessageCancelAction),
                2 => try std.testing.expectEqualStrings(
                    "test",
                    event.action.sendMessageEmojiInteractionSeen.emoticon,
                ),
                3 => {
                    try std.testing.expectEqual(12, event.peer.chat);
                    try std.testing.expectEqual(7, event.sender.user);
                    try std.testing.expect(event.top_msg_id == null);
                    try std.testing.expect(event.action == .sendMessageRecordAudioAction);
                },
                4 => {
                    try std.testing.expectEqual(23, event.peer.channel);
                    try std.testing.expectEqual(24, event.sender.channel);
                    try std.testing.expectEqual(9, event.top_msg_id.?);
                    try std.testing.expectEqual(61, event.action.sendMessageUploadVideoAction.progress);
                },
                else => return error.UnexpectedActivity,
            }
            self.calls += 1;
        }
    };
    var log: Log = .{};
    const handlers: Handlers = .{ .context = &log, .on_chat_action = Log.receive };
    var storage: [512]u8 = undefined;
    const items = [_]full.Update{
        .{ .updateUserTyping = .{
            .flags = 1,
            .user_id = 7,
            .top_msg_id = 33,
            .action = .{ .sendMessageTypingAction = .{} },
        } },
        .{ .updateUserTyping = .{
            .flags = 1,
            .user_id = 7,
            .top_msg_id = 33,
            .action = .{ .sendMessageCancelAction = .{} },
        } },
        .{ .updateUserTyping = .{
            .flags = 1,
            .user_id = 7,
            .top_msg_id = 33,
            .action = .{ .sendMessageEmojiInteractionSeen = .{ .emoticon = "test" } },
        } },
        .{ .updateChatUserTyping = .{
            .chat_id = 12,
            .from_id = .{ .peerUser = .{ .user_id = 7 } },
            .action = .{ .sendMessageRecordAudioAction = .{} },
        } },
        .{ .updateChannelUserTyping = .{
            .flags = 1,
            .channel_id = 23,
            .top_msg_id = 9,
            .from_id = .{ .peerChannel = .{ .channel_id = 24 } },
            .action = .{ .sendMessageUploadVideoAction = .{ .progress = 61 } },
        } },
    };
    const batch = try updateBatch(&storage, &items);
    try handlers.dispatchEnvelope(batch, null, &.{23});
    try std.testing.expectEqual(items.len, log.calls);
    log.calls = 0;
    var it = batch.updates.updates.iterator();
    while (try it.next()) |item| {
        try handlers.dispatch(.{ .short = .{ .update = item, .date = 1000 } });
    }
    try std.testing.expectEqual(items.len, log.calls);
}

test "bot verification preserves the live decoder string limit for staged queries" {
    const Log = struct {
        const chars: [1500][3]u8 = @splat("字".*);
        const text = std.mem.asBytes(&chars);

        fn receive(raw: ?*anyopaque, event: InlineQuery) !void {
            const calls: *usize = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqualStrings(text, event.query);
            calls.* += 1;
        }
    };
    var calls: usize = 0;
    var storage: [5000]u8 = undefined;
    var staging: [5000]u8 = undefined;
    var pending: RestoreQueries = .{
        .handlers = .{ .context = &calls, .on_inline_query = Log.receive },
        .writer = .{ .output = &staging },
    };
    const batch = try updateBatch(&storage, &.{.{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = 7,
        .user_id = 3,
        .query = Log.text,
        .offset = "",
    } }});
    try pending.collect(batch);
    @memset(&storage, 0);
    try pending.deliver();
    try std.testing.expectEqual(1, calls);
}

test "bot verification discards all held queries if a later batch exceeds storage" {
    const Log = struct {
        fn unexpected(_: ?*anyopaque, _: InlineQuery) !void {
            return error.PartialDelivery;
        }
    };
    var storage: [256]u8 = undefined;
    const batch = try updateBatch(&storage, &.{.{ .updateBotInlineQuery = .{
        .flags = 0,
        .query_id = 7,
        .user_id = 3,
        .query = "query",
        .offset = "",
    } }});
    var staging: [128]u8 = undefined;
    var pending: RestoreQueries = .{
        .handlers = .{ .on_inline_query = Log.unexpected },
        .writer = .{ .output = &staging },
    };
    try pending.collect(batch);
    try std.testing.expect(pending.writer.position > 0);
    pending.writer.output = staging[0 .. 2 * pending.writer.position - 1];
    try std.testing.expectError(error.NoSpace, pending.collect(batch));
    try std.testing.expectEqual(0, pending.writer.position);
    try pending.deliver();
}

test "inline callback failure stops delivery before a later poll vote" {
    const Log = struct {
        fail: bool,
        calls: usize = 0,

        fn button(raw: ?*anyopaque, event: Callback) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(0, self.calls);
            try std.testing.expectEqual(-5, event.query_id);
            try std.testing.expectEqual(87, event.target.inline_message.inputBotInlineMessageID.id);
            try std.testing.expectEqualStrings("game", event.game_short_name.?);
            try std.testing.expect(event.data == null);
            self.calls += 1;
            if (self.fail) return error.CallbackRejected;
        }

        fn vote(raw: ?*anyopaque, event: Poll) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try std.testing.expectEqual(1, self.calls);
            try std.testing.expectEqual(40, event.vote.poll_id);
            try std.testing.expectEqual(10, event.vote.qts);
            self.calls += 1;
        }
    };
    var log: Log = .{ .fail = true };
    const handlers: Handlers = .{
        .context = &log,
        .on_callback = Log.button,
        .on_poll = Log.vote,
    };
    var storage: [512]u8 = undefined;
    const batch = try updateBatch(&storage, &.{
        .{ .updateInlineBotCallbackQuery = .{
            .flags = 2,
            .user_id = 9,
            .query_id = -5,
            .chat_instance = 100,
            .msg_id = .{ .inputBotInlineMessageID = .{
                .dc_id = 2,
                .id = 87,
                .access_hash = 17,
            } },
            .game_short_name = "game",
        } },
        .{ .updateMessagePollVote = .{
            .poll_id = 40,
            .peer = .{ .peerUser = .{ .user_id = 9 } },
            .options = try full.Vector([]const u8).fromSlice(&.{"a"}, .{}),
            .positions = try full.Vector(i32).fromSlice(&.{0}, .{}),
            .qts = 10,
        } },
    });
    try std.testing.expectError(error.CallbackRejected, handlers.dispatch(batch));
    try std.testing.expectEqual(1, log.calls);
    log = .{ .fail = false };
    try handlers.dispatch(batch);
    try std.testing.expectEqual(2, log.calls);
}

test "draft-only listeners receive topic and saved-peer snapshots and clears in order" {
    const Log = struct {
        items: [3]Draft = undefined,
        count: usize = 0,

        fn receive(raw: ?*anyopaque, value: Draft) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.count == self.items.len) return error.UnexpectedDraft;
            self.items[self.count] = value;
            self.count += 1;
        }
    };
    const channel: full.Peer = .{ .peerChannel = .{ .channel_id = 77 } };
    const items = [_]full.Update{
        .{ .updateDraftMessage = .{
            .flags = 1,
            .peer = channel,
            .top_msg_id = 31,
            .draft = .{ .draftMessage = .{ .flags = 0, .message = "topic", .date = 15 } },
        } },
        .{ .updateReadFeaturedStickers = .{} },
        .{ .updateDraftMessage = .{
            .flags = 1,
            .peer = channel,
            .top_msg_id = 31,
            .draft = .{ .draftMessageEmpty = .{ .flags = 1, .date = 16 } },
        } },
        .{ .updateDraftMessage = .{
            .flags = 2,
            .peer = .{ .peerUser = .{ .user_id = 42 } },
            .saved_peer_id = .{ .peerChat = .{ .chat_id = 43 } },
            .draft = .{ .draftMessage = .{ .flags = 0, .message = "saved", .date = 17 } },
        } },
    };
    var storage: [256]u8 = undefined;
    const value = try updateBatch(&storage, &items);
    var log: Log = .{};
    const handlers: Handlers = .{ .context = &log, .on_draft = Log.receive };
    try handlers.dispatchEnvelope(value, null, &.{77});
    try std.testing.expectEqual(3, log.count);
    for (log.items[0..2]) |event| {
        try std.testing.expectEqual(77, event.peer.channel);
        try std.testing.expectEqual(31, event.top_msg_id.?);
        try std.testing.expect(event.saved_peer_id == null);
    }
    try std.testing.expectEqualStrings("topic", log.items[0].draft.draftMessage.message);
    try std.testing.expectEqual(16, log.items[1].draft.draftMessageEmpty.date.?);
    try std.testing.expectEqual(42, log.items[2].peer.user);
    try std.testing.expect(log.items[2].top_msg_id == null);
    try std.testing.expectEqual(43, log.items[2].saved_peer_id.?.chat);
    try std.testing.expectEqualStrings("saved", log.items[2].draft.draftMessage.message);

    log.count = 0;
    try handlers.dispatchLive(value, .{
        .pts = 10,
        .qts = 0,
        .seq = 2,
        .date = 1000,
        .unread_count = 0,
    });
    try std.testing.expectEqual(0, log.count);
}

test "read-only listeners receive inbox, outbox and topic boundaries in order" {
    const zmt = @import("zmtproto");
    const Log = struct {
        items: [8]Read = undefined,
        count: usize = 0,

        fn receive(raw: ?*anyopaque, value: Read) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.count == self.items.len) return error.UnexpectedRead;
            self.items[self.count] = value;
            self.count += 1;
        }
    };

    const user: zmt.api.full.Peer = .{ .peerUser = .{ .user_id = 41 } };
    const items = [_]zmt.api.full.Update{
        .{ .updateReadHistoryInbox = .{
            .flags = 2,
            .peer = user,
            .top_msg_id = 3,
            .max_id = 11,
            .still_unread_count = 0,
            .pts = 10,
            .pts_count = 1,
        } },
        .{ .updateReadHistoryOutbox = .{ .peer = user, .max_id = 12, .pts = 11, .pts_count = 1 } },
        .{ .updateReadChannelInbox = .{
            .flags = 0,
            .channel_id = 77,
            .max_id = 13,
            .still_unread_count = 5,
            .pts = 55,
        } },
        .{ .updateReadChannelOutbox = .{ .channel_id = 77, .max_id = 14 } },
        .{ .updateReadChannelDiscussionInbox = .{
            .flags = 0,
            .channel_id = 77,
            .top_msg_id = 4,
            .read_max_id = 15,
        } },
        .{ .updateReadChannelDiscussionOutbox = .{
            .channel_id = 77,
            .top_msg_id = 4,
            .read_max_id = 16,
        } },
        .{ .updateReadMonoForumInbox = .{
            .channel_id = 78,
            .saved_peer_id = user,
            .read_max_id = 17,
        } },
        .{ .updateReadMonoForumOutbox = .{
            .channel_id = 78,
            .saved_peer_id = user,
            .read_max_id = 18,
        } },
        .{ .updateReadFeaturedStickers = .{} },
    };
    var storage: [512]u8 = undefined;
    const value = try updateBatch(&storage, &items);
    var log: Log = .{};
    const handlers: Handlers = .{ .context = &log, .on_read = Log.receive };
    try handlers.dispatchEnvelope(value, null, &.{77});
    try std.testing.expectEqual(8, log.count);
    for (log.items, 0..) |event, index| {
        try std.testing.expectEqual(@as(i32, @intCast(11 + index)), event.max_id);
        try std.testing.expectEqual(index % 2 == 0, event.direction == .inbox);
        if (index < 2) {
            try std.testing.expectEqual(41, event.peer.user);
        } else {
            try std.testing.expectEqual(@as(i64, if (index < 6) 77 else 78), event.peer.channel);
        }
    }
    try std.testing.expectEqual(0, log.items[0].still_unread_count.?);
    try std.testing.expectEqual(3, log.items[0].top_msg_id.?);
    try std.testing.expect(log.items[1].still_unread_count == null);
    try std.testing.expectEqual(5, log.items[2].still_unread_count.?);
    for (log.items[4..6]) |event| try std.testing.expectEqual(4, event.top_msg_id.?);
    for (log.items[6..]) |event| try std.testing.expectEqual(41, event.saved_peer_id.?.user);

    log.count = 0;
    try handlers.dispatchEnvelope(value, .{
        .pts = 10,
        .qts = 0,
        .seq = 2,
        .date = 1000,
        .unread_count = 0,
    }, &.{77});
    try std.testing.expectEqual(1, log.count);
    try std.testing.expectEqual(12, log.items[0].max_id);
}

test "watched channel reactions retain wire order and use account qts independently of seq" {
    const Log = struct {
        order: [4]u8 = undefined,
        count: usize = 0,
        reject: bool = false,

        fn append(raw: ?*anyopaque, mark: u8) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.count == self.order.len) return error.TooManyEvents;
            self.order[self.count] = mark;
            self.count += 1;
            if (self.reject) return error.ReactionRejected;
        }

        fn text(raw: ?*anyopaque, _: Text) !void {
            try append(raw, 't');
        }

        fn reaction(raw: ?*anyopaque, event: Reaction) !void {
            switch (event) {
                .snapshot => |v| {
                    try std.testing.expectEqual(77, v.peer.channel);
                    try std.testing.expectEqual(0, (try v.reactions.value()).results.count);
                    try append(raw, 's');
                },
                .actor => |v| {
                    try std.testing.expectEqual(23, v.actor.user);
                    var added = v.new_reactions.iterator();
                    const first = (try added.next()).?;
                    try std.testing.expectEqualStrings("👍", first.reactionEmoji.emoticon);
                    try append(raw, 'a');
                },
                .counts => |v| {
                    try std.testing.expectEqual(3, v.qts);
                    try append(raw, 'c');
                },
            }
        }
    };
    var storage: [512]u8 = undefined;
    var batch = (try mixedUpdates(&storage, ids.updates)).updates;
    var originals = batch.updates.iterator();
    var snapshot: [16]u8 = undefined;
    var writer: @import("zmtproto").tl.Writer = .{ .output = &snapshot };
    try writer.writeInt(u32, ids.messageReactions);
    try writer.writeInt(u32, 0);
    try writer.writeVectorHeader(0);
    const peer: updates.Peer = .{ .channel = 77 };
    const emoji = [_]full.Reaction{.{ .reactionEmoji = .{ .emoticon = "👍" } }};
    const items = [_]updates.Update{
        .{ .message_reactions = .{
            .flags = 0,
            .peer = peer,
            .msg_id = 12,
            .top_msg_id = null,
            .saved_peer_id = null,
            .reactions = .{ .bytes = &snapshot, .limits = .{} },
        } },
        (try originals.next()).?,
        .{ .bot_message_reaction = .{
            .peer = peer,
            .msg_id = 12,
            .date = 1000,
            .actor = .{ .user = 23 },
            .old_reactions = try full.Vector(full.Reaction).fromSlice(&.{}, .{}),
            .new_reactions = try full.Vector(full.Reaction).fromSlice(&emoji, .{}),
            .qts = 2,
        } },
        .{ .bot_message_reactions = .{
            .peer = peer,
            .msg_id = 12,
            .date = 1001,
            .reactions = try full.Vector(full.ReactionCount).fromSlice(&.{}, .{}),
            .qts = 3,
        } },
    };
    batch.updates = try full.Vector(updates.Update).fromSlice(&items, .{});
    const value: updates.Updates = .{ .updates = batch };
    var log: Log = .{};
    var handlers: Handlers = .{
        .context = &log,
        .on_reaction = Log.reaction,
        .on_text = Log.text,
    };
    try handlers.dispatchEnvelope(value, null, &.{77});
    try std.testing.expectEqualStrings("stac", log.order[0..log.count]);

    log = .{};
    handlers.on_text = null;
    try handlers.dispatchEnvelope(value, .{
        .pts = 1,
        .qts = 2,
        .seq = batch.seq,
        .date = 1001,
        .unread_count = 0,
    }, &.{77});
    try std.testing.expectEqualStrings("c", log.order[0..log.count]);

    log = .{};
    try handlers.dispatchChannel(77, .{
        .final = true,
        .pts = 10,
        .timeout = null,
        .new_messages = try full.Vector(updates.Message).fromSlice(&.{}, .{}),
        .other_updates = try full.Vector(updates.Update).fromSlice(
            &.{ items[0], items[2], items[3] },
            .{},
        ),
        .chats = batch.chats,
        .users = batch.users,
    });
    try std.testing.expectEqualStrings("s", log.order[0..log.count]);

    log = .{ .reject = true };
    handlers.on_text = Log.text;
    try std.testing.expectError(error.ReactionRejected, handlers.dispatch(value));
    try std.testing.expectEqualStrings("s", log.order[0..log.count]);
}
