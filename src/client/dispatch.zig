//! Ordered, allocation-free routing for the synchronous events.Handlers interface.

const std = @import("std");
const api = @import("zmtproto").api;
const events = @import("events.zig");
const Peer = api.updates.Peer;
const ChannelPage = api.channel_sync.Difference.Page;

/// Borrowed for one callback. Copy any payload needed after delivery.
pub const Event = union(enum) {
    updates: api.updates.Updates,
    difference: api.update_sync.Difference.Page,
    channel_difference: struct { id: i64, page: ChannelPage },
    text: events.Text,
    media: events.Media,
    delete: events.Delete,
    service: events.Service,
    chat_action: events.ChatAction,
    member: events.Member,
    join_request: events.JoinRequest,
    reaction: events.Reaction,
    read: events.Read,
    draft: events.Draft,
    callback: events.Callback,
    inline_query: events.InlineQuery,
    poll: events.Poll,

    pub fn peer(self: *const Event) ?Peer {
        return switch (self.*) {
            .channel_difference => |v| .{ .channel = v.id },
            inline .text, .media, .service, .chat_action, .member, .read, .draft => |v| v.peer,
            .join_request => |v| v.peer(),
            .delete => |v| if (v.channel_id) |id| .{ .channel = id } else null,
            .reaction => |v| switch (v) {
                inline else => |reaction| reaction.peer,
            },
            .callback => |v| if (v.target == .message) v.target.message.peer else null,
            .poll => |v| if (v == .results) v.results.peer else null,
            .updates, .difference, .inline_query => null,
        };
    }

    /// Membership changes identify the actor. Pending join counts have no sender.
    /// A poll vote identifies the voter, and carries no dialog identifier.
    pub fn sender(self: *const Event) ?Peer {
        return switch (self.*) {
            inline .text, .media, .service, .chat_action => |v| v.sender,
            .member => |v| .{ .user = v.actor_id },
            .join_request => |v| if (v.requesterId()) |id| .{ .user = id } else null,
            .reaction => |v| if (v == .actor) v.actor.actor else null,
            inline .callback, .inline_query => |v| .{ .user = v.user_id },
            .poll => |v| if (v == .vote) v.vote.peer else null,
            else => null,
        };
    }
};

pub const Direction = enum { incoming, outgoing };

/// All requested fields must be present and match. Raw envelopes and account
/// differences can contain many dialogs and therefore match only empty filters.
pub const Filter = struct {
    peer: ?Peer = null,
    sender: ?Peer = null,
    /// Message direction or read boundary (inbox = incoming, outbox = outgoing).
    direction: ?Direction = null,
    edited: ?bool = null,
    /// Bare command name. Only text starting with /command matches, never a media caption.
    command: ?[]const u8 = null,
    /// Also allow /command@username for this bare bot username, ignoring ASCII case.
    bot_username: ?[]const u8 = null,

    fn validate(self: Filter) !void {
        if (self.command) |name| {
            if (name.len == 0 or name.len > 32) return error.InvalidCommand;
            for (name) |c| {
                if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '_')
                    return error.InvalidCommand;
            }
        }
        if (self.bot_username) |bot| {
            if (self.command == null) return error.InvalidCommand;
            if (bot.len == 0 or bot.len > 32) return error.InvalidUsername;
            for (bot) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '_') return error.InvalidUsername;
            }
        }
    }

    fn matches(self: Filter, event: *const Event) bool {
        if (self.peer) |peer| {
            if (!std.meta.eql(peer, event.peer() orelse return false)) return false;
        }
        if (self.sender) |sender| {
            if (!std.meta.eql(sender, event.sender() orelse return false)) return false;
        }
        if (self.direction) |direction| {
            const outgoing = switch (event.*) {
                inline .text, .media, .service => |v| v.outgoing,
                .read => |v| v.direction == .outbox,
                else => return false,
            };
            if (outgoing != (direction == .outgoing)) return false;
        }
        if (self.edited) |edited| {
            const is_edit = switch (event.*) {
                inline .text, .media, .service => |v| v.edited,
                else => return false,
            };
            if (is_edit != edited) return false;
        }
        if (self.command) |name| {
            if (event.* != .text) return false;
            return matchesCommand(event.text.text, name, self.bot_username);
        }
        return true;
    }

    fn matchesCommand(text: []const u8, name: []const u8, bot: ?[]const u8) bool {
        if (text.len == 0 or text[0] != '/' or !std.mem.startsWith(u8, text[1..], name))
            return false;
        var rest = text[1 + name.len ..];
        if (rest.len != 0 and rest[0] == '@') {
            const target = bot orelse return false;
            if (rest.len <= target.len or
                !std.ascii.eqlIgnoreCase(rest[1..][0..target.len], target))
                return false;
            rest = rest[1 + target.len ..];
        }
        return rest.len == 0 or std.ascii.isWhitespace(rest[0]);
    }
};

/// Skip bypasses this route. Stop finishes the current event successfully.
/// Return an error to reject delivery and prevent further callbacks in the batch.
pub const Decision = enum { next, skip, stop };

pub const max_middleware = 16;

pub const Middleware = struct {
    context: ?*anyopaque = null,
    run: *const fn (?*anyopaque, *const Event) anyerror!Decision,
};

pub const Route = struct {
    filter: Filter = .{},
    /// Runs in order after a subscribed event matches the filter.
    middleware: []const Middleware = &.{},
    handlers: events.Handlers,
    /// End routing for this event after the selected callback succeeds.
    stop: bool = false,
};

/// Keep the dispatcher at a stable address and its borrowed route definitions
/// immutable for the lifetime of the returned handlers. Dispatch is synchronous
/// and single-threaded. Callbacks must not re-enter the session or dispatcher.
pub const Dispatcher = struct {
    routes: []const Route,
    active: bool = false,

    pub fn init(routes: []const Route) !Dispatcher {
        for (routes) |route| {
            if (route.middleware.len > max_middleware) return error.TooManyMiddleware;
            try route.filter.validate();
        }
        return .{ .routes = routes };
    }

    /// Only subscribe to requested callbacks so events.Handlers retains its
    /// raw-only fast path and skips decoding unused typed payloads.
    pub fn handlers(self: *Dispatcher) events.Handlers {
        var result: events.Handlers = .{ .context = self };
        inline for (@typeInfo(events.Handlers).@"struct".field_names) |field| {
            if (comptime std.mem.startsWith(u8, field, "on_")) {
                for (self.routes) |route| {
                    if (@field(route.handlers, field) != null) {
                        @field(result, field) = adapter(field[3..]);
                        break;
                    }
                }
            }
        }
        return result;
    }

    fn adapter(comptime name: []const u8) @FieldType(events.Handlers, "on_" ++ name) {
        if (comptime std.mem.eql(u8, name, "channel_difference")) return onChannel;
        return struct {
            fn receive(raw: ?*anyopaque, value: @FieldType(Event, name)) anyerror!void {
                try deliver(raw, name, value);
            }
        }.receive;
    }

    fn onChannel(raw: ?*anyopaque, id: i64, page: ChannelPage) anyerror!void {
        try deliver(raw, "channel_difference", .{ .id = id, .page = page });
    }

    fn deliver(raw: ?*anyopaque, comptime name: []const u8, value: @FieldType(Event, name)) !void {
        const self: *Dispatcher = @ptrCast(@alignCast(raw.?));
        if (self.active) return error.ReentrantDispatch;
        self.active = true;
        defer self.active = false;

        const event = @unionInit(Event, name, value);
        routes: for (self.routes) |route| {
            const callback = @field(route.handlers, "on_" ++ name) orelse continue;
            if (!route.filter.matches(&event)) continue;
            for (route.middleware) |step| {
                switch (try step.run(step.context, &event)) {
                    .next => {},
                    .skip => continue :routes,
                    .stop => return,
                }
            }
            if (comptime std.mem.eql(u8, name, "channel_difference")) {
                try callback(route.handlers.context, value.id, value.page);
            } else {
                try callback(route.handlers.context, value);
            }
            if (route.stop) return;
        }
    }
};

const testing = std.testing;

const sample: events.Text = .{
    .peer = .{ .chat = 7 },
    .sender = .{ .user = 7 },
    .id = 51,
    .date = 1000,
    .text = "/start@MyBot args",
    .outgoing = false,
    .edited = false,
};

test "chat actions match only the explicit peer and sender" {
    const event: Event = .{ .chat_action = .{
        .peer = .{ .channel = 7 },
        .sender = .{ .user = 7 },
        .action = .{ .sendMessageTypingAction = .{} },
    } };
    const matching: Filter = .{ .peer = .{ .channel = 7 }, .sender = .{ .user = 7 } };
    try testing.expect(matching.matches(&event));
    for ([_]Filter{
        .{ .sender = .{ .channel = 7 } },
        .{ .peer = .{ .user = 7 } },
        .{ .direction = .incoming },
        .{ .direction = .outgoing },
        .{ .edited = false },
        .{ .command = "start" },
    }) |filter| try testing.expect(!filter.matches(&event));
}

test "dispatch matches whole commands and only the configured bot suffix" {
    const filter: Filter = .{ .command = "start", .bot_username = "MyBot" };
    const bare: Filter = .{ .command = "start" };
    var event: Event = .{ .text = sample };
    try testing.expect(filter.matches(&event));
    try testing.expect(!bare.matches(&event));

    for ([_][]const u8{ "/start", "/start\nargs", "/start\targs", "/start args" }) |text| {
        event.text.text = text;
        try testing.expect(filter.matches(&event));
        try testing.expect(bare.matches(&event));
    }
    event.text.text = "/start@MYbot";
    try testing.expect(filter.matches(&event));
    for ([_][]const u8{
        "",                  "start",             " /start",          "/Start",
        "/star",             "/starter",          "/start?",          "/start@",
        "/start@mybo",       "/start@anotherbot", "/start@MyBotPlus", "/start@MyBot@MyBot",
        "/start@MyBot:args", "/start\x00",
    }) |text| {
        event.text.text = text;
        try testing.expect(!filter.matches(&event));
        try testing.expect(!bare.matches(&event));
    }
}

const Log = struct {
    record: [32]u8 = undefined,
    count: usize = 0,
    decision: Decision = .next,
    fail_step: bool = false,
    fail_text: bool = false,

    fn mark(raw: ?*anyopaque, byte: u8) *Log {
        const self: *Log = @ptrCast(@alignCast(raw.?));
        self.record[self.count] = byte;
        self.count += 1;
        return self;
    }

    fn step(raw: ?*anyopaque, event: *const Event) !Decision {
        try testing.expect(event.* == .text);
        try testing.expect(event.text.text.ptr == sample.text.ptr);
        const self = mark(raw, 'm');
        if (self.fail_step) return error.RejectedStep;
        return self.decision;
    }

    fn text(raw: ?*anyopaque, value: events.Text) !void {
        try testing.expect(value.text.ptr == sample.text.ptr);
        if (mark(raw, 't').fail_text) return error.RejectedText;
    }

    fn fallback(raw: ?*anyopaque, _: events.Text) !void {
        _ = mark(raw, 'f');
    }

    fn expect(self: *Log, expected: []const u8) !void {
        try testing.expectEqualStrings(expected, self.record[0..self.count]);
        self.count = 0;
    }
};

test "dispatch filters tag and id, sender, direction and edit status before middleware" {
    var log: Log = .{};
    const routes = [_]Route{
        .{
            .filter = .{
                .peer = sample.peer,
                .sender = sample.sender,
                .direction = .incoming,
                .edited = false,
            },
            .middleware = &.{.{ .context = &log, .run = Log.step }},
            .handlers = .{ .context = &log, .on_text = Log.text },
            .stop = true,
        },
        .{ .handlers = .{ .context = &log, .on_text = Log.fallback } },
    };
    var router = try Dispatcher.init(&routes);
    const handlers = router.handlers();
    try testing.expect(handlers.on_updates == null and handlers.on_read == null);
    try testing.expect(handlers.on_callback == null and handlers.on_draft == null);
    const deliver = handlers.on_text.?;
    try deliver(handlers.context, sample);
    try log.expect("mt");

    var other = sample;
    other.peer = .{ .channel = 7 };
    try deliver(handlers.context, other);
    other.peer = .{ .chat = 8 };
    try deliver(handlers.context, other);
    other = sample;
    other.sender = null;
    try deliver(handlers.context, other);
    other.sender = .{ .channel = 7 };
    try deliver(handlers.context, other);
    other = sample;
    other.outgoing = true;
    try deliver(handlers.context, other);
    other = sample;
    other.edited = true;
    try deliver(handlers.context, other);
    try log.expect("ffffff");
}

test "dispatch filters media like text but never treats captions as commands" {
    const Sink = struct {
        fn media(raw: ?*anyopaque, value: events.Media) !void {
            try testing.expect(value.caption.ptr == sample.text.ptr);
            try testing.expect(try value.media.value() == .messageMediaUnsupported);
            _ = Log.mark(raw, 'm');
        }
    };
    var log: Log = .{};
    const sink: events.Handlers = .{ .context = &log, .on_media = Sink.media };
    var router = try Dispatcher.init(&.{
        .{
            .filter = .{
                .peer = sample.peer,
                .sender = sample.sender,
                .direction = .outgoing,
                .edited = true,
            },
            .handlers = sink,
        },
        .{ .filter = .{ .command = "start", .bot_username = "MyBot" }, .handlers = sink },
    });
    const handlers = router.handlers();
    try testing.expect(handlers.on_text == null and handlers.on_delete == null);
    const deliver = handlers.on_media.?;
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, api.constructor_ids.messageMediaUnsupported, .little);
    const value: events.Media = .{
        .id = sample.id,
        .peer = sample.peer,
        .sender = sample.sender,
        .date = sample.date,
        .outgoing = true,
        .edited = true,
        .caption = sample.text,
        .media = .{ .bytes = &bytes, .limits = .{} },
    };
    try deliver(handlers.context, value);
    try log.expect("m");

    var other = value;
    other.peer = .{ .channel = 7 };
    try deliver(handlers.context, other);
    other = value;
    other.sender = null;
    try deliver(handlers.context, other);
    other.sender = .{ .user = 8 };
    try deliver(handlers.context, other);
    other = value;
    other.outgoing = false;
    try deliver(handlers.context, other);
    other = value;
    other.edited = false;
    try deliver(handlers.context, other);
    try log.expect("");
}

test "dispatch filters membership by actor and join requests by individual requester" {
    const Sink = struct {
        fn member(raw: ?*anyopaque, _: events.Member) !void {
            _ = Log.mark(raw, 'm');
        }

        fn join(raw: ?*anyopaque, value: events.JoinRequest) !void {
            _ = Log.mark(raw, if (value == .request) 'r' else 'p');
        }

        fn route(log: *Log, filter: Filter) Route {
            return .{
                .filter = filter,
                .handlers = .{ .context = log, .on_member = member, .on_join_request = join },
            };
        }
    };
    const peer: Peer = .{ .channel = 41 };
    var actor: Log = .{};
    var target: Log = .{};
    var channel: Log = .{};
    var chat: Log = .{};
    const routes = [_]Route{
        Sink.route(&actor, .{ .peer = peer, .sender = .{ .user = 7 } }),
        Sink.route(&target, .{ .peer = peer, .sender = .{ .user = 8 } }),
        Sink.route(&channel, .{ .peer = peer }),
        Sink.route(&chat, .{ .peer = .{ .chat = 41 } }),
    };
    var router = try Dispatcher.init(&routes);
    const handlers = router.handlers();
    try handlers.on_member.?(handlers.context, .{
        .peer = peer,
        .actor_id = 7,
        .user_id = 8,
        .qts = 1,
        .change = .{ .channel = .{
            .flags = 0,
            .channel_id = 41,
            .date = 100,
            .actor_id = 7,
            .user_id = 8,
            .qts = 1,
        } },
    });
    const dialog: api.full.Peer = .{ .peerChannel = .{ .channel_id = 41 } };
    try handlers.on_join_request.?(handlers.context, .{ .request = .{
        .flags = 0,
        .peer = dialog,
        .date = 101,
        .user_id = 8,
        .about = "",
        .invite = .{ .chatInvitePublicJoinRequests = .{} },
        .qts = 2,
    } });
    try handlers.on_join_request.?(handlers.context, .{ .pending = .{
        .peer = dialog,
        .requests_pending = 2,
        .recent_requesters = try api.full.Vector(i64).fromSlice(&.{ 7, 8 }, .{}),
    } });
    try actor.expect("m");
    try target.expect("r");
    try channel.expect("mrp");
    try chat.expect("");
}

test "dispatch only matches channel deletions to the corresponding channel peer" {
    const Sink = struct {
        fn check(_: ?*anyopaque, event: *const Event) !Decision {
            try testing.expect(event.sender() == null);
            if (event.delete.channel_id) |id| {
                try testing.expectEqual(id, event.peer().?.channel);
            } else {
                try testing.expect(event.peer() == null);
            }
            return .next;
        }

        fn deleted(raw: ?*anyopaque, value: events.Delete) !void {
            var ids = value.ids.iterator();
            try testing.expectEqual(17, (try ids.next()).?);
            try testing.expectEqual(18, (try ids.next()).?);
            try testing.expect(try ids.next() == null);
            _ = Log.mark(raw, if (value.channel_id != null) 'c' else 'a');
        }
    };
    var log: Log = .{};
    const sink: events.Handlers = .{ .context = &log, .on_delete = Sink.deleted };
    var router = try Dispatcher.init(&.{
        .{ .filter = .{ .peer = .{ .channel = 17 } }, .handlers = sink },
        .{ .filter = .{ .peer = .{ .chat = 17 } }, .handlers = sink },
        .{ .filter = .{ .sender = .{ .channel = 17 } }, .handlers = sink },
        .{ .filter = .{ .direction = .incoming }, .handlers = sink },
        .{ .filter = .{ .edited = false }, .handlers = sink },
        .{ .middleware = &.{.{ .run = Sink.check }}, .handlers = sink },
    });
    const handlers = router.handlers();
    try testing.expect(handlers.on_media == null and handlers.on_delete != null);
    const messages = try api.full.Vector(i32).fromSlice(&.{ 17, 18 }, .{});
    try handlers.dispatch(.{ .short = .{
        .date = sample.date,
        .update = .{ .delete_messages = .{ .messages = messages, .pts = 5, .pts_count = 2 } },
    } });
    try log.expect("a");
    for ([_]i64{ 17, 19 }) |channel_id| {
        try handlers.dispatch(.{ .short = .{
            .date = sample.date,
            .update = .{ .delete_channel_messages = .{
                .channel_id = channel_id,
                .messages = messages,
                .pts = 5,
                .pts_count = 2,
            } },
        } });
        try log.expect(if (channel_id == 17) "cc" else "c");
    }
}

test "dispatch middleware skip, stop and errors preserve route order and release the guard" {
    var log: Log = .{};
    const step: Middleware = .{ .context = &log, .run = Log.step };
    const routes = [_]Route{
        .{
            .middleware = &.{ step, step },
            .handlers = .{ .context = &log, .on_text = Log.text },
        },
        .{ .handlers = .{ .context = &log, .on_text = Log.fallback } },
    };
    var router = try Dispatcher.init(&routes);
    const handlers = router.handlers();
    const deliver = handlers.on_text.?;
    try deliver(handlers.context, sample);
    try log.expect("mmtf");

    log.decision = .skip;
    try deliver(handlers.context, sample);
    try log.expect("mf");

    log.decision = .stop;
    try deliver(handlers.context, sample);
    try log.expect("m");

    log.fail_step = true;
    try testing.expectError(error.RejectedStep, deliver(handlers.context, sample));
    try log.expect("m");

    log = .{ .fail_text = true };
    try testing.expectError(error.RejectedText, deliver(handlers.context, sample));
    try log.expect("mmt");

    log = .{};
    try deliver(handlers.context, sample);
    try log.expect("mmtf");
}

test "dispatch validates middleware bounds and bare command configuration" {
    var log: Log = .{};
    const many: [max_middleware + 1]Middleware = @splat(.{ .context = &log, .run = Log.step });
    var routes = [_]Route{.{
        .middleware = &many,
        .handlers = .{ .context = &log, .on_text = Log.text },
    }};
    try testing.expectError(error.TooManyMiddleware, Dispatcher.init(&routes));
    routes[0].middleware = many[0..max_middleware];
    {
        var router = try Dispatcher.init(&routes);
        const handlers = router.handlers();
        try handlers.on_text.?(handlers.context, sample);
        const expected: [max_middleware]u8 = @splat('m');
        try log.expect(&expected ++ "t");
    }

    const long: [33]u8 = @splat('a');
    for ([_][]const u8{ "", "/start", "Start", "abc@x", &long }) |name| {
        routes[0].filter = .{ .command = name };
        try testing.expectError(error.InvalidCommand, Dispatcher.init(&routes));
    }
    routes[0].filter = .{ .bot_username = "MyBot" };
    try testing.expectError(error.InvalidCommand, Dispatcher.init(&routes));
    routes[0].filter = .{ .command = "foo", .bot_username = "@MyBot" };
    try testing.expectError(error.InvalidUsername, Dispatcher.init(&routes));
}

test "dispatch rejects recursive callbacks and keeps a raw-only subscription untyped" {
    const Nested = struct {
        handlers: events.Handlers = .{},
        recurse: bool = true,

        fn receive(raw: ?*anyopaque, envelope: api.updates.Updates) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (self.recurse) try self.handlers.dispatch(envelope);
        }
    };
    var nested: Nested = .{};
    var router = try Dispatcher.init(&.{.{
        .handlers = .{ .context = &nested, .on_updates = Nested.receive },
    }});
    nested.handlers = router.handlers();
    try testing.expectError(error.ReentrantDispatch, nested.handlers.dispatch(.too_long));
    nested.recurse = false;
    try nested.handlers.dispatch(.too_long);
    inline for (@typeInfo(events.Handlers).@"struct".field_names) |name| {
        if (comptime !std.mem.eql(u8, name, "on_updates") and !std.mem.eql(u8, name, "context")) {
            try testing.expect(@field(nested.handlers, name) == null);
        }
    }
}

test "dispatch preserves recovery pages and filters channel differences by channel ID" {
    const Page = api.update_sync.Difference.Page;
    const Sink = struct {
        fn account(raw: ?*anyopaque, page: Page) !void {
            try testing.expectEqual(7, page.state.pts);
            _ = Log.mark(raw, 'g');
        }

        fn channel(raw: ?*anyopaque, id: i64, page: ChannelPage) !void {
            try testing.expectEqual(17, id);
            try testing.expectEqual(9, page.pts);
            _ = Log.mark(raw, 'c');
        }

        fn read(raw: ?*anyopaque, value: events.Read) !void {
            try testing.expectEqual(17, value.peer.channel);
            try testing.expectEqual(42, value.max_id);
            _ = Log.mark(raw, 'r');
        }
    };
    var log: Log = .{};
    var router = try Dispatcher.init(&.{
        .{ .handlers = .{ .context = &log, .on_difference = Sink.account } },
        .{
            .filter = .{ .peer = .{ .channel = 17 } },
            .handlers = .{ .context = &log, .on_channel_difference = Sink.channel },
        },
        .{
            .filter = .{ .direction = .outgoing },
            .handlers = .{ .context = &log, .on_read = Sink.read },
        },
    });
    const handlers = router.handlers();
    const global: Page = .{
        .new_messages = try @FieldType(Page, "new_messages").fromSlice(&.{}, .{}),
        .new_encrypted_messages = try @FieldType(Page, "new_encrypted_messages").fromSlice(
            &.{},
            .{},
        ),
        .other_updates = try @FieldType(Page, "other_updates").fromSlice(&.{}, .{}),
        .chats = try @FieldType(Page, "chats").fromSlice(&.{}, .{}),
        .users = try @FieldType(Page, "users").fromSlice(&.{}, .{}),
        .state = .{ .pts = 7, .qts = 1, .seq = 1, .date = 1000, .unread_count = 0 },
    };
    var page: ChannelPage = .{
        .pts = 9,
        .final = true,
        .timeout = null,
        .new_messages = global.new_messages,
        .other_updates = global.other_updates,
        .chats = global.chats,
        .users = global.users,
    };
    try handlers.dispatchDifference(global);
    try handlers.dispatchChannel(18, page);
    try log.expect("g");

    const items = [_]api.updates.Update{.{ .read_history_outbox = .{
        .peer = .{ .channel = 17 },
        .max_id = 42,
        .pts = 9,
        .pts_count = 1,
    } }};
    page.other_updates = try @FieldType(Page, "other_updates").fromSlice(&items, .{});
    try handlers.dispatchChannel(17, page);
    try log.expect("cr");
}

test "dispatch distinguishes users from dialogs for bot, reaction and poll events" {
    const Sink = struct {
        fn check(raw: ?*anyopaque, event: *const Event) !Decision {
            try testing.expectEqual(23, event.sender().?.user);
            switch (event.*) {
                .callback, .reaction => try testing.expectEqual(7, event.peer().?.chat),
                .poll, .inline_query => try testing.expect(event.peer() == null),
                else => return error.UnexpectedEvent,
            }
            _ = Log.mark(raw, 'm');
            return .next;
        }

        fn button(raw: ?*anyopaque, value: events.Callback) !void {
            try testing.expectEqualStrings("action", value.data.?);
            _ = Log.mark(raw, 'b');
        }

        fn query(raw: ?*anyopaque, value: events.InlineQuery) !void {
            try testing.expectEqualStrings("find", value.query);
            _ = Log.mark(raw, 'q');
        }

        fn poll(raw: ?*anyopaque, value: events.Poll) !void {
            try testing.expectEqual(41, value.vote.poll_id);
            _ = Log.mark(raw, 'p');
        }

        fn reaction(raw: ?*anyopaque, value: events.Reaction) !void {
            try testing.expectEqual(5, value.actor.msg_id);
            _ = Log.mark(raw, 'r');
        }

        fn draft(raw: ?*anyopaque, value: events.Draft) !void {
            try testing.expect(value.draft == .draftMessageEmpty);
            _ = Log.mark(raw, 'd');
        }
    };
    var log: Log = .{};
    const routes = [_]Route{
        .{
            .filter = .{ .sender = .{ .user = 23 } },
            .middleware = &.{.{ .context = &log, .run = Sink.check }},
            .handlers = .{
                .context = &log,
                .on_callback = Sink.button,
                .on_inline_query = Sink.query,
                .on_poll = Sink.poll,
                .on_reaction = Sink.reaction,
                .on_draft = Sink.draft,
            },
        },
        .{
            .filter = .{ .peer = .{ .chat = 7 } },
            .handlers = .{ .context = &log, .on_draft = Sink.draft },
        },
    };
    var router = try Dispatcher.init(&routes);
    const handlers = router.handlers();
    const context = handlers.context;
    try handlers.on_callback.?(context, .{
        .user_id = 23,
        .query_id = 10,
        .chat_instance = 99,
        .data = "action",
        .game_short_name = null,
        .target = .{ .message = .{ .peer = sample.peer, .id = 5 } },
    });
    try handlers.on_inline_query.?(context, .{
        .flags = 0,
        .user_id = 23,
        .query_id = 11,
        .query = "find",
        .offset = "",
    });
    try handlers.on_poll.?(context, .{ .vote = .{
        .poll_id = 41,
        .peer = .{ .user = 23 },
        .options = try api.full.Vector([]const u8).fromSlice(&.{"a"}, .{}),
        .positions = try api.full.Vector(i32).fromSlice(&.{0}, .{}),
        .qts = 8,
    } });
    try handlers.on_reaction.?(context, .{ .actor = .{
        .peer = sample.peer,
        .msg_id = 5,
        .actor = .{ .user = 23 },
        .date = 1000,
        .old_reactions = try api.full.Vector(api.full.Reaction).fromSlice(&.{}, .{}),
        .new_reactions = try api.full.Vector(api.full.Reaction).fromSlice(&.{}, .{}),
        .qts = 9,
    } });
    try handlers.on_draft.?(context, .{
        .peer = sample.peer,
        .top_msg_id = null,
        .saved_peer_id = null,
        .draft = .{ .draftMessageEmpty = .{ .flags = 0 } },
    });
    try log.expect("mbmqmpmrd");
}
