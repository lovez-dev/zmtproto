//! Run `zig build test` in this directory. No account or network is required.
const std = @import("std");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const testing = std.testing;

test "the installed API index lists each public Session method and event exactly once" {
    try checkIndex(@embedFile("session_index"));
}

test "manual cursor writers hold the same lock as Session.follow" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: sdk.cursor_store.Store = .{ .dir = tmp.dir, .io = testing.io };
    const account: sdk.cursor_store.Binding = .{ .api_id = 42, .account_id = 100, .bot = true };
    {
        const writer = try store.lockWriter();
        defer writer.close(store.io);
        try testing.expect(try store.load(account) == null);
        try store.save(account, .{ .pts = 1, .qts = 0, .date = 1000, .seq = 1, .unread_count = 0 });
        try testing.expectError(error.CursorInUse, store.lockWriter());
    }
    const next = try store.lockWriter();
    defer next.close(store.io);
    try testing.expectEqual(1, (try store.load(account)).?.pts);
}

test "reject an incorrect event index even when the handler exists" {
    const heading = "### Event handlers\n";
    const media = "| `on_media` | `.media` |\n";
    try testing.expectError(error.DuplicateHandler, checkIndex(heading ++ media ++ media));
    try testing.expectError(error.MissingEventTag, checkIndex(heading ++ "| `on_media` |"));
    try testing.expectError(error.WrongEventTag, checkIndex(heading ++ "| `on_media` | `.text` |"));
    try testing.expectError(error.UnknownHandler, checkIndex(heading ++ "| `on_file` | `.media` |"));
}

fn checkIndex(index: []const u8) !void {
    const methods = comptime std.meta.declarations(sdk.Session);
    const tags = @typeInfo(sdk.dispatch.Event).@"union".field_names;
    inline for (@typeInfo(sdk.events.Handlers).@"struct".field_names) |field| {
        if (comptime std.mem.startsWith(u8, field, "on_")) {
            try testing.expect(@hasField(sdk.dispatch.Event, field[3..]));
        }
    }
    var seen: [methods.len]bool = @splat(false);
    var listed: [tags.len]bool = @splat(false);
    var events = false;
    var lines = std.mem.tokenizeAny(u8, index, "\r\n");
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "#")) {
            events = std.mem.eql(u8, line, "### Event handlers");
            continue;
        }
        if (!std.mem.startsWith(u8, line, "| `")) continue;
        if (events) {
            var columns = std.mem.tokenizeScalar(u8, line, '|');
            const handler = std.mem.trim(u8, columns.next().?, " `");
            const tag = std.mem.trim(u8, columns.next() orelse return error.MissingEventTag, " `");
            inline for (tags, 0..) |name, i| {
                if (std.mem.eql(u8, handler, "on_" ++ name)) {
                    if (listed[i]) return error.DuplicateHandler;
                    if (!std.mem.eql(u8, tag, "." ++ name)) return error.WrongEventTag;
                    try testing.expect(@hasField(sdk.events.Handlers, "on_" ++ name));
                    listed[i] = true;
                    break;
                }
            } else return error.UnknownHandler;
            continue;
        }
        const column = std.mem.sliceTo(line[2..], '|');
        var names = std.mem.tokenizeAny(u8, column, "`, ");
        while (names.next()) |name| {
            for (methods, 0..) |method, i| {
                if (!std.mem.eql(u8, method, name)) continue;
                if (seen[i]) return error.DuplicateSessionEntry;
                seen[i] = true;
                break;
            } else return error.UnknownSessionEntry;
        }
    }
    for (listed, tags) |found, name| {
        if (!found) {
            std.debug.print("Missing handler entry for on_{s}\n", .{name});
            return error.MissingHandler;
        }
    }
    inline for (methods, 0..) |method, i| {
        if (@typeInfo(@TypeOf(@field(sdk.Session, method))) == .@"fn" and !seen[i]) {
            std.debug.print("Missing Session entry for {s}\n", .{method});
            return error.MissingSessionEntry;
        }
    }
}

test "render Markdown as Telegram message entities" {
    const source = "Café **ready**";
    var buffer: [source.len]u8 = undefined;
    var spans: [1]zmt.api.full.MessageEntity = undefined;
    const text = try sdk.formatting.parse(.markdown, source, &buffer, &spans);

    try testing.expectEqualStrings("Café ready", text.message);
    // Telegram counts UTF-16 units, so the accented letter occupies one position.
    try testing.expectEqualDeep(@as([]const zmt.api.full.MessageEntity, &.{
        .{ .messageEntityBold = .{ .offset = 5, .length = 5 } },
    }), text.entities);
}

test "an idle session rejects requests before login" {
    const runtime = try sdk.Runtime.create(testing.allocator, testing.io, .{});
    defer runtime.destroy() catch @panic("runtime cleanup failed");

    const session = &runtime.session;
    try testing.expect(session.identity() == null);
    try testing.expectError(error.ConnectionNotReady, session.heartbeat());
    try testing.expect(session.lastRpcFailure() == null);
}

const Commands = struct {
    last_id: ?i32 = null,

    fn privateOnly(_: ?*anyopaque, event: *const sdk.dispatch.Event) !sdk.dispatch.Decision {
        const peer = event.peer() orelse return .skip;
        return if (peer == .user) .next else .skip;
    }

    fn start(raw: ?*anyopaque, text: sdk.events.Text) !void {
        const self: *Commands = @ptrCast(@alignCast(raw.?));
        // Keep the ID and let the caller issue any reply after dispatch returns.
        self.last_id = text.id;
    }
};

test "route a private bot command through middleware without a connection" {
    var commands: Commands = .{};
    const routes = [_]sdk.dispatch.Route{.{
        .filter = .{
            .direction = .incoming,
            .edited = false,
            .command = "start",
            .bot_username = "ExampleBot",
        },
        .middleware = &.{.{ .run = Commands.privateOnly }},
        .handlers = .{ .context = &commands, .on_text = Commands.start },
        .stop = true,
    }};
    var dispatcher = try sdk.dispatch.Dispatcher.init(&routes);
    const handlers = dispatcher.handlers();
    const runtime = try sdk.Runtime.create(testing.allocator, testing.io, .{
        .handlers = handlers,
    });
    defer runtime.destroy() catch @panic("runtime cleanup failed");

    var message: sdk.events.Text = .{
        .id = 42,
        .peer = .{ .chat = 3 },
        .sender = .{ .user = 7 },
        .date = 1000,
        .text = "/start@ExampleBot setup",
        .outgoing = false,
        .edited = false,
    };
    const receive = handlers.on_text.?;
    try receive(handlers.context, message);
    try testing.expect(commands.last_id == null);
    message.peer = .{ .user = 7 };
    try receive(handlers.context, message);
    try testing.expectEqual(message.id, commands.last_id.?);
}

const PendingDownload = struct {
    storage: [sdk.download.Source.max_copy_bytes]u8 = undefined,
    source: ?sdk.download.Source = null,

    fn receive(raw: ?*anyopaque, media: sdk.events.Media) !void {
        const self: *PendingDownload = @ptrCast(@alignCast(raw.?));
        // Keep the first eligible file at a stable address until the download ends.
        if (self.source != null) return;
        const source = media.source() catch |err| switch (err) {
            error.ProtectedMedia, error.UnsupportedMedia, error.MediaUnavailable => return,
            else => return err,
        };
        self.source = try source.copy(&self.storage);
    }
};

test "keep a photo for later download without treating its caption as a command" {
    var commands: Commands = .{};
    var pending: PendingDownload = .{};
    const routes = [_]sdk.dispatch.Route{
        .{
            .filter = .{ .command = "start" },
            .handlers = .{ .context = &commands, .on_text = Commands.start },
        },
        .{
            .filter = .{ .direction = .incoming, .edited = false },
            .handlers = .{ .context = &pending, .on_media = PendingDownload.receive },
        },
    };
    var dispatcher = try sdk.dispatch.Dispatcher.init(&routes);

    // Decode a synthetic update into borrowed views of the receive buffer.
    const full = zmt.api.full;
    const photo: full.Photo = .{ .photo = .{
        .flags = 0,
        .id = 123,
        .access_hash = 456,
        .file_reference = "photo-ref",
        .date = 1000,
        .sizes = try full.Vector(full.PhotoSize).fromSlice(&.{
            .{ .photoSize = .{ .type = "x", .w = 100, .h = 100, .size = 300 } },
        }, .{}),
        .dc_id = 2,
    } };
    const update: full.Updates = .{ .updateShort = .{
        .date = 1000,
        .update = .{ .updateNewMessage = .{
            .pts = 1,
            .pts_count = 1,
            .message = .{ .message = .{
                .flags = 1 << 9,
                .flags2 = 0,
                .id = 42,
                .peer_id = .{ .peerUser = .{ .user_id = 7 } },
                .date = 1000,
                .message = "/start",
                .media = .{ .messageMediaPhoto = .{ .flags = 1, .photo = photo } },
            } },
        } },
    } };
    var input: [512]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &input };
    try update.encode(&writer);
    const batch = try zmt.api.updates.Updates.decode(try writer.written(), .{});
    try dispatcher.handlers().dispatch(batch);
    @memset(&input, 0);

    try testing.expect(commands.last_id == null);
    const retained = pending.source orelse return error.MissingDownload;
    try retained.validate();
    try testing.expectEqual(2, retained.dc);
    try testing.expectEqual(300, retained.size);
    const file = retained.location.inputPhotoFileLocation;
    try testing.expectEqualStrings("photo-ref", file.file_reference);
    try testing.expectEqualStrings("x", file.thumb_size);
}

test "copy deletion IDs even when the update omits the dialog" {
    const Removed = struct {
        ids: [2]i32 = undefined,
        count: usize = 0,

        fn receive(raw: ?*anyopaque, event: sdk.events.Delete) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            try testing.expect(event.channel_id == null);
            if (event.ids.count > self.ids.len - self.count) return error.BufferTooSmall;
            var ids = event.ids.iterator();
            while (try ids.next()) |id| {
                self.ids[self.count] = id;
                self.count += 1;
            }
        }
    };
    var removed: Removed = .{};
    const handlers: sdk.events.Handlers = .{ .context = &removed, .on_delete = Removed.receive };
    var input = [_]i32{ 41, 42 };
    try handlers.dispatch(.{ .short = .{
        .date = 1000,
        .update = .{ .delete_messages = .{
            .messages = try zmt.api.full.Vector(i32).fromSlice(&input, .{}),
            .pts = 12,
            .pts_count = 2,
        } },
    } });
    @memset(&input, 0);
    try testing.expectEqualSlices(i32, &.{ 41, 42 }, removed.ids[0..removed.count]);
}

test "show the latest upload progress for one sender and thread until canceled" {
    const Indicator = struct {
        percent: ?i32 = null,

        fn receive(raw: ?*anyopaque, event: sdk.events.ChatAction) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (event.top_msg_id != 7) return;
            switch (event.action) {
                .sendMessageUploadPhotoAction => |v| self.percent = v.progress,
                .sendMessageCancelAction => self.percent = null,
                else => {},
            }
        }
    };
    var indicator: Indicator = .{};
    var dispatcher = try sdk.dispatch.Dispatcher.init(&.{.{
        .filter = .{ .peer = .{ .channel = 19 }, .sender = .{ .user = 9 } },
        .handlers = .{ .context = &indicator, .on_chat_action = Indicator.receive },
    }});
    const handlers = dispatcher.handlers();
    var activity: sdk.events.ChatAction = .{
        .peer = .{ .channel = 19 },
        .sender = .{ .user = 9 },
        .top_msg_id = 7,
        .action = .{ .sendMessageUploadPhotoAction = .{ .progress = 54 } },
    };
    try handlers.on_chat_action.?(handlers.context, activity);
    try testing.expectEqual(54, indicator.percent.?);
    activity.action = .{ .sendMessageCancelAction = .{} };
    activity.top_msg_id = 8;
    try handlers.on_chat_action.?(handlers.context, activity);
    activity.top_msg_id = 7;
    activity.sender = .{ .user = 10 };
    try handlers.on_chat_action.?(handlers.context, activity);
    try testing.expectEqual(54, indicator.percent.?);
    activity.sender = .{ .user = 9 };
    try handlers.on_chat_action.?(handlers.context, activity);
    try testing.expect(indicator.percent == null);
}

test "replace a channel join count without retaining applicant details" {
    const Queue = struct {
        count: ?i32 = null,

        fn receive(raw: ?*anyopaque, event: sdk.events.JoinRequest) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            switch (event) {
                .pending => |snapshot| self.count = snapshot.requests_pending,
                // A single application may already be included in the count.
                .request => {},
            }
        }
    };
    var queue: Queue = .{};
    var dispatcher = try sdk.dispatch.Dispatcher.init(&.{.{
        .filter = .{ .peer = .{ .channel = 7 } },
        .handlers = .{ .context = &queue, .on_join_request = Queue.receive },
    }});
    const full = zmt.api.full;
    for ([_]i32{ 4, 4, 0 }) |pending| {
        const update: full.Updates = .{ .updateShort = .{
            .date = 1000,
            .update = .{ .updatePendingJoinRequests = .{
                .peer = .{ .peerChannel = .{ .channel_id = 7 } },
                .requests_pending = pending,
                .recent_requesters = try full.Vector(i64).fromSlice(&.{}, .{}),
            } },
        } };
        var input: [128]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &input };
        try update.encode(&writer);
        const envelope = try zmt.api.updates.Updates.decode(try writer.written(), .{});
        try dispatcher.handlers().dispatch(envelope);
        try testing.expectEqual(pending, queue.count.?);
    }
}

test "route a group service message and distinguish the sender from added members" {
    const Members = struct {
        count: usize = 0,
        last_added: ?i64 = null,

        fn receive(raw: ?*anyopaque, event: sdk.events.Service) !void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            switch (event.action) {
                .messageActionChatAddUser => |change| {
                    var users = change.users.iterator();
                    while (try users.next()) |id| {
                        self.last_added = id;
                        self.count += 1;
                    }
                },
                else => {},
            }
        }
    };
    var members: Members = .{};
    const sink: sdk.events.Handlers = .{ .context = &members, .on_service = Members.receive };
    var dispatcher = try sdk.dispatch.Dispatcher.init(&.{
        .{
            .filter = .{
                .peer = .{ .chat = 7 },
                .sender = .{ .user = 9 },
                .direction = .incoming,
                .edited = false,
            },
            .handlers = sink,
        },
        .{ .filter = .{ .sender = .{ .user = 11 } }, .handlers = sink },
        .{ .filter = .{ .command = "start" }, .handlers = sink },
    });
    const full = zmt.api.full;
    const update: full.Updates = .{ .updateShort = .{
        .date = 1000,
        .update = .{ .updateNewMessage = .{
            .pts = 1,
            .pts_count = 1,
            .message = .{ .messageService = .{
                .flags = 1 << 8,
                .id = 42,
                .from_id = .{ .peerUser = .{ .user_id = 9 } },
                .peer_id = .{ .peerChat = .{ .chat_id = 7 } },
                .date = 1000,
                .action = .{ .messageActionChatAddUser = .{
                    .users = try full.Vector(i64).fromSlice(&.{ 10, 11 }, .{}),
                } },
            } },
        } },
    } };
    var input: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &input };
    try update.encode(&writer);
    try dispatcher.handlers().dispatch(try zmt.api.updates.Updates.decode(try writer.written(), .{}));
    @memset(&input, 0);
    try testing.expectEqual(2, members.count);
    try testing.expectEqual(11, members.last_added.?);
}
