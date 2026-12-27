//! Run `zig build test` in this directory. No account or network is required.
const std = @import("std");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const testing = std.testing;

test "the installed API index lists each public Session method exactly once" {
    const index = @embedFile("session_index");
    const methods = comptime std.meta.declarations(sdk.Session);
    var seen: [methods.len]bool = @splat(false);
    var lines = std.mem.tokenizeAny(u8, index, "\r\n");
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "| `")) continue;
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
