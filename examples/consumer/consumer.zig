//! Run `zig build test` in this directory. No account or network is required.
const std = @import("std");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const testing = std.testing;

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
