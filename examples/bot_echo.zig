//! Private text echo over MTProto. See the README's Bot example section for the explicit reply gate.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const transport = @import("zmtproto_mox");
const runtime = @import("bot_echo/runtime.zig");
const stop = @import("bot_echo/stop.zig");

const Options = struct {
    echo: bool = false,
    duration: u64 = 0,
    max_replies: usize = 0,
    stop_file: ?[]const u8 = null,
    state_dir: ?[]const u8 = null,
    reconnect_after: u64 = 0,
    discard_unknown: bool = false,

    fn parse(args: *std.process.ArgIterator) !Options {
        var options: Options = .{};
        var mode_set = false;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--echo") or std.mem.eql(u8, arg, "--listen")) {
                if (mode_set) return error.InvalidArgument;
                mode_set = true;
                options.echo = std.mem.eql(u8, arg, "--echo");
            } else if (std.mem.eql(u8, arg, "--duration")) {
                options.duration = std.fmt.parseInt(u64, args.next() orelse return error.InvalidArgument, 10) catch return error.InvalidArgument;
                if (options.duration > 86400) return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--max-replies")) {
                options.max_replies = std.fmt.parseInt(usize, args.next() orelse return error.InvalidArgument, 10) catch return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--stop-file")) {
                options.stop_file = args.next() orelse return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--state-dir")) {
                options.state_dir = args.next() orelse return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--reconnect-after")) {
                options.reconnect_after = std.fmt.parseInt(u64, args.next() orelse return error.InvalidArgument, 10) catch return error.InvalidArgument;
                if (options.reconnect_after > 86400) return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--discard-unknown")) {
                options.discard_unknown = true;
            } else return error.InvalidArgument;
        }
        if (!options.echo and options.max_replies != 0) return error.InvalidArgument;
        return options;
    }
};

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    var options = try Options.parse(&args);
    var env = try std.process.getEnvMap(allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    options.state_dir = options.state_dir orelse env.get("ZMTPROTO_STATE_DIR") orelse return error.MissingStateDirectory;
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "2", 10) catch return error.InvalidDc;
    const allowed: ?i64 = if (env.get("ZMTPROTO_ALLOWED_USER_ID")) |value| std.fmt.parseInt(i64, value, 10) catch return error.InvalidAllowedUser else null;
    if (allowed) |id| if (id <= 0) return error.InvalidAllowedUser;
    if (options.echo and allowed == null) return error.MissingAllowedUser;
    var guard = try stop.Guard.init();
    defer guard.deinit();
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 16, .resources = 1, .events = 16, .inbox = 0, .file_threads = 0 });
    const client = try allocator.create(transport.Client);
    defer allocator.destroy(client);
    try client.init(&loop, &stop.requested);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    runtime.run(client, credentials, dc, allowed, .{ .echo = options.echo, .duration = options.duration, .max_replies = options.max_replies, .stop_file = options.stop_file, .state_dir = options.state_dir, .reconnect_after = options.reconnect_after, .discard_unknown = options.discard_unknown }) catch |err| {
        if (err == error.Canceled and stop.requested.load(.acquire)) {
            std.debug.print("Stop requested; closing connection.\n", .{});
            return;
        }
        if (err == error.DifferenceTooLong) {
            std.debug.print("Difference recovery exceeded the supported history limit; the saved cursor was not advanced. Preserve the checkpoint; a plain restart will retry from the same cursor.\n", .{});
        }
        if (client.last_rpc_error) |code| std.debug.print("Bot RPC error: code {d}\n", .{code});
        if (client.migration_dc) |target| std.debug.print("Bot authorization requires DC {d}; select it with ZMTPROTO_DC.\n", .{target});
        std.debug.print("Bot stopped: {s}\n", .{@errorName(err)});
        return err;
    };
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
