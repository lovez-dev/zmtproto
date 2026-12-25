//! Private text echo over MTProto. See the README's Bot example section for the explicit reply gate.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const transport = @import("zmtproto_mox");
const runtime = @import("bot_echo/runtime.zig");
const stop = @import("bot_echo/stop.zig");

const Options = struct {
    echo: bool = false,
    echo_first: bool = false,
    duration: u64 = 0,
    max_replies: usize = 0,
    stop_file: ?[]const u8 = null,
    state_dir: ?[]const u8 = null,
    reconnect_after: u64 = 0,
    discard_unknown: bool = false,
    interactive: bool = false,
    discard_actions: bool = false,
    reset_baseline: bool = false,
    pfs_seconds: u32 = 0,
    recover_from_id: ?i32 = null,
    recover_through_id: ?i32 = null,
    subscriptions: [16]runtime.Subscription = undefined,
    subscription_count: usize = 0,

    fn parse(args: anytype) !Options {
        var options: Options = .{};
        var mode_set = false;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--echo") or
                std.mem.eql(u8, arg, "--listen") or
                std.mem.eql(u8, arg, "--echo-first"))
            {
                if (mode_set) return error.InvalidArgument;
                mode_set = true;
                options.echo = std.mem.eql(u8, arg, "--echo");
                options.echo_first = std.mem.eql(u8, arg, "--echo-first");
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
            } else if (std.mem.eql(u8, arg, "--interactive")) {
                options.interactive = true;
            } else if (std.mem.eql(u8, arg, "--discard-actions")) {
                options.discard_actions = true;
            } else if (std.mem.eql(u8, arg, "--reset-baseline")) {
                options.reset_baseline = true;
            } else if (std.mem.eql(u8, arg, "--pfs-seconds")) {
                options.pfs_seconds = std.fmt.parseInt(u32, args.next() orelse
                    return error.InvalidArgument, 10) catch return error.InvalidArgument;
                if (options.pfs_seconds != 0 and
                    (options.pfs_seconds < 60 or options.pfs_seconds > 86400))
                    return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--recover-from-id")) {
                options.recover_from_id = std.fmt.parseInt(i32, args.next() orelse
                    return error.InvalidArgument, 10) catch return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--recover-through-id")) {
                options.recover_through_id = std.fmt.parseInt(i32, args.next() orelse
                    return error.InvalidArgument, 10) catch return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--group") or
                std.mem.eql(u8, arg, "--channel"))
            {
                if (options.subscription_count == options.subscriptions.len)
                    return error.TooManySubscriptions;
                const value = args.next() orelse return error.InvalidArgument;
                const subscription: runtime.Subscription = if (std.mem.eql(u8, arg, "--group"))
                    .{ .group = std.fmt.parseInt(i64, value, 10) catch
                        return error.InvalidArgument }
                else blk: {
                    const colon = std.mem.indexOfScalar(u8, value, ':') orelse
                        return error.InvalidArgument;
                    break :blk .{ .channel = .{
                        .id = std.fmt.parseInt(i64, value[0..colon], 10) catch
                            return error.InvalidArgument,
                        .access_hash = std.fmt.parseInt(i64, value[colon + 1 ..], 10) catch
                            return error.InvalidArgument,
                    } };
                };
                try subscription.validate();
                for (options.subscriptions[0..options.subscription_count]) |previous| {
                    if (previous.samePeer(subscription)) return error.DuplicateSubscription;
                }
                options.subscriptions[options.subscription_count] = subscription;
                options.subscription_count += 1;
            } else return error.InvalidArgument;
        }
        if (options.echo_first) {
            if (options.max_replies > 1 or options.subscription_count != 0 or options.interactive or
                options.discard_unknown or options.discard_actions or options.reset_baseline or
                options.recover_from_id != null or options.recover_through_id != null)
                return error.InvalidArgument;
            options.max_replies = 1;
            if (options.duration == 0) options.duration = 120;
        }
        if (!options.echo and !options.echo_first and options.max_replies != 0) return error.InvalidArgument;
        if ((options.recover_from_id == null) != (options.recover_through_id == null))
            return error.InvalidHistoryBounds;
        if (options.reset_baseline and options.recover_from_id != null)
            return error.InvalidHistoryBounds;
        if (options.recover_from_id) |first| {
            const last = options.recover_through_id.?;
            if (first <= 0 or last < first or @as(i64, last) - first + 1 > 1_000_000)
                return error.InvalidHistoryBounds;
        }
        return options;
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    var options = try Options.parse(&args);
    var env = try init.minimal.environ.createMap(allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    options.state_dir = options.state_dir orelse env.get("ZMTPROTO_STATE_DIR") orelse return error.MissingStateDirectory;
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "2", 10) catch return error.InvalidDc;
    const allowed: ?i64 = if (options.echo_first) null else if (env.get("ZMTPROTO_ALLOWED_USER_ID")) |value|
        std.fmt.parseInt(i64, value, 10) catch return error.InvalidAllowedUser
    else
        null;
    if (allowed) |id| if (id <= 0) return error.InvalidAllowedUser;
    if ((options.echo or options.interactive) and allowed == null)
        return error.MissingAllowedUser;
    var guard = try stop.Guard.init();
    defer guard.deinit();
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 64, .resources = 8, .events = 64, .inbox = 0, .file_threads = 0 });
    const client = try allocator.create(transport.Client);
    defer allocator.destroy(client);
    try client.init(init.io, &loop, &stop.requested);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    runtime.run(client, credentials, dc, allowed, .{
        .echo = options.echo,
        .echo_first = options.echo_first,
        .duration = options.duration,
        .max_replies = options.max_replies,
        .stop_file = options.stop_file,
        .state_dir = options.state_dir,
        .reconnect_after = options.reconnect_after,
        .discard_unknown = options.discard_unknown,
        .interactive = options.interactive,
        .discard_actions = options.discard_actions,
        .reset_baseline = options.reset_baseline,
        .pfs_seconds = options.pfs_seconds,
        .recover_from_id = options.recover_from_id,
        .recover_through_id = options.recover_through_id,
        .subscriptions = options.subscriptions[0..options.subscription_count],
    }) catch |err| {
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

const TestArgs = struct {
    values: []const []const u8,
    index: usize = 0,

    fn next(self: *TestArgs) ?[]const u8 {
        if (self.index == self.values.len) return null;
        defer self.index += 1;
        return self.values[self.index];
    }
};

test "Bot options enable only explicit peers and bounded recovery" {
    var args: TestArgs = .{ .values = &.{
        "--echo",        "--interactive", "--group",           "12", "--channel",            "34:-56",
        "--pfs-seconds", "3600",          "--recover-from-id", "7",  "--recover-through-id", "11",
    } };
    const parsed = try Options.parse(&args);
    try std.testing.expect(parsed.echo and parsed.interactive);
    try std.testing.expectEqual(@as(usize, 2), parsed.subscription_count);
    try std.testing.expectEqual(@as(i64, 12), parsed.subscriptions[0].group);
    try std.testing.expectEqual(@as(i64, -56), parsed.subscriptions[1].channel.access_hash);
    try std.testing.expectEqual(@as(u32, 3600), parsed.pfs_seconds);
    try std.testing.expectEqual(@as(?i32, 7), parsed.recover_from_id);
    try std.testing.expectEqual(@as(?i32, 11), parsed.recover_through_id);
    var defaults: TestArgs = .{ .values = &.{} };
    const empty = try Options.parse(&defaults);
    try std.testing.expect(!empty.echo and !empty.interactive);
    try std.testing.expectEqual(@as(usize, 0), empty.subscription_count);
}

test "Bot options make echo-first explicit and single-shot" {
    var args: TestArgs = .{ .values = &.{"--echo-first"} };
    const parsed = try Options.parse(&args);
    try std.testing.expect(parsed.echo_first);
    try std.testing.expectEqual(@as(usize, 1), parsed.max_replies);
    try std.testing.expectEqual(@as(u64, 120), parsed.duration);
    var extra: TestArgs = .{ .values = &.{ "--echo-first", "--max-replies", "2" } };
    try std.testing.expectError(error.InvalidArgument, Options.parse(&extra));
    try std.testing.expect(!parsed.echo);

    var unsafe: TestArgs = .{ .values = &.{ "--echo-first", "--group", "12" } };
    try std.testing.expectError(error.InvalidArgument, Options.parse(&unsafe));
}

test "Bot options reject ambiguous or unsafe execution settings" {
    var duplicate: TestArgs = .{ .values = &.{ "--group", "12", "--group", "12" } };
    try std.testing.expectError(error.DuplicateSubscription, Options.parse(&duplicate));
    var channel: TestArgs = .{ .values = &.{ "--channel", "34:0" } };
    try std.testing.expectError(error.InvalidChannel, Options.parse(&channel));
    var lifetime: TestArgs = .{ .values = &.{ "--pfs-seconds", "59" } };
    try std.testing.expectError(error.InvalidArgument, Options.parse(&lifetime));
    var partial: TestArgs = .{ .values = &.{ "--recover-from-id", "7" } };
    try std.testing.expectError(error.InvalidHistoryBounds, Options.parse(&partial));
    var reversed: TestArgs = .{ .values = &.{
        "--recover-from-id", "12", "--recover-through-id", "7",
    } };
    try std.testing.expectError(error.InvalidHistoryBounds, Options.parse(&reversed));
}

test "Bot options require an explicit exclusive baseline reset" {
    var args: TestArgs = .{ .values = &.{ "--reset-baseline", "--pfs-seconds", "0" } };
    const parsed = try Options.parse(&args);
    try std.testing.expect(parsed.reset_baseline);
    try std.testing.expectEqual(@as(u32, 0), parsed.pfs_seconds);
    var conflict: TestArgs = .{ .values = &.{
        "--reset-baseline", "--recover-from-id", "7", "--recover-through-id", "9",
    } };
    try std.testing.expectError(error.InvalidHistoryBounds, Options.parse(&conflict));
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
