//! Count update callbacks without sending messages or retaining borrowed data.
//! The encrypted user store is read-only; only the global update cursor is written.

const std = @import("std");
const builtin = @import("builtin");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const stop = @import("bot_echo/stop.zig");
const profile = @import("user_profile");
const store = zmt.auth.user_store;
const Environment = std.process.Environ.Map;
const Dir = std.Io.Dir;

const usage =
    \\Usage: user-follow (--live-user | --live-profile) [--duration SECONDS] [--progress] | --help
    \\--progress prints anonymous transport counters after catch-up and each heartbeat sent.
    \\Count incoming text, media and service callbacks plus all deletion batches.
    \\Connect to Telegram production only with an explicit live mode. Ctrl+C stops early.
    \\Duration: 1-86400 seconds after restore (default 60). No login prompts or sends.
    \\--live-profile: Windows only. Reuse the session-probe --live-enroll profile and
    \\its own update cursor. The profile is locked until this process exits.
    \\--live-user: set ZMTPROTO_API_ID, ZMTPROTO_USER_ID, ZMTPROTO_USER_STORE_KEY (64 hex digits),
    \\ZMTPROTO_USER_STORE_DIR (SDK encrypted store, not a Windows profile) and
    \\ZMTPROTO_CURSOR_DIR (separate global cursor; no channel subscriptions).
    \\Use existing private absolute directories (0700 on POSIX, private ACL on Windows).
    \\Stop other users of the store and cursor first. Reuse the cursor to catch up.
    \\
;

const Options = struct {
    mode: enum { user, profile },
    seconds: u64 = 60,
    progress: bool = false,
};

fn parse(args: []const [:0]const u8) !?Options {
    if (args.len == 0) return null;
    if (args.len == 1 and (std.mem.eql(u8, args[0], "--help") or
        std.mem.eql(u8, args[0], "-h"))) return null;
    var options: Options = .{ .mode = if (std.mem.eql(u8, args[0], "--live-user"))
        .user
    else if (std.mem.eql(u8, args[0], "--live-profile"))
        .profile
    else
        return error.InvalidArgument };
    var have_duration = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--progress")) {
            if (options.progress) return error.InvalidArgument;
            options.progress = true;
        } else if (std.mem.eql(u8, args[i], "--duration")) {
            if (have_duration or i + 1 == args.len) return error.InvalidArgument;
            have_duration = true;
            i += 1;
            options.seconds = std.fmt.parseInt(u64, args[i], 10) catch return error.InvalidDuration;
            if (options.seconds == 0 or options.seconds > 86400) return error.InvalidDuration;
        } else return error.InvalidArgument;
    }
    return options;
}

pub fn main(init: std.process.Init) u8 {
    execute(init) catch |err| {
        // Never print arguments, paths, server-provided details or account data.
        std.debug.print("User follow failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn execute(init: std.process.Init) !void {
    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    const options = try parse(argv[@min(1, argv.len)..]) orelse {
        std.debug.print("{s}", .{usage});
        return;
    };

    var guard = try stop.Guard.init();
    defer guard.deinit();
    var counts: Counts = .{};
    run(init.io, init.environ_map, options, &counts) catch |err| {
        if (err != error.Canceled or !stop.requested.load(.acquire)) return err;
    };
    std.debug.print(
        "User follow stopped: incoming texts {d}, text edits {d}, media {d}, " ++
            "media edits {d}, service messages {d}, service edits {d}, deletion batches {d}.\n",
        .{
            counts.texts,    counts.edits,         counts.media,     counts.media_edits,
            counts.services, counts.service_edits, counts.deletions,
        },
    );
}

const Counts = struct {
    texts: u64 = 0,
    edits: u64 = 0,
    media: u64 = 0,
    media_edits: u64 = 0,
    services: u64 = 0,
    service_edits: u64 = 0,
    deletions: u64 = 0,

    fn onText(context: ?*anyopaque, event: sdk.events.Text) !void {
        const self: *Counts = @ptrCast(@alignCast(context.?));
        if (event.edited) self.edits +|= 1 else self.texts +|= 1;
    }

    fn onMedia(context: ?*anyopaque, event: sdk.events.Media) !void {
        const self: *Counts = @ptrCast(@alignCast(context.?));
        if (event.edited) self.media_edits +|= 1 else self.media +|= 1;
    }

    fn onService(context: ?*anyopaque, event: sdk.events.Service) !void {
        const self: *Counts = @ptrCast(@alignCast(context.?));
        if (event.edited) self.service_edits +|= 1 else self.services +|= 1;
    }

    fn onDelete(context: ?*anyopaque, _: sdk.events.Delete) !void {
        const self: *Counts = @ptrCast(@alignCast(context.?));
        self.deletions +|= 1;
    }
};

fn openPrivate(io: std.Io, path: []const u8) !Dir {
    const dir = try Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false });
    errdefer dir.close(io);
    if (builtin.os.tag != .windows and (try dir.stat(io)).permissions.toMode() & 0o077 != 0)
        return error.DirectoryNotPrivate;
    return dir;
}

const State = struct {
    saved: store.Snapshot,
    cursor: Dir,

    fn load(io: std.Io, env: *const Environment) !State {
        // Erase the process map's copies as soon as the store has been opened.
        defer for ([_][]const u8{
            "ZMTPROTO_API_ID",
            "ZMTPROTO_USER_ID",
            "ZMTPROTO_USER_STORE_KEY",
            "ZMTPROTO_USER_STORE_DIR",
            "ZMTPROTO_CURSOR_DIR",
        }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        };
        const api = env.get("ZMTPROTO_API_ID") orelse return error.MissingApiId;
        const api_id = std.fmt.parseInt(i32, api, 10) catch return error.InvalidApiId;
        if (api_id <= 0) return error.InvalidApiId;
        const user = env.get("ZMTPROTO_USER_ID") orelse return error.MissingUserId;
        const user_id = std.fmt.parseInt(i64, user, 10) catch return error.InvalidUserId;
        if (user_id <= 0) return error.InvalidUserId;

        const path = env.get("ZMTPROTO_USER_STORE_DIR") orelse return error.MissingUserStoreDir;
        if (!Dir.path.isAbsolute(path)) return error.InvalidUserStoreDir;
        const cursor_path = env.get("ZMTPROTO_CURSOR_DIR") orelse return error.MissingCursorDir;
        if (!Dir.path.isAbsolute(cursor_path)) return error.InvalidCursorDir;
        const hex = env.get("ZMTPROTO_USER_STORE_KEY") orelse return error.MissingUserStoreKey;
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        if (hex.len != 2 * key.len) return error.InvalidUserStoreKey;
        _ = std.fmt.hexToBytes(&key, hex) catch return error.InvalidUserStoreKey;

        const auth = try openPrivate(io, path);
        defer auth.close(io);
        const cursor = try openPrivate(io, cursor_path);
        errdefer cursor.close(io);
        if ((try auth.stat(io)).inode == (try cursor.stat(io)).inode)
            return error.SharedStateDirectory;
        return .{
            .saved = try store.load(io, auth, &key, api_id, user_id),
            .cursor = cursor,
        };
    }
};

fn countRoutes(counts: *Counts) [2]sdk.dispatch.Route {
    return .{
        .{
            .filter = .{ .direction = .incoming },
            .handlers = .{
                .context = counts,
                .on_text = Counts.onText,
                .on_media = Counts.onMedia,
                .on_service = Counts.onService,
            },
        },
        // Deletion updates have no direction, even for a channel.
        .{ .handlers = .{ .context = counts, .on_delete = Counts.onDelete } },
    };
}

fn run(io: std.Io, env: *const Environment, options: Options, counts: *Counts) !void {
    const local = if (options.mode == .profile) try profile.Profile.open(io, env, false) else null;
    defer if (local) |p| p.close(io);

    const routes = countRoutes(counts);
    var dispatcher = try sdk.dispatch.Dispatcher.init(&routes);
    const runtime = try sdk.Runtime.create(std.heap.page_allocator, io, .{
        .stop = &stop.requested,
        .handlers = dispatcher.handlers(),
    });
    defer runtime.destroy() catch |err| fatal(err);
    const session = &runtime.session;

    var metadata: zmt.api.connection.Init = undefined;
    const cursor = if (local) |p| blk: {
        _ = try p.restore(io, session, null);
        metadata = profile.connection(session.api_id);
        break :blk p.dir;
    } else blk: {
        var state = try State.load(io, env);
        defer state.saved.clear();
        errdefer state.cursor.close(io);
        metadata = .{
            .api_id = state.saved.api_id,
            .device_model = "zmtproto user follow",
            .system_version = @tagName(builtin.os.tag),
            .app_version = "0.0.0",
        };
        try session.restoreUser(metadata, &state.saved, session.now() +| 30 * std.time.ns_per_s);
        break :blk state.cursor;
    };
    defer if (local == null) cursor.close(io);
    std.debug.print("User authorization restored. Following updates.\n", .{});
    var stats: sdk.FollowStats = .{};
    defer printStats("", stats);
    // Keep the same cursor lock and retry budget for the entire observation.
    _ = try session.follow(.{
        .dir = cursor,
        .user_init = metadata,
        .retry = .{ .reset_after_ns = 5 * std.time.ns_per_min },
        .stats = &stats,
        .progress = if (options.progress) onProgress else null,
    }, session.now() +| options.seconds * std.time.ns_per_s);
}

fn onProgress(_: ?*anyopaque, stats: sdk.FollowStats) void {
    printStats("Progress: ", stats);
}

fn printStats(comptime prefix: []const u8, stats: sdk.FollowStats) void {
    std.debug.print(
        prefix ++ "Heartbeats {d}, matched Pongs {d}, reconnect attempts {d}, " ++
            "recoveries {d}, last failure {s}, " ++
            "timeouts {d}, last timeout {s}, salt requests {d}, " ++
            "schedules received {d}, scheduled rotations {d}, salt corrections {d}, " ++
            "salt mismatches {d}, last mismatch {s}.\n",
        .{
            stats.heartbeats,
            stats.pongs,
            stats.reconnect_attempts,
            stats.recoveries,
            if (stats.last_failure) |stage| @tagName(stage) else "none",
            stats.timeouts,
            if (stats.last_timeout) |stage| @tagName(stage) else "none",
            stats.salt_requests,
            stats.salt_schedules,
            stats.salt_rotations,
            stats.salt_corrections,
            stats.salt_mismatches,
            if (stats.last_mismatch) |kind| @tagName(kind) else "none",
        },
    );
}

fn fatal(err: anyerror) noreturn {
    std.debug.print("User follow cleanup failed: {s}\n", .{@errorName(err)});
    std.process.exit(1);
}

test "user follow stays offline unless explicitly requested with bounded duration" {
    try std.testing.expect(try parse(&.{}) == null);
    try std.testing.expect(try parse(&.{"--help"}) == null);
    try std.testing.expectError(error.InvalidArgument, parse(&.{ "--help", "--live-user" }));
    try std.testing.expectError(error.InvalidArgument, parse(&.{ "--duration", "1" }));
    try std.testing.expectEqual(Options{ .mode = .user }, (try parse(&.{"--live-user"})).?);
    try std.testing.expectEqual(Options{ .mode = .profile }, (try parse(&.{"--live-profile"})).?);
    try std.testing.expectError(error.InvalidArgument, parse(&.{ "--live-profile", "--live-user" }));
    try std.testing.expectEqual(86400, (try parse(&.{ "--live-user", "--duration", "86400" })).?.seconds);
    for ([_][:0]const u8{ "-1", "0", "86401", "invalid" }) |duration| {
        try std.testing.expectError(error.InvalidDuration, parse(&.{
            "--live-user", "--duration", duration,
        }));
    }
}

test "progress requires an explicit live mode and accepts either flag order" {
    try std.testing.expectError(error.InvalidArgument, parse(&.{"--progress"}));
    try std.testing.expectError(error.InvalidArgument, parse(&.{
        "--live-user", "--progress", "--progress",
    }));
    try std.testing.expectError(error.InvalidArgument, parse(&.{
        "--live-profile", "--duration", "10", "--duration", "20",
    }));
    try std.testing.expectError(error.InvalidArgument, parse(&.{ "--live-user", "--duration" }));
    const user = try parse(&.{ "--live-user", "--progress", "--duration", "90" });
    const local = try parse(&.{ "--live-profile", "--duration", "90", "--progress" });
    try std.testing.expect(user.?.progress and user.?.seconds == 90);
    try std.testing.expect(local.?.progress and local.?.seconds == 90);
    try std.testing.expect(!(try parse(&.{"--live-profile"})).?.progress);
}

test "user follow requires an explicit absolute cursor directory" {
    const path = if (builtin.os.tag == .windows) "C:\\private" else "/private";
    for ([_]?[]const u8{ null, "", "relative" }) |cursor| {
        var env = Environment.init(std.testing.allocator);
        defer env.deinit();
        try env.put("ZMTPROTO_API_ID", "123");
        try env.put("ZMTPROTO_USER_ID", "5000000001");
        try env.put("ZMTPROTO_USER_STORE_DIR", path);
        if (cursor) |value| try env.put("ZMTPROTO_CURSOR_DIR", value);
        const expected = if (cursor == null) error.MissingCursorDir else error.InvalidCursorDir;
        try std.testing.expectError(expected, State.load(std.Io.failing, &env));
    }
}

test "user follow rejects a shared cursor directory before loading authorization" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const permissions: Dir.Permissions = if (builtin.os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);
    try tmp.dir.createDir(io, "store", permissions);
    var buffer: [Dir.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPathFile(io, "store", &buffer)];
    var env = Environment.init(std.testing.allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_API_ID", "123");
    try env.put("ZMTPROTO_USER_ID", "5000000001");
    try env.put("ZMTPROTO_USER_STORE_KEY", &@as([64]u8, @splat('1')));
    try env.put("ZMTPROTO_USER_STORE_DIR", path);
    try env.put("ZMTPROTO_CURSOR_DIR", path);
    try std.testing.expectError(error.SharedStateDirectory, State.load(io, &env));
    try std.testing.expect(std.mem.allEqual(u8, env.get("ZMTPROTO_USER_STORE_KEY").?, 0));
}

test "user follow counts incoming callbacks without counting outgoing messages" {
    var counts: Counts = .{};
    const routes = countRoutes(&counts);
    var dispatcher = try sdk.dispatch.Dispatcher.init(&routes);
    const handlers = dispatcher.handlers();
    var event: sdk.events.Text = .{
        .id = 1,
        .peer = .{ .user = 2 },
        .sender = null,
        .date = 3,
        .text = "example",
        .outgoing = false,
        .edited = false,
    };
    try handlers.on_text.?(handlers.context, event);
    event.edited = true;
    try handlers.on_text.?(handlers.context, event);
    event.outgoing = true;
    try handlers.on_text.?(handlers.context, event);
    try std.testing.expectEqual(Counts{ .texts = 1, .edits = 1 }, counts);
}

test "user follow counts incoming attachments and service actions plus directionless batches" {
    var counts: Counts = .{};
    const routes = countRoutes(&counts);
    var dispatcher = try sdk.dispatch.Dispatcher.init(&routes);
    const handlers = dispatcher.handlers();
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, zmt.api.constructor_ids.messageMediaUnsupported, .little);
    for ([_]bool{ false, true }) |outgoing| {
        for ([_]bool{ false, true }) |edited| {
            try handlers.on_media.?(handlers.context, .{
                .id = 3,
                .peer = .{ .chat = 1 },
                .sender = null,
                .date = 1,
                .caption = "",
                .media = .{ .bytes = &bytes, .limits = .{} },
                .outgoing = outgoing,
                .edited = edited,
            });
            try handlers.on_service.?(handlers.context, .{
                .id = 4,
                .peer = .{ .chat = 1 },
                .sender = null,
                .date = 1,
                .action = .messageActionPinMessage,
                .reply_to = null,
                .outgoing = outgoing,
                .edited = edited,
            });
        }
    }
    for ([_]?i64{ null, 7 }) |channel_id| {
        try handlers.on_delete.?(handlers.context, .{
            .channel_id = channel_id,
            .ids = try zmt.api.full.Vector(i32).fromSlice(&.{ 3, 4 }, .{}),
        });
    }
    try std.testing.expectEqual(Counts{
        .media = 1,
        .media_edits = 1,
        .services = 1,
        .service_edits = 1,
        .deletions = 2,
    }, counts);
}
