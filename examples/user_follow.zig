//! Count incoming text events without sending messages or retaining borrowed data.
//! The encrypted user store is read-only; only the global update cursor is written.

const std = @import("std");
const builtin = @import("builtin");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const stop = @import("bot_echo/stop.zig");
const store = zmt.auth.user_store;
const Environment = std.process.Environ.Map;
const Dir = std.Io.Dir;

const usage =
    \\Usage: user-follow --live-user [--duration SECONDS] | --help
    \\Count incoming text and edit callbacks on Telegram production. Ctrl+C stops early.
    \\Duration: 1-86400 seconds after restore (default 60). No login prompts or sends.
    \\Set ZMTPROTO_API_ID, ZMTPROTO_USER_ID, ZMTPROTO_USER_STORE_KEY (64 hex digits),
    \\ZMTPROTO_USER_STORE_DIR (SDK encrypted store, not a Windows profile) and
    \\ZMTPROTO_CURSOR_DIR (separate global cursor; no channel subscriptions).
    \\Use existing private absolute directories (0700 on POSIX, private ACL on Windows).
    \\Stop other users of the store and cursor first. Reuse the cursor to catch up.
    \\
;

fn parse(args: []const [:0]const u8) !?u64 {
    if (args.len == 0) return null;
    if (args.len == 1 and (std.mem.eql(u8, args[0], "--help") or
        std.mem.eql(u8, args[0], "-h"))) return null;
    if (!std.mem.eql(u8, args[0], "--live-user")) return error.InvalidArgument;
    if (args.len == 1) return 60;
    if (args.len != 3 or !std.mem.eql(u8, args[1], "--duration")) return error.InvalidArgument;
    const seconds = std.fmt.parseInt(u64, args[2], 10) catch return error.InvalidDuration;
    if (seconds == 0 or seconds > 86400) return error.InvalidDuration;
    return seconds;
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
    const seconds = try parse(argv[@min(1, argv.len)..]) orelse {
        std.debug.print("{s}", .{usage});
        return;
    };

    var guard = try stop.Guard.init();
    defer guard.deinit();
    var counts: Counts = .{};
    run(init.io, init.environ_map, seconds, &counts) catch |err| {
        if (err != error.Canceled or !stop.requested.load(.acquire)) return err;
    };
    std.debug.print("User follow stopped: incoming texts {d}, edits {d}.\n", .{
        counts.texts,
        counts.edits,
    });
}

const Counts = struct {
    texts: u64 = 0,
    edits: u64 = 0,

    fn onText(context: ?*anyopaque, event: sdk.events.Text) !void {
        if (event.outgoing) return;
        const self: *Counts = @ptrCast(@alignCast(context.?));
        if (event.edited) {
            self.edits +|= 1;
        } else {
            self.texts +|= 1;
        }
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

fn run(io: std.Io, env: *const Environment, seconds: u64, counts: *Counts) !void {
    var state = try State.load(io, env);
    defer state.cursor.close(io);
    defer state.saved.clear();

    // Session borrows the loop and callback context. Do not move either after init.
    const session = try std.heap.page_allocator.create(sdk.Session);
    defer std.heap.page_allocator.destroy(session);
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 64,
        .resources = 8,
        .events = 64,
        .inbox = 0,
        .file_threads = 0,
    });
    defer {
        loop.shutdown() catch |err| fatal(err);
        loop.deinit() catch |err| fatal(err);
    }
    try session.init(io, &loop, &stop.requested, .{
        .context = counts,
        .on_text = Counts.onText,
    });
    defer {
        // If closing fails, pending I/O can still borrow the session. Never free it then.
        session.close() catch |err| fatal(err);
        std.crypto.secureZero(u8, std.mem.asBytes(session));
    }

    const metadata: zmt.api.connection.Init = .{
        .api_id = state.saved.api_id,
        .device_model = "zmtproto user follow",
        .system_version = @tagName(builtin.os.tag),
        .app_version = "0.0.0",
    };
    try session.restoreUser(metadata, &state.saved, session.now() +| 30 * std.time.ns_per_s);
    state.saved.clear();
    // follow establishes the first baseline or catches up from the persisted cursor.
    // Reuse the same metadata so every reconnect also verifies the saved identity.
    _ = try session.follow(.{
        .dir = state.cursor,
        .user_init = metadata,
    }, session.now() +| seconds * std.time.ns_per_s);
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
    try std.testing.expectEqual(60, (try parse(&.{"--live-user"})).?);
    try std.testing.expectEqual(86400, (try parse(&.{ "--live-user", "--duration", "86400" })).?);
    for ([_][:0]const u8{ "-1", "0", "86401", "invalid" }) |duration| {
        try std.testing.expectError(error.InvalidDuration, parse(&.{
            "--live-user", "--duration", duration,
        }));
    }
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
    var event: sdk.events.Text = .{
        .id = 1,
        .peer = .{ .user = 2 },
        .sender = null,
        .date = 3,
        .text = "example",
        .outgoing = false,
        .edited = false,
    };
    try Counts.onText(&counts, event);
    event.edited = true;
    try Counts.onText(&counts, event);
    event.outgoing = true;
    try Counts.onText(&counts, event);
    try std.testing.expectEqual(Counts{ .texts = 1, .edits = 1 }, counts);
}
