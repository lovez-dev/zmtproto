//! Opt-in Session verification. Media, album and recovery modes send test messages;
//! --live-login creates and logs out a disposable user authorization.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const Session = @import("zmtproto_mox").Session;
const Environment = std.process.Environ.Map;
const store = zmt.auth.user_store;

const usage =
    \\Usage: session-probe --live-bot | --live-user | --live-login | --live-media | --live-album | --live-recovery | --help
    \\All live modes contact Telegram production. Set ZMTPROTO_API_ID unless prompted.
    \\Bot: ZMTPROTO_API_HASH, ZMTPROTO_BOT_TOKEN, optional ZMTPROTO_DC (1-5, default 2).
    \\Media: Bot settings and ZMTPROTO_STATE_DIR (existing private absolute directory).
    \\       A new private challenge triggers one test document and one photo.
    \\Album: same settings as media. A private challenge triggers a two-photo album
    \\       and a temporary reply. Only that reply is edited and revoked.
    \\Recovery: same settings. Send the printed challenge while offline, then create
    \\          the indicated resume file to test catch-up and same-chat forwarding.
    \\User: ZMTPROTO_USER_ID, ZMTPROTO_USER_STORE_DIR (absolute private directory),
    \\      ZMTPROTO_USER_STORE_KEY (64 hex digits). Stop other users of this store first.
    \\Login (Windows): use the masked dialogs (Ctrl+V or right-click > Paste) for
    \\      app ID/hash if unset, phone, code and optional two-step password.
    \\      ZMTPROTO_DC defaults to 2.
    \\      Checks a temporary encrypted store, identity, dialogs and Saved Messages,
    \\      then logs out only this new login. No messages are sent.
    \\
;

const Mode = enum { bot, user, login, media, album, recovery };

fn parse(first: ?[]const u8, extra: ?[]const u8) !?Mode {
    const arg = first orelse return error.ExpectedOneMode;
    if (extra != null) return error.ExpectedOneMode;
    if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return null;
    if (std.mem.eql(u8, arg, "--live-bot")) return .bot;
    if (std.mem.eql(u8, arg, "--live-media")) return .media;
    if (std.mem.eql(u8, arg, "--live-album")) return .album;
    if (std.mem.eql(u8, arg, "--live-recovery")) return .recovery;
    if (std.mem.eql(u8, arg, "--live-user")) return .user;
    if (std.mem.eql(u8, arg, "--live-login")) return .login;
    return error.InvalidArgument;
}

pub fn main(init: std.process.Init) u8 {
    execute(init) catch |err| {
        // Only static Zig error names, never arguments, RPC details or account data.
        std.debug.print("Session probe failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn execute(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    const arg = args.next();
    const mode = try parse(arg, args.next()) orelse {
        std.debug.print("{s}", .{usage});
        return;
    };

    try probe(init.io, init.environ_map, mode);
    if (mode == .login) {
        std.debug.print("Login probe succeeded: authorization restored, identity, state, dialogs and Saved Messages checked; logged out.\n", .{});
        return;
    }
    if (mode == .recovery) {
        std.debug.print("Recovery probe succeeded: reconnect, catch-up and forward confirmed.\n", .{});
        return;
    }
    if (mode == .album) {
        std.debug.print("Album probe succeeded: album, reply, edit and deletion confirmed.\n", .{});
        return;
    }
    if (mode == .media) {
        std.debug.print("Media probe succeeded: both sends confirmed, document verified.\n", .{});
        return;
    }
    std.debug.print("Session probe succeeded: identity verified and update state decoded.\n", .{});
}

const Bot = struct {
    credentials: zmt.auth.bot.Credentials,
    dc: i32,
    expected_id: i64,

    fn load(env: *const Environment) !Bot {
        const credentials = try zmt.auth.bot.Credentials.fromEnvironment(env);
        const token = credentials.bot_token;
        const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidBotToken;
        const id = std.fmt.parseInt(i64, token[0..colon], 10) catch return error.InvalidBotToken;
        if (id <= 0) return error.InvalidBotToken;
        const dc = env.get("ZMTPROTO_DC") orelse "2";
        if (dc.len != 1 or dc[0] < '1' or dc[0] > '5') return error.InvalidDc;
        return .{ .credentials = credentials, .dc = dc[0] - '0', .expected_id = id };
    }
};

fn loadUser(io: std.Io, env: *const Environment) !store.Snapshot {
    const api = env.get("ZMTPROTO_API_ID") orelse return error.MissingApiId;
    const api_id = std.fmt.parseInt(i32, api, 10) catch return error.InvalidApiId;
    if (api_id <= 0) return error.InvalidApiId;
    const user = env.get("ZMTPROTO_USER_ID") orelse return error.MissingUserId;
    const user_id = std.fmt.parseInt(i64, user, 10) catch return error.InvalidUserId;
    if (user_id <= 0) return error.InvalidUserId;

    const path = env.get("ZMTPROTO_USER_STORE_DIR") orelse return error.MissingUserStoreDir;
    if (!std.Io.Dir.path.isAbsolute(path)) return error.InvalidUserStoreDir;
    const hex = env.get("ZMTPROTO_USER_STORE_KEY") orelse return error.MissingUserStoreKey;
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    if (hex.len != 2 * key.len) return error.InvalidUserStoreKey;
    _ = std.fmt.hexToBytes(&key, hex) catch return error.InvalidUserStoreKey;

    const dir = try std.Io.Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false });
    defer dir.close(io);
    return store.load(io, dir, &key, api_id, user_id);
}

fn verify(io: std.Io, env: *const Environment, mode: Mode, session: *Session) !void {
    defer {
        // The process-owned environment map holds copies, not the parent shell's values.
        for ([_][]const u8{
            "ZMTPROTO_API_ID",
            "ZMTPROTO_API_HASH",
            "ZMTPROTO_BOT_TOKEN",
            "ZMTPROTO_USER_ID",
            "ZMTPROTO_USER_STORE_DIR",
            "ZMTPROTO_USER_STORE_KEY",
        }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
    }
    const parent = switch (mode) {
        .album, .media, .recovery => try openMediaParent(io, env),
        .user, .login, .bot => null,
    };
    defer if (parent) |dir| dir.close(io);
    const until = session.now() +| 30 * std.time.ns_per_s;
    switch (mode) {
        .login => return @import("user_login.zig").run(session, io, env),
        .bot, .media, .album, .recovery => {
            const bot = try Bot.load(env);
            try session.connectBot(bot.dc, bot.credentials, until);
            const account = session.identity() orelse return error.UnexpectedAccountIdentity;
            if (account != .bot or account.bot != bot.expected_id)
                return error.UnexpectedAccountIdentity;
        },
        .user => {
            var saved = try loadUser(io, env);
            defer saved.clear();
            try session.restoreUser(.{
                .api_id = saved.api_id,
                .device_model = "zmtproto session probe",
                .system_version = @tagName(@import("builtin").os.tag),
                .app_version = "0.0.0",
            }, &saved, until);
        },
    }

    // getMe checks the self flag, account ID and account kind against the session.
    var output: [64 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &output);
    _ = try session.getMe(&output, until);
    const baseline = try session.startUpdates(until);
    if (parent) |dir| {
        if (mode == .recovery) {
            return @import("recovery_probe.zig").run(session, io, dir, baseline);
        }
        const scenario = @import("media_roundtrip.zig");
        try scenario.run(session, io, dir, if (mode == .album) .album else .media);
    }
}

fn openMediaParent(io: std.Io, env: *const Environment) !std.Io.Dir {
    const path = env.get("ZMTPROTO_STATE_DIR") orelse return error.MissingStateDirectory;
    if (!std.Io.Dir.path.isAbsolute(path)) return error.InvalidStateDirectory;
    return std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true, .follow_symlinks = false });
}

test {
    _ = @import("media_roundtrip.zig");
    _ = @import("user_login.zig");
    _ = @import("console_input.zig");
    _ = @import("recovery_probe.zig");
}

fn probe(io: std.Io, env: *const Environment, mode: Mode) !void {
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

    const session = try std.heap.page_allocator.create(Session);
    defer std.heap.page_allocator.destroy(session);
    defer if (mode == .login) std.crypto.secureZero(u8, std.mem.asBytes(session));
    try session.init(io, &loop, null, .{});
    const result = verify(io, env, mode, session);
    // Copy only validated numeric hints before close clears the diagnostics.
    if (session.client.retry_after_seconds) |seconds| {
        std.debug.print("Telegram requested a wait of {d} seconds.\n", .{seconds});
    } else if (mode != .user and mode != .login) {
        if (session.client.migration_dc) |dc| {
            if (dc >= 1 and dc <= 5)
                std.debug.print("Bot authorization requires ZMTPROTO_DC={d}.\n", .{dc});
        }
    }
    session.close() catch |err| {
        // Pending I/O may still borrow session storage. Do not unwind past it.
        session.client.handshake.clear();
        if (session.client.key) |*key| key.clear();
        fatal(err);
    };
    try result;
    const stats = loop.stats();
    if (stats.active_operations != 0 or stats.active_resources != 0 or
        stats.completions_queued != 0) return error.CleanupIncomplete;
}

fn fatal(err: anyerror) noreturn {
    std.debug.print("Session probe cleanup failed: {s}\n", .{@errorName(err)});
    std.process.exit(1);
}

test "only one explicit live mode enables a session probe" {
    try std.testing.expectEqual(Mode.login, (try parse("--live-login", null)).?);
    try std.testing.expectError(error.ExpectedOneMode, parse("--live-login", "--live-user"));
    try std.testing.expectEqual(Mode.bot, (try parse("--live-bot", null)).?);
    try std.testing.expectEqual(Mode.media, (try parse("--live-media", null)).?);
    try std.testing.expectEqual(Mode.album, (try parse("--live-album", null)).?);
    try std.testing.expectEqual(Mode.recovery, (try parse("--live-recovery", null)).?);
    try std.testing.expectError(error.ExpectedOneMode, parse("--live-recovery", "--live-bot"));
    try std.testing.expectError(error.ExpectedOneMode, parse("--live-album", "--live-media"));
    try std.testing.expectError(error.ExpectedOneMode, parse("--live-media", "--live-bot"));
    try std.testing.expectEqual(Mode.user, (try parse("--live-user", null)).?);
    try std.testing.expect(try parse("--help", null) == null);
    try std.testing.expectError(error.ExpectedOneMode, parse(null, null));
    try std.testing.expectError(error.ExpectedOneMode, parse("--live-bot", "--live-user"));
    try std.testing.expectError(error.InvalidArgument, parse("--token", null));
}

test "bot preflight requires credentials and a production DC" {
    var env = Environment.init(std.testing.allocator);
    defer env.deinit();
    try std.testing.expectError(error.MissingApiId, Bot.load(&env));
    try env.put("ZMTPROTO_API_ID", "123");
    try env.put("ZMTPROTO_API_HASH", &@as([32]u8, @splat('0')));
    try std.testing.expectError(error.MissingBotToken, Bot.load(&env));
    try env.put("ZMTPROTO_BOT_TOKEN", "0:placeholder");
    try std.testing.expectError(error.InvalidBotToken, Bot.load(&env));
    try env.put("ZMTPROTO_BOT_TOKEN", "123:placeholder");
    try std.testing.expectEqual(2, (try Bot.load(&env)).dc);
    try env.put("ZMTPROTO_DC", "6");
    try std.testing.expectError(error.InvalidDc, Bot.load(&env));
}

test "user preflight requires a separate expected identity and an encrypted store" {
    var env = Environment.init(std.testing.allocator);
    defer env.deinit();
    const io = std.testing.io;
    try std.testing.expectError(error.MissingApiId, loadUser(io, &env));
    try env.put("ZMTPROTO_API_ID", "123");
    try std.testing.expectError(error.MissingUserId, loadUser(io, &env));
    try env.put("ZMTPROTO_USER_ID", "5000000001");
    try std.testing.expectError(error.MissingUserStoreDir, loadUser(io, &env));
    try env.put("ZMTPROTO_USER_STORE_DIR", "relative");
    try std.testing.expectError(error.InvalidUserStoreDir, loadUser(io, &env));
    const dir = if (@import("builtin").os.tag == .windows) "C:\\private" else "/private";
    try env.put("ZMTPROTO_USER_STORE_DIR", dir);
    try std.testing.expectError(error.MissingUserStoreKey, loadUser(io, &env));
    try env.put("ZMTPROTO_USER_STORE_KEY", &@as([64]u8, @splat('g')));
    try std.testing.expectError(error.InvalidUserStoreKey, loadUser(io, &env));
}
