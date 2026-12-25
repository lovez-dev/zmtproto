//! Interactive acceptance check for the operator's own existing account.
//! A disposable store tests reconnect without opening any existing user session.
const std = @import("std");
const zmt = @import("zmtproto");
const Session = @import("zmtproto_mox").Session;
const Console = @import("console_input.zig").Console;
const Environment = std.process.Environ.Map;
const Dir = std.Io.Dir;
const user = zmt.auth.user;
const store = zmt.auth.user_store;
const timeout = 30 * std.time.ns_per_s;

pub const profile_device = "zmtproto local profile";

/// Only for an explicitly requested, persistent login. The caller owns rollback.
pub fn enroll(session: *Session, env: *const Environment, console: *Console) !i64 {
    var app = try App.load(env, console);
    defer std.crypto.secureZero(u8, &app.hash);
    app.persistent = true;
    return finish(session, console, try begin(session, console, &app));
}

const App = struct {
    api_id: i32,
    hash: [32]u8,
    dc: i32,
    persistent: bool = false,

    fn load(env: *const Environment, console: anytype) !App {
        const dc = env.get("ZMTPROTO_DC") orelse "2";
        if (dc.len != 1 or dc[0] < '1' or dc[0] > '5') return error.InvalidDc;
        var buf: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        const id = env.get("ZMTPROTO_API_ID") orelse try console.read("API ID: ", &buf);
        const api_id = std.fmt.parseInt(i32, id, 10) catch return error.InvalidApiId;
        if (api_id <= 0) return error.InvalidApiId;
        const hash = env.get("ZMTPROTO_API_HASH") orelse try console.read("API hash: ", &buf);
        if (hash.len != 32) return error.InvalidApiHash;
        for (hash) |c| if (!std.ascii.isHex(c)) return error.InvalidApiHash;
        return .{ .api_id = api_id, .hash = hash[0..32].*, .dc = dc[0] - '0' };
    }

    fn metadata(self: *const App) zmt.api.connection.Init {
        return .{
            .api_id = self.api_id,
            .device_model = if (self.persistent) profile_device else "zmtproto login probe",
            .system_version = @tagName(@import("builtin").os.tag),
            .app_version = "0.0.0",
        };
    }
};

fn begin(session: anytype, console: anytype, app: *const App) !user.State {
    var number: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &number);
    const phone = try console.read("Your phone (+country code and digits; Enter requests a code): ", &number);
    if (phone.len == 0) return error.LoginCanceled;
    const request: user.Start = .{ .init = app.metadata(), .api_hash = &app.hash, .phone = phone };
    return session.connectUser(app.dc, request, session.now() +| timeout) catch |err| {
        if (err != error.DcMigration) return err;
        const target = session.client.migration orelse return err;
        if (target.reason != .login or target.dc == app.dc or target.dc < 1 or target.dc > 5) return err;
        // Only an explicit login redirect can offer another sendCode. Never
        // replay a request on a timeout or forward a pending challenge.
        var prompt: [96]u8 = undefined;
        const message = try std.fmt.bufPrint(&prompt, "Telegram redirected login to DC {d}. Request code there? [y/N] ", .{target.dc});
        var answer: [1]u8 = undefined;
        const consent = try console.read(message, &answer);
        if (!std.mem.eql(u8, consent, "y")) return error.LoginCanceled;
        try session.close();
        return session.connectUser(target.dc, request, session.now() +| timeout);
    };
}

fn finish(session: anytype, console: anytype, initial: user.State) !i64 {
    var state = initial;
    // Each stage has one explicit input and its own network deadline. Time
    // waiting for the operator must not consume the next RPC's budget.
    if (state == .code) {
        var buffer: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &buffer);
        var prompt: [80]u8 = undefined;
        const message = try std.fmt.bufPrint(&prompt, "Telegram verification code ({s}): ", .{@tagName(state.code.delivery)});
        const code = try console.read(message, &buffer);
        if (code.len == 0) return error.LoginCanceled;
        state = try session.signIn(code, session.now() +| timeout);
    }
    if (state == .password) {
        var buffer: [1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &buffer);
        const password = try console.read("Telegram two-step verification password: ", &buffer);
        if (password.len == 0) return error.LoginCanceled;
        state = try session.checkPassword(password, session.now() +| timeout);
    }
    if (state != .authorized or state.authorized <= 0) return error.InvalidLoginState;
    return state.authorized;
}

fn roundTrip(session: anytype, io: std.Io, dir: Dir, app: *const App, id: i64) !void {
    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try io.randomSecure(&key);
    {
        var saved = try session.userSnapshot();
        defer saved.clear();
        if (saved.user_id != id or saved.api_id != app.api_id) return error.UnexpectedAccountIdentity;
        try store.save(io, dir, &key, &saved);
    }
    var loaded = try store.load(io, dir, &key, app.api_id, id);
    defer loaded.clear();
    try store.remove(io, dir);
    try session.close();
    try session.restoreUser(app.metadata(), &loaded, session.now() +| timeout);
    const restored = session.identity() orelse return error.UnexpectedAccountIdentity;
    if (restored != .user or restored.user != id) return error.UnexpectedAccountIdentity;
}

fn inspect(session: *Session, io: std.Io, dir: Dir, app: *const App, id: i64) !void {
    try roundTrip(session, io, dir, app, id);
    const out = try std.heap.page_allocator.alloc(u8, 1024 * 1024);
    defer std.heap.page_allocator.free(out);
    defer std.crypto.secureZero(u8, out);
    const until = session.now() +| timeout;
    _ = try session.getMe(out, until);
    _ = try session.startUpdates(until);
    _ = try session.getDialogs(.{ .limit = 1, .exclude_pinned = true }, out, until);
    _ = try session.getHistory(.{ .peer = .self, .limit = 1 }, out, until);
}

fn check(session: *Session, io: std.Io, dir: Dir, app: *const App, console: *Console) !void {
    const id = try finish(session, console, try begin(session, console, app));
    var logged_out = false;
    defer if (!logged_out) std.debug.print("Logout not confirmed. Check Telegram Settings > Devices for zmtproto login probe.\n", .{});
    const result = inspect(session, io, dir, app, id);
    // Never revoke an existing authorization or another identity. Make one
    // logout attempt even if a read-only query failed on a usable connection.
    if (session.identity()) |identity| {
        if (identity == .user and identity.user == id) {
            try session.logOutUser(session.now() +| timeout);
            logged_out = true;
        }
    }
    try result;
    if (!logged_out) return error.LogoutUnconfirmed;
}

pub fn run(session: *Session, io: std.Io, env: *const Environment) !void {
    var console = try Console.init();
    const path = env.get("LOCALAPPDATA") orelse return error.MissingLocalAppData;
    if (!Dir.path.isAbsolute(path)) return error.InvalidLocalAppData;
    const parent = try Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false });
    defer parent.close(io);
    std.debug.print(
        "Telegram production login test. Paste into the dialog, not this console.\n" ++
            "Reads identity, update state, one dialog and Saved Messages; logs out the new session.\n",
        .{},
    );
    var app = try App.load(env, &console);
    defer std.crypto.secureZero(u8, &app.hash);
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const name = "zmt-login-" ++ std.fmt.bytesToHex(nonce, .lower);
    const dir = try @import("media_roundtrip.zig").privateDir(io, parent, name);
    const result = check(session, io, dir, &app, &console);
    const cleanup = store.remove(io, dir);
    dir.close(io);
    try cleanup;
    try parent.deleteDir(io, name);
    try result;
}

const Input = struct {
    lines: []const []const u8,

    fn read(self: *Input, _: []const u8, out: []u8) ![]const u8 {
        if (self.lines.len == 0) return error.UnexpectedPrompt;
        const line = self.lines[0];
        self.lines = self.lines[1..];
        if (line.len > out.len) return error.InputTooLong;
        @memcpy(out[0..line.len], line);
        return out[0..line.len];
    }
};

const sample: App = .{ .api_id = 42, .hash = @splat('a'), .dc = 2 };
const Challenge = struct {
    client: struct { migration: ?zmt.api.dc_migration.Migration = .{ .dc = 4, .reason = .login } } = .{},
    requests: u8 = 0,
    closed: bool = false,
    signed_in: bool = false,
    password_checked: bool = false,

    fn now(_: *Challenge) u64 {
        return 1;
    }
    fn connectUser(self: *Challenge, dc: i32, request: user.Start, _: u64) !user.State {
        self.requests += 1;
        if (!std.mem.eql(u8, request.phone, "+123")) return error.UnexpectedPhone;
        if (self.requests == 1) return error.DcMigration;
        if (self.requests != 2 or dc != 4 or !self.closed) return error.UnexpectedRetry;
        return .{ .code = .{ .delivery = .app, .digits = 5, .timeout_seconds = null } };
    }
    fn close(self: *Challenge) !void {
        self.closed = true;
    }
    fn signIn(self: *Challenge, code: []const u8, _: u64) !user.State {
        if (self.signed_in) return error.UnexpectedRetry;
        self.signed_in = true;
        if (!std.mem.eql(u8, code, "00123")) return error.InvalidPhoneCode;
        return .password;
    }
    fn checkPassword(self: *Challenge, password: []const u8, _: u64) !user.State {
        if (!std.mem.eql(u8, password, " test ")) return error.InvalidPassword;
        self.password_checked = true;
        return .{ .authorized = 42 };
    }
};

test "login accepts local API prompts and rejects invalid environment overrides" {
    var env = Environment.init(std.testing.allocator);
    defer env.deinit();
    var input: Input = .{ .lines = &.{ "42", &sample.hash } };
    try std.testing.expectEqualDeep(sample, try App.load(&env, &input));
    try env.put("ZMTPROTO_API_ID", "42");
    try env.put("ZMTPROTO_API_HASH", "invalid");
    try std.testing.expectError(error.InvalidApiHash, App.load(&env, &input));
    try env.put("ZMTPROTO_DC", "0");
    try std.testing.expectError(error.InvalidDc, App.load(&env, &input));
}

test "login only follows one explicitly accepted login redirect; prompts on demand" {
    var session: Challenge = .{};
    var input: Input = .{ .lines = &.{ "+123", "y", "00123", " test " } };
    const state = try begin(&session, &input, &sample);
    try std.testing.expectEqual(42, try finish(&session, &input, state));
    try std.testing.expect(session.password_checked and session.requests == 2);
    try std.testing.expectEqual(43, try finish(&session, &input, .{ .authorized = 43 }));
}

test "login cancellation, unrelated redirects and invalid codes cannot trigger another request" {
    var session: Challenge = .{};
    var input: Input = .{ .lines = &.{ "", "+123", "n", "+123", "12345" } };
    try std.testing.expectError(error.LoginCanceled, begin(&session, &input, &sample));
    try std.testing.expectEqual(0, session.requests);
    try std.testing.expectError(error.LoginCanceled, begin(&session, &input, &sample));
    try std.testing.expect(session.requests == 1 and !session.closed);
    session = .{};
    session.client.migration.?.reason = .file;
    try std.testing.expectError(error.DcMigration, begin(&session, &input, &sample));
    try std.testing.expectEqual(1, session.requests);
    const code: user.State = .{ .code = .{ .delivery = .app, .digits = 5, .timeout_seconds = null } };
    try std.testing.expectError(error.InvalidPhoneCode, finish(&session, &input, code));
    try std.testing.expect(session.signed_in and !session.password_checked);
}

test "temporary authorization is removed and only the original identity is accepted after reconnect" {
    const Fixture = struct {
        closed: bool = false,
        restored_id: i64 = 100,

        fn now(_: *@This()) u64 {
            return 1;
        }
        fn userSnapshot(_: *@This()) !store.Snapshot {
            const bytes: [256]u8 = @splat(0x5a);
            return .{
                .api_id = sample.api_id,
                .user_id = 100,
                .authorization = .{
                    .key = .{
                        .bytes = bytes,
                        .id = zmt.crypto.kdf.authKeyId(&bytes),
                        .server_salt = 12,
                        .dc = 3,
                        .server_time = 1_800_000_000,
                    },
                    .clock_offset_ns = 0,
                },
            };
        }
        fn close(self: *@This()) !void {
            self.closed = true;
        }
        fn restoreUser(self: *@This(), init: zmt.api.connection.Init, loaded: *const store.Snapshot, _: u64) !void {
            try std.testing.expect(self.closed);
            try std.testing.expectEqual(init.api_id, loaded.api_id);
            try std.testing.expectEqual(100, loaded.user_id);
            try std.testing.expectEqual(3, loaded.authorization.key.dc);
            self.closed = false;
        }
        fn identity(self: *@This()) ?@import("zmtproto_mox").Identity {
            return if (self.closed) null else .{ .user = self.restored_id };
        }
    };
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const io = std.testing.io;
    var session = Fixture{};
    try roundTrip(&session, io, tmp.dir, &sample, 100);
    session.restored_id = 101;
    try std.testing.expectError(error.UnexpectedAccountIdentity, roundTrip(&session, io, tmp.dir, &sample, 100));
    var entries = tmp.dir.iterate();
    try std.testing.expect(try entries.next(io) == null);
}
