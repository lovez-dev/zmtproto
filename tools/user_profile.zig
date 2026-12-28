//! A single opt-in profile, separate from the ephemeral --live-login store.
const std = @import("std");
const builtin = @import("builtin");
const Session = @import("zmtproto_mox").Session;
const cursors = @import("zmtproto_mox").cursor_store;
const store = @import("zmtproto").auth.user_store;
const protection = @import("profile_key.zig");
const login = @import("user_login.zig");
const Console = @import("console_input.zig").Console;
const Environment = std.process.Environ.Map;
const Dir = std.Io.Dir;
const name = "zmtproto-user-profile";
const lock_name = "profile.lock";
const timeout = 30 * std.time.ns_per_s;

pub fn connection(api_id: i32) @import("zmtproto").api.connection.Init {
    return .{
        .api_id = api_id,
        .device_model = login.profile_device,
        .system_version = @tagName(builtin.os.tag),
        .app_version = "0.0.0",
    };
}

pub const Profile = struct {
    dir: Dir,
    lock: std.Io.File,

    pub fn open(io: std.Io, env: *const Environment, create: bool) !Profile {
        if (builtin.os.tag != .windows) return error.UnsupportedProfile;
        const path = env.get("LOCALAPPDATA") orelse return error.MissingLocalAppData;
        if (!Dir.path.isAbsolute(path)) return error.InvalidLocalAppData;
        const parent = try Dir.openDirAbsolute(io, path, .{ .follow_symlinks = false });
        defer parent.close(io);
        return acquire(io, parent, create);
    }

    fn acquire(io: std.Io, parent: Dir, create: bool) !Profile {
        if (create) parent.createDir(io, name, .default_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.ProfileNotFound,
            else => return err,
        };
        errdefer dir.close(io);
        const lock = dir.createFile(io, lock_name, .{
            .read = true,
            .exclusive = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }) catch |err| switch (err) {
            error.PathAlreadyExists => dir.openFile(io, lock_name, .{
                .mode = .read_write,
                .follow_symlinks = false,
                .lock = .exclusive,
                .lock_nonblocking = true,
            }) catch |lock_err| switch (lock_err) {
                error.WouldBlock => return error.ProfileInUse,
                else => return lock_err,
            },
            else => return err,
        };
        errdefer lock.close(io);
        // A partial or unrecognized profile must never start a replacement login.
        var entries = dir.iterate();
        var empty = true;
        while (try entries.next(io)) |entry| {
            if (std.mem.eql(u8, entry.name, lock_name)) continue;
            // A confirmed logout leaves only the two persistent lock files.
            if (std.mem.eql(u8, entry.name, cursors.lock_filename) and entry.kind == .file) {
                const info = try dir.statFile(io, entry.name, .{ .follow_symlinks = false });
                if (info.kind == .file and info.size == 0) continue;
            }
            empty = false;
            break;
        }
        if (create and !empty) return error.ProfileAlreadyExists;
        if (!create and empty) return error.ProfileNotFound;
        return .{ .dir = dir, .lock = lock };
    }

    pub fn close(self: Profile, io: std.Io) void {
        self.lock.close(io);
        self.dir.close(io);
    }

    pub fn enroll(self: Profile, io: std.Io, env: *const Environment, session: *Session) !void {
        var console = try Console.init();
        try console.confirm("Keep this Telegram login on this PC? Windows protects the local key for your Windows account. Use --live-logout to revoke this profile. No messages will be sent.");
        const id = try login.enroll(session, env, &console);
        errdefer {
            revoke(session, id) catch {
                std.debug.print("Logout not confirmed. Check Telegram Settings > Devices for zmtproto local profile.\n", .{});
            };
        }
        var snapshot = try session.userSnapshot();
        defer snapshot.clear();
        if (snapshot.user_id != id) return error.UnexpectedAccountIdentity;
        try self.save(io, &snapshot);
    }

    fn save(self: Profile, io: std.Io, snapshot: *const store.Snapshot) !void {
        var key: protection.Key = .{ .api_id = snapshot.api_id, .user_id = snapshot.user_id, .bytes = undefined };
        defer key.clear();
        try io.randomSecure(&key.bytes);
        try protection.save(io, self.dir, &key);
        errdefer protection.remove(io, self.dir) catch std.debug.print("Profile key cleanup failed.\n", .{});
        try store.save(io, self.dir, &key.bytes, snapshot);
        errdefer store.remove(io, self.dir) catch std.debug.print("Profile cleanup failed.\n", .{});
        var checked = try self.load(io);
        defer checked.clear();
        if (checked.api_id != key.api_id or checked.user_id != key.user_id or
            checked.authorization.key.id != snapshot.authorization.key.id) return error.ProfileVerificationFailed;
    }

    fn load(self: Profile, io: std.Io) !store.Snapshot {
        var key = try protection.load(io, self.dir);
        defer key.clear();
        return store.load(io, self.dir, &key.bytes, key.api_id, key.user_id);
    }

    pub fn restore(self: Profile, io: std.Io, session: *Session, expected_api: ?i32) !i64 {
        var saved = try self.load(io);
        defer saved.clear();
        if (expected_api) |id| if (id != saved.api_id) return error.UserStoreIdentityMismatch;
        const until = session.now() +| timeout;
        try session.restoreUser(connection(saved.api_id), &saved, until);
        const account = session.identity() orelse return error.UnexpectedAccountIdentity;
        if (account != .user or account.user != saved.user_id) return error.UnexpectedAccountIdentity;
        return saved.user_id;
    }

    pub fn logout(self: Profile, io: std.Io, session: anytype, id: i64) !void {
        const cursor: cursors.Store = .{ .io = io, .dir = self.dir };
        const writer = try cursor.lockWriter();
        defer writer.close(io);
        try revoke(session, id);
        try store.remove(io, self.dir);
        try protection.remove(io, self.dir);
        try cursor.remove();
    }
};

fn revoke(session: anytype, id: i64) !void {
    const account = session.identity() orelse return error.UnexpectedAccountIdentity;
    if (account != .user or account.user != id) return error.UnexpectedAccountIdentity;
    try session.logOutUser(session.now() +| timeout);
}

test "exclusive profile rejects missing, occupied and partially populated stores" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectError(error.ProfileNotFound, Profile.acquire(io, tmp.dir, false));
    {
        const profile = try Profile.acquire(io, tmp.dir, true);
        defer profile.close(io);
        try std.testing.expectError(error.ProfileInUse, Profile.acquire(io, tmp.dir, true));
        try profile.dir.writeFile(io, .{ .sub_path = "unknown", .data = "untouched" });
    }
    try std.testing.expectError(error.ProfileAlreadyExists, Profile.acquire(io, tmp.dir, true));
}

test "an empty cursor lock permits enrollment but unexpected data still blocks it" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const profile = try Profile.acquire(io, tmp.dir, true);
        defer profile.close(io);
        const cursor: cursors.Store = .{ .io = io, .dir = profile.dir };
        (try cursor.lockWriter()).close(io);
    }
    try std.testing.expectError(error.ProfileNotFound, Profile.acquire(io, tmp.dir, false));
    {
        const profile = try Profile.acquire(io, tmp.dir, true);
        defer profile.close(io);
        try profile.dir.writeFile(io, .{ .sub_path = cursors.lock_filename, .data = "keep" });
    }
    try std.testing.expectError(error.ProfileAlreadyExists, Profile.acquire(io, tmp.dir, true));
}

test "local profile survives reopen and failed logout, then clears only on confirmed logout" {
    if (builtin.os.tag != .windows) return;
    const Fake = struct {
        confirmed: bool = false,
        requests: usize = 0,
        fn now(_: *@This()) u64 {
            return 0;
        }
        fn identity(_: *@This()) ?@import("zmtproto_mox").Identity {
            return .{ .user = 100 };
        }
        fn logOutUser(self: *@This(), _: u64) !void {
            self.requests += 1;
            if (!self.confirmed) return error.LogoutUnconfirmed;
        }
    };
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes: [256]u8 = @splat(0x5a);
    {
        const profile = try Profile.acquire(io, tmp.dir, true);
        defer profile.close(io);
        try profile.save(io, &.{ .api_id = 42, .user_id = 100, .authorization = .{
            .key = .{ .bytes = bytes, .id = @import("zmtproto").crypto.kdf.authKeyId(&bytes), .server_salt = 1, .dc = 2, .server_time = 1_800_000_000 },
            .clock_offset_ns = 0,
        } });
        const cursor: cursors.Store = .{ .io = io, .dir = profile.dir };
        try cursor.save(.{ .api_id = 42, .account_id = 100, .bot = false }, .{
            .pts = 1,
            .qts = 0,
            .date = 1_800_000_000,
            .seq = 1,
            .unread_count = 0,
        });
    }
    {
        const profile = try Profile.acquire(io, tmp.dir, false);
        defer profile.close(io);
        var fake: Fake = .{};
        const cursor: cursors.Store = .{ .io = io, .dir = profile.dir };
        {
            const writer = try cursor.lockWriter();
            defer writer.close(io);
            try std.testing.expectError(error.CursorInUse, profile.logout(io, &fake, 100));
            try std.testing.expectEqual(0, fake.requests);
        }
        try std.testing.expectError(error.UnexpectedAccountIdentity, profile.logout(io, &fake, 99));
        try std.testing.expectError(error.LogoutUnconfirmed, profile.logout(io, &fake, 100));
        try std.testing.expectEqual(1, fake.requests);
        try std.testing.expect(try cursor.load(.{ .api_id = 42, .account_id = 100, .bot = false }) != null);
        var loaded = try profile.load(io);
        defer loaded.clear();
        try std.testing.expectEqualSlices(u8, &bytes, &loaded.authorization.key.bytes);
        fake.confirmed = true;
        try profile.logout(io, &fake, 100);
        try std.testing.expectEqual(2, fake.requests);
        try std.testing.expect(try cursor.load(.{ .api_id = 42, .account_id = 100, .bot = false }) == null);
    }
    try std.testing.expectError(error.ProfileNotFound, Profile.acquire(io, tmp.dir, false));
}
