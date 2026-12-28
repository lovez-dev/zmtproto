//! Durable account update cursors for a private, single-writer directory.
//! The file contains only the account binding and the global update state.

const std = @import("std");
const builtin = @import("builtin");
const zmt = @import("zmtproto");

const filename = "messages-cursor.bin";
pub const lock_filename = "messages-cursor.lock";
const magic = "ZMTCUR01";
const checksum_length = 32;
const body_length = magic.len + @sizeOf(i32) + @sizeOf(i64) + @sizeOf(i32) +
    5 * @sizeOf(i32);
const wire_length = body_length + checksum_length;
const Wire = [wire_length]u8;

pub const Binding = struct {
    api_id: i32,
    account_id: i64,
    bot: bool,
};

pub const Store = struct {
    io: std.Io,
    dir: std.Io.Dir,

    /// Hold this handle across global and channel recovery. Close it to release
    /// the lock. Never unlink it: a second writer could lock a different inode.
    pub fn lockWriter(self: Store) !std.Io.File {
        const file = self.dir.createFile(self.io, lock_filename, .{
            .read = true,
            .exclusive = true,
            .truncate = false,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        }) catch |err| switch (err) {
            error.PathAlreadyExists => blk: {
                const info = try self.dir.statFile(self.io, lock_filename, .{
                    .follow_symlinks = false,
                });
                if (info.kind != .file or info.size != 0) return error.InvalidCursorLock;
                break :blk try self.dir.openFile(self.io, lock_filename, .{
                    .mode = .read_write,
                    .allow_directory = false,
                    .follow_symlinks = false,
                });
            },
            else => return err,
        };
        errdefer file.close(self.io);
        const stat = try file.stat(self.io);
        if (stat.kind != .file or stat.size != 0) return error.InvalidCursorLock;
        if (!try file.tryLock(self.io, .exclusive)) return error.CursorInUse;
        return file;
    }

    pub fn save(self: Store, binding: Binding, state: zmt.api.messages.State) !void {
        try validateBinding(binding);
        try validateState(state);

        // A stale writer must never roll an existing checkpoint back. The
        // caller still provides a private directory with exactly one writer.
        if (try self.load(binding)) |previous| {
            if (state.pts < previous.pts or state.qts < previous.qts or
                state.seq < previous.seq or state.date < previous.date)
                return error.RegressingUpdateState;
        }

        var wire: Wire = undefined;
        encode(binding, state, &wire);
        defer std.crypto.secureZero(u8, &wire);

        var atomic = try self.dir.createFileAtomic(self.io, filename, .{
            .permissions = if (builtin.os.tag == .windows)
                .default_file
            else
                .fromMode(0o600),
            .replace = true,
        });
        defer atomic.deinit(self.io);

        try atomic.file.writeStreamingAll(self.io, &wire);
        try atomic.file.sync(self.io);
        try atomic.replace(self.io);
        try syncDirectory(self.io, self.dir);
    }

    pub fn load(self: Store, binding: Binding) !?zmt.api.messages.State {
        try validateBinding(binding);

        var wire: Wire = undefined;
        self.readWire(&wire) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        return try decode(&wire, binding);
    }

    /// Remove the global checkpoint when the owner retires this cursor directory.
    pub fn remove(self: Store) !void {
        self.dir.deleteFile(self.io, filename) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        try syncDirectory(self.io, self.dir);
    }

    fn readWire(self: Store, output: *Wire) !void {
        const file = try self.dir.openFile(self.io, filename, .{
            .follow_symlinks = false,
        });
        defer file.close(self.io);

        const stat = try file.stat(self.io);
        if (stat.kind != .file or stat.size != wire_length) {
            return error.InvalidCursorStore;
        }
        if (try file.readPositionalAll(self.io, output, 0) != wire_length) {
            return error.InvalidCursorStore;
        }
    }
};

fn validateBinding(binding: Binding) !void {
    if (binding.api_id <= 0) return error.InvalidCursorBinding;
    if (binding.account_id <= 0) return error.InvalidCursorBinding;
}

fn validateState(state: zmt.api.messages.State) !void {
    zmt.api.update_sync.validate(state) catch return error.InvalidCursorState;
}

fn encode(binding: Binding, state: zmt.api.messages.State, output: *Wire) void {
    var offset: usize = 0;
    @memcpy(output[offset .. offset + magic.len], magic);
    offset += magic.len;

    std.mem.writeInt(i32, output[offset..][0..4], binding.api_id, .little);
    offset += @sizeOf(i32);
    std.mem.writeInt(i64, output[offset..][0..8], binding.account_id, .little);
    offset += @sizeOf(i64);
    std.mem.writeInt(i32, output[offset..][0..4], if (binding.bot) 1 else 0, .little);
    offset += @sizeOf(i32);

    inline for (.{ state.pts, state.qts, state.date, state.seq, state.unread_count }) |value| {
        std.mem.writeInt(i32, output[offset..][0..4], value, .little);
        offset += @sizeOf(i32);
    }

    var checksum: [checksum_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(output[0..offset], &checksum, .{});
    @memcpy(output[offset .. offset + checksum.len], &checksum);
}

fn decode(wire: *const Wire, expected: Binding) !zmt.api.messages.State {
    const body = wire[0..body_length];
    const stored_checksum = wire[body_length..];
    var checksum: [checksum_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(body, &checksum, .{});
    if (!std.mem.eql(u8, &checksum, stored_checksum)) return error.InvalidCursorStore;
    if (!std.mem.eql(u8, wire[0..magic.len], magic)) return error.InvalidCursorStore;

    var offset: usize = magic.len;
    const api_id = std.mem.readInt(i32, wire[offset..][0..4], .little);
    offset += @sizeOf(i32);
    const account_id = std.mem.readInt(i64, wire[offset..][0..8], .little);
    offset += @sizeOf(i64);
    const bot_value = std.mem.readInt(i32, wire[offset..][0..4], .little);
    offset += @sizeOf(i32);
    if (bot_value < 0 or bot_value > 1) return error.InvalidCursorStore;

    const state: zmt.api.messages.State = .{
        .pts = std.mem.readInt(i32, wire[offset..][0..4], .little),
        .qts = std.mem.readInt(i32, wire[offset + 4 ..][0..4], .little),
        .date = std.mem.readInt(i32, wire[offset + 8 ..][0..4], .little),
        .seq = std.mem.readInt(i32, wire[offset + 12 ..][0..4], .little),
        .unread_count = std.mem.readInt(i32, wire[offset + 16 ..][0..4], .little),
    };

    const stored: Binding = .{
        .api_id = api_id,
        .account_id = account_id,
        .bot = bot_value == 1,
    };
    if (stored.api_id != expected.api_id or stored.account_id != expected.account_id or
        stored.bot != expected.bot)
    {
        return error.CursorBindingMismatch;
    }

    try validateBinding(stored);
    try validateState(state);
    return state;
}

fn syncDirectory(io: std.Io, dir: std.Io.Dir) !void {
    if (builtin.os.tag == .windows) return;
    const readable = try dir.openDir(io, ".", .{ .iterate = true });
    defer readable.close(io);
    const file: std.Io.File = .{
        .handle = readable.handle,
        .flags = .{ .nonblocking = false },
    };
    try file.sync(io);
}

const test_binding: Binding = .{
    .api_id = 12345,
    .account_id = 5_000_000_001,
    .bot = false,
};
const test_state: zmt.api.messages.State = .{
    .pts = 12,
    .qts = 4,
    .date = 1_800_000_000,
    .seq = 8,
    .unread_count = 3,
};

fn testStore(tmp: *std.testing.TmpDir) Store {
    return .{ .io = std.testing.io, .dir = tmp.dir };
}

test "cursor store round trips metadata and returns null only when absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);

    try std.testing.expectEqual(@as(?zmt.api.messages.State, null), try store.load(test_binding));
    try store.save(test_binding, test_state);

    const restored = (try store.load(test_binding)).?;
    try std.testing.expectEqualDeep(test_state, restored);

    var raw: [wire_length]u8 = undefined;
    const bytes = try tmp.dir.readFile(std.testing.io, filename, &raw);
    try std.testing.expectEqual(wire_length, bytes.len);
    try std.testing.expectEqualStrings(magic, bytes[0..magic.len]);
}

test "cursor store refuses a different identity without replacing the valid file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    try store.save(test_binding, test_state);

    var other = test_binding;
    other.account_id += 1;
    try std.testing.expectError(
        error.CursorBindingMismatch,
        store.save(other, test_state),
    );
    try std.testing.expectError(error.CursorBindingMismatch, store.load(other));
    try std.testing.expectEqualDeep(test_state, (try store.load(test_binding)).?);
}

test "cursor store rejects zero dates and stale checkpoints without replacing valid state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    try store.save(test_binding, test_state);
    var invalid = test_state;
    invalid.date = 0;
    try std.testing.expectError(error.InvalidCursorState, store.save(test_binding, invalid));
    inline for (.{ "pts", "qts", "seq", "date" }) |field| {
        var stale = test_state;
        @field(stale, field) -= 1;
        try std.testing.expectError(error.RegressingUpdateState, store.save(test_binding, stale));
    }
    try std.testing.expectEqualDeep(test_state, (try store.load(test_binding)).?);
}
test "cursor store rejects corruption truncation trailing bytes and illegal state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    try store.save(test_binding, test_state);
    var raw: [wire_length + 1]u8 = undefined;
    var valid_copy: [wire_length]u8 = undefined;
    const bytes = try tmp.dir.readFile(std.testing.io, filename, &raw);
    @memcpy(&valid_copy, bytes);
    raw[0] ^= 1;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = filename, .data = raw[0..bytes.len] });
    try std.testing.expectError(error.InvalidCursorStore, store.load(test_binding));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = filename, .data = raw[0 .. bytes.len - 1] });
    try std.testing.expectError(error.InvalidCursorStore, store.load(test_binding));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = filename, .data = &valid_copy });
    const valid = try tmp.dir.readFile(std.testing.io, filename, &raw);
    raw[valid.len] = 0;
    try tmp.dir.writeFile(
        std.testing.io,
        .{ .sub_path = filename, .data = raw[0 .. valid.len + 1] },
    );
    try std.testing.expectError(error.InvalidCursorStore, store.load(test_binding));

    var invalid = test_state;
    invalid.pts = -1;
    try std.testing.expectError(error.InvalidCursorState, store.save(test_binding, invalid));
}

test "cursor writer lock survives checkpoint replacement and release" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    const other = try tmp.dir.openDir(store.io, ".", .{});
    defer other.close(store.io);
    const contender: Store = .{ .io = store.io, .dir = other };
    {
        const writer = try store.lockWriter();
        defer writer.close(store.io);
        try std.testing.expectError(error.CursorInUse, contender.lockWriter());
        try store.save(test_binding, test_state);
        try std.testing.expectError(error.CursorInUse, contender.lockWriter());
    }
    const next = try contender.lockWriter();
    defer next.close(store.io);
    try std.testing.expectEqualDeep(test_state, (try contender.load(test_binding)).?);
}

test "cursor writer lock preserves unexpected files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    try tmp.dir.writeFile(store.io, .{ .sub_path = lock_filename, .data = "keep" });
    try std.testing.expectError(error.InvalidCursorLock, store.lockWriter());
    var buf: [4]u8 = undefined;
    try std.testing.expectEqualStrings("keep", try tmp.dir.readFile(store.io, lock_filename, &buf));
}

test "cursor writer lock rejects a symlink to an empty file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    try tmp.dir.writeFile(store.io, .{ .sub_path = "other", .data = "" });
    tmp.dir.symLink(store.io, "other", lock_filename, .{}) catch |err| {
        if (err == error.PermissionDenied) return error.SkipZigTest;
        return err;
    };
    try std.testing.expectError(error.InvalidCursorLock, store.lockWriter());
}

test "cursor store validates binding before writing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = testStore(&tmp);
    var invalid = test_binding;
    invalid.api_id = 0;
    try std.testing.expectError(error.InvalidCursorBinding, store.save(invalid, test_state));
    try std.testing.expectEqual(@as(?zmt.api.messages.State, null), try store.load(test_binding));
}
