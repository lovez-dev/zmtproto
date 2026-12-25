//! One durable pts checkpoint per channel in a private, single-writer directory.
//! The checksum detects corruption, not hostile replacement. No access hashes are stored.

const std = @import("std");
const builtin = @import("builtin");
const zmt = @import("zmtproto");
const Sha256 = std.crypto.hash.sha2.Sha256;

const magic = "ZMTCHN01";
const Header = [32]u8;
const body_len = @sizeOf(Header) + @sizeOf(i32);
const Wire = [body_len + Sha256.digest_length]u8;

pub const Binding = struct {
    account: @import("cursor_store.zig").Binding,
    channel_id: i64,

    fn filename(self: Binding, buffer: *[40]u8) ![]const u8 {
        if (self.channel_id <= 0 or self.account.api_id <= 0 or self.account.account_id <= 0) {
            return error.InvalidCursorBinding;
        }
        return std.fmt.bufPrint(buffer, "channel-{d}-cursor.bin", .{self.channel_id});
    }

    // Compare the complete, canonical binding even when a valid file is renamed.
    fn header(self: Binding) Header {
        var bytes: Header = undefined;
        @memcpy(bytes[0..8], magic);
        std.mem.writeInt(i32, bytes[8..12], self.account.api_id, .little);
        std.mem.writeInt(i64, bytes[12..20], self.account.account_id, .little);
        std.mem.writeInt(i32, bytes[20..24], @intFromBool(self.account.bot), .little);
        std.mem.writeInt(i64, bytes[24..32], self.channel_id, .little);
        return bytes;
    }
};

pub const Store = struct {
    io: std.Io,
    dir: std.Io.Dir,

    /// Returns null only if this channel has no checkpoint.
    pub fn load(self: Store, binding: Binding) !?i32 {
        var buffer: [40]u8 = undefined;
        const name = try binding.filename(&buffer);
        const file = self.dir.openFile(self.io, name, .{ .follow_symlinks = false }) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        defer file.close(self.io);

        var wire: Wire = undefined;
        const stat = try file.stat(self.io);
        if (stat.kind != .file or stat.size != wire.len) return error.InvalidCursorStore;
        if (try file.readPositionalAll(self.io, &wire, 0) != wire.len) {
            return error.InvalidCursorStore;
        }

        var checksum: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(wire[0..body_len], &checksum, .{});
        if (!std.mem.eql(u8, &checksum, wire[body_len..])) return error.InvalidCursorStore;
        if (!std.mem.eql(u8, wire[0..magic.len], magic)) return error.InvalidCursorStore;
        if (!std.mem.eql(u8, wire[0..@sizeOf(Header)], &binding.header())) {
            return error.CursorBindingMismatch;
        }
        const pts = std.mem.readInt(i32, wire[@sizeOf(Header)..body_len], .little);
        if (pts <= 0) return error.InvalidChannelPts;
        return pts;
    }

    /// Commit only positive, nondecreasing pts. Never replace unreadable checkpoints.
    pub fn save(self: Store, binding: Binding, pts: i32) !void {
        if (pts <= 0) return error.InvalidChannelPts;
        if (try self.load(binding)) |previous| {
            if (pts < previous) return error.RegressingUpdateState;
            if (pts == previous) return;
        }

        var wire: Wire = undefined;
        wire[0..@sizeOf(Header)].* = binding.header();
        std.mem.writeInt(i32, wire[@sizeOf(Header)..body_len], pts, .little);
        Sha256.hash(wire[0..body_len], wire[body_len..], .{});

        var buffer: [40]u8 = undefined;
        const name = try binding.filename(&buffer);
        var atomic = try self.dir.createFileAtomic(self.io, name, .{
            .replace = true,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        });
        defer atomic.deinit(self.io);
        try atomic.file.writeStreamingAll(self.io, &wire);
        try atomic.file.sync(self.io);
        try atomic.replace(self.io);

        if (builtin.os.tag != .windows) {
            // The supplied directory handle may be path-only and not support fsync.
            const readable = try self.dir.openDir(self.io, ".", .{ .iterate = true });
            defer readable.close(self.io);
            try zmt.api.upload.state.syncDir(readable, self.io);
        }
    }
};

const testing = std.testing;
const test_binding: Binding = .{
    .account = .{ .api_id = 12345, .account_id = 5_000_000_001, .bot = false },
    .channel_id = 6_000_000_002,
};

test "channel checkpoints advance independently and reject rollback" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: Store = .{ .io = testing.io, .dir = tmp.dir };
    var other = test_binding;
    other.channel_id = std.math.maxInt(i64);

    try testing.expectEqual(@as(?i32, null), try store.load(test_binding));
    try store.save(test_binding, 1);
    try testing.expectEqual(@as(?i32, null), try store.load(other));
    try store.save(other, 20);
    try store.save(test_binding, 10);
    try store.save(test_binding, 10);
    try testing.expectError(error.RegressingUpdateState, store.save(test_binding, 9));
    try testing.expectEqual(@as(?i32, 10), try store.load(test_binding));
    try testing.expectEqual(@as(?i32, 20), try store.load(other));
}

test "channel checkpoints reject invalid bindings and nonpositive pts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: Store = .{ .io = testing.io, .dir = tmp.dir };
    var invalid = test_binding;
    invalid.channel_id = 0;
    try testing.expectError(error.InvalidCursorBinding, store.load(invalid));
    try testing.expectError(error.InvalidCursorBinding, store.save(invalid, 1));
    inline for (.{ "api_id", "account_id" }) |field| {
        invalid = test_binding;
        @field(invalid.account, field) = -1;
        try testing.expectError(error.InvalidCursorBinding, store.save(invalid, 1));
    }
    try testing.expectError(error.InvalidChannelPts, store.save(test_binding, 0));
    try testing.expectError(error.InvalidChannelPts, store.save(test_binding, -1));
    try testing.expectEqual(@as(?i32, null), try store.load(test_binding));
}

test "channel checkpoints refuse a different account, API, account kind or channel" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: Store = .{ .io = testing.io, .dir = tmp.dir };
    try store.save(test_binding, 12);
    var others: [3]Binding = @splat(test_binding);
    others[0].account.account_id += 1;
    others[1].account.api_id += 1;
    others[2].account.bot = true;
    for (others) |other| {
        try testing.expectError(error.CursorBindingMismatch, store.load(other));
        try testing.expectError(error.CursorBindingMismatch, store.save(other, 13));
    }
    try testing.expectEqual(@as(?i32, 12), try store.load(test_binding));

    var renamed = test_binding;
    renamed.channel_id += 1;
    var old_path: [40]u8 = undefined;
    var new_path: [40]u8 = undefined;
    const old_name = try test_binding.filename(&old_path);
    const new_name = try renamed.filename(&new_path);
    try tmp.dir.rename(old_name, tmp.dir, new_name, testing.io);
    try testing.expectError(error.CursorBindingMismatch, store.load(renamed));
}

test "channel checkpoints reject corruption, truncation, trailing bytes and invalid stored pts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store: Store = .{ .io = testing.io, .dir = tmp.dir };
    try store.save(test_binding, 12);
    var buffer: [40]u8 = undefined;
    const name = try test_binding.filename(&buffer);
    var raw: [@sizeOf(Wire) + 1]u8 = undefined;
    const len = (try tmp.dir.readFile(testing.io, name, &raw)).len;
    raw[len] = 0;
    for ([_]usize{ len - 1, len + 1, len }) |size| {
        if (size == len) raw[body_len - 1] ^= 1;
        try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = raw[0..size] });
        try testing.expectError(error.InvalidCursorStore, store.load(test_binding));
        try testing.expectError(error.InvalidCursorStore, store.save(test_binding, 13));
    }

    std.mem.writeInt(i32, raw[@sizeOf(Header)..body_len], 0, .little);
    Sha256.hash(raw[0..body_len], raw[body_len..@sizeOf(Wire)], .{});
    try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = raw[0..len] });
    try testing.expectError(error.InvalidChannelPts, store.load(test_binding));
}
