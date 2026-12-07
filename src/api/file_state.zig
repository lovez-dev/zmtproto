//! Versioned, checksummed transfer checkpoints, atomically replaced under a lock.
//! Checkpoints contain identities and digests, never authorization keys or CDN secrets.
const std = @import("std");
const builtin = @import("builtin");
const tl = @import("../tl/root.zig");

/// download_creating records an empty temporary inode before publishing partial.
/// Existing upload/download records retain their original wire representation.
pub const Kind = enum(u32) { upload = 1, download = 2, download_creating = 3 };
pub const capacity = 1024;
pub const State = struct {
    kind: Kind,
    session: [32]u8,
    binding: [32]u8,
    digest: [32]u8,
    inode: u128,
    mtime: i128,
    total: u64,
    done: u64 = 0,
    file_id: i64 = 0,
    random_id: i64 = 0,
    dc: i32,
    part_size: u32,
    parts: u32 = 0,
    completed: [512]u8 = @splat(0),

    pub fn has(self: *const State, index: u32) bool {
        if (index >= 4096) return false;
        return self.completed[index / 8] & (@as(u8, 1) << @intCast(index % 8)) != 0;
    }

    pub fn mark(self: *State, index: u32) !void {
        if (index >= self.parts or self.parts > 4096) return error.InvalidCheckpoint;
        self.completed[index / 8] |= @as(u8, 1) << @intCast(index % 8);
    }

    pub fn validate(self: *const State) !void {
        if (self.dc <= 0 or self.total == 0 or self.done > self.total or
            self.part_size == 0) return error.InvalidCheckpoint;
        switch (self.kind) {
            .upload => {
                if (self.file_id == 0 or self.random_id == 0 or self.parts == 0 or
                    self.parts > 4096 or self.part_size > 524288 or
                    self.part_size % 1024 != 0 or 524288 % self.part_size != 0 or
                    self.parts != 1 + (self.total - 1) / self.part_size)
                {
                    return error.InvalidCheckpoint;
                }
                var done: u64 = 0;
                for (0..4096) |index| {
                    if (!self.has(@intCast(index))) continue;
                    if (index >= self.parts) return error.InvalidCheckpoint;
                    done += @min(self.part_size, self.total - index * self.part_size);
                }
                if (done != self.done) return error.InvalidCheckpoint;
            },
            .download, .download_creating => {
                if (self.part_size > 1048576 or self.part_size % 4096 != 0 or
                    1048576 % self.part_size != 0 or
                    (self.done != self.total and self.done % 4096 != 0))
                {
                    return error.InvalidCheckpoint;
                }
                if (self.kind == .download_creating and
                    (self.done != 0 or self.inode == 0 or
                        (self.random_id != 0 and self.random_id != 1)))
                {
                    return error.InvalidCheckpoint;
                }
                if (!std.mem.allEqual(u8, &self.completed, 0) or self.parts != 0) {
                    return error.InvalidCheckpoint;
                }
            },
        }
    }
};

pub fn basename(name: []const u8) !void {
    if (name.len == 0 or name.len > 200 or std.mem.eql(u8, name, ".") or
        std.mem.eql(u8, name, "..") or std.mem.indexOfAny(u8, name, "/\\:\x00") != null)
    {
        return error.InvalidPath;
    }
}

pub fn encode(state: *const State, output: []u8) ![]const u8 {
    try state.validate();
    var writer: tl.Writer = .{ .output = output };
    try writer.writeInt(u32, 0x46535431);
    try writer.writeInt(u32, @backingInt(state.kind));
    try writer.writeBytes(&state.session);
    try writer.writeBytes(&state.binding);
    try writer.writeBytes(&state.digest);
    try writer.writeInt(u128, state.inode);
    try writer.writeInt(i128, state.mtime);
    try writer.writeInt(u64, state.total);
    try writer.writeInt(u64, state.done);
    try writer.writeInt(i64, state.file_id);
    try writer.writeInt(i64, state.random_id);
    try writer.writeInt(i32, state.dc);
    try writer.writeInt(u32, state.part_size);
    try writer.writeInt(u32, state.parts);
    try writer.writeBytes(&state.completed);
    const body = try writer.written();
    var checksum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(body, &checksum, .{});
    try writer.writeBytes(&checksum);
    return writer.written();
}

fn readDigest(reader: *tl.Reader) ![32]u8 {
    const bytes = try reader.readBytes(32);
    if (bytes.len != 32) return error.InvalidCheckpoint;
    return bytes[0..32].*;
}

pub fn decode(bytes: []const u8) !State {
    if (bytes.len < 36 or bytes.len > capacity) return error.InvalidCheckpoint;
    const body = bytes[0 .. bytes.len - 36];
    var checksum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(body, &checksum, .{});
    var reader: tl.Reader = .{ .input = bytes };
    if (try reader.readInt(u32) != 0x46535431) return error.InvalidCheckpoint;
    const kind = std.enums.fromInt(Kind, try reader.readInt(u32)) orelse
        return error.InvalidCheckpoint;
    var state: State = .{
        .kind = kind,
        .session = try readDigest(&reader),
        .binding = try readDigest(&reader),
        .digest = try readDigest(&reader),
        .inode = try reader.readInt(u128),
        .mtime = try reader.readInt(i128),
        .total = try reader.readInt(u64),
        .done = try reader.readInt(u64),
        .file_id = try reader.readInt(i64),
        .random_id = try reader.readInt(i64),
        .dc = try reader.readInt(i32),
        .part_size = try reader.readInt(u32),
        .parts = try reader.readInt(u32),
    };
    const bitmap = try reader.readBytes(512);
    if (bitmap.len != 512) return error.InvalidCheckpoint;
    @memcpy(&state.completed, bitmap);
    const expected = try reader.readBytes(32);
    if (!std.mem.eql(u8, &checksum, expected)) return error.InvalidCheckpoint;
    try reader.finish();
    try state.validate();
    return state;
}

/// Borrows dir and name until deinit. The caller supplies an open readable
/// directory and a dedicated lock basename. Hold the lock for the whole transfer.
/// This detects corruption; use a private directory against malicious replacement.
pub const Store = struct {
    io: std.Io,
    dir: std.Io.Dir,
    name: []const u8,
    lock: std.Io.File,
    lock_name: []const u8,

    pub fn init(io: std.Io, dir: std.Io.Dir, name: []const u8, lock_name: []const u8) !Store {
        try basename(name);
        try basename(lock_name);
        if (std.mem.eql(u8, name, lock_name)) return error.InvalidPath;
        const lock = try dir.createFile(io, lock_name, .{
            .read = true,
            .truncate = false,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        });
        return .{ .io = io, .dir = dir, .name = name, .lock = lock, .lock_name = lock_name };
    }

    pub fn deinit(self: *Store) void {
        self.lock.close(self.io);
        self.* = undefined;
    }

    pub fn save(self: *Store, state: *const State) !void {
        var storage: [capacity]u8 = undefined;
        defer std.crypto.secureZero(u8, &storage);
        const bytes = try encode(state, &storage);
        return self.writeBytes(bytes);
    }

    /// Raw journal entrypoint for higher-level file operations; caller validates format.
    pub fn writeBytes(self: *Store, bytes: []const u8) !void {
        var atomic = try self.dir.createFileAtomic(self.io, self.name, .{
            .replace = true,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        });
        defer atomic.deinit(self.io);
        try atomic.file.writeStreamingAll(self.io, bytes);
        try atomic.file.sync(self.io);
        try atomic.replace(self.io);
        try syncDir(self.dir, self.io);
    }

    pub fn readBytes(self: *Store, output: []u8) !?[]const u8 {
        const file = self.dir.openFile(self.io, self.name, .{}) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (size > output.len) return error.InvalidCheckpoint;
        const bytes = output[0..@intCast(size)];
        if (try file.readPositionalAll(self.io, bytes, 0) != size) return error.InvalidCheckpoint;
        return bytes;
    }

    pub fn load(self: *Store) !?State {
        const file = self.dir.openFile(self.io, self.name, .{}) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (size > capacity or size < 36) return error.InvalidCheckpoint;
        var storage: [capacity]u8 = undefined;
        defer std.crypto.secureZero(u8, &storage);
        const bytes = storage[0..@intCast(size)];
        if (try file.readPositionalAll(self.io, bytes, 0) != size) return error.InvalidCheckpoint;
        return try decode(bytes);
    }

    pub fn remove(self: *Store) !void {
        self.dir.deleteFile(self.io, self.name) catch |err| {
            if (err != error.FileNotFound) return err;
        };
        try syncDir(self.dir, self.io);
    }
};

pub fn syncDir(dir: std.Io.Dir, io: std.Io) !void {
    if (builtin.os.tag != .windows) {
        const file: std.Io.File = .{ .handle = dir.handle, .flags = .{ .nonblocking = false } };
        try file.sync(io);
    }
}

test "checkpoint checksum rejects altered state without accepting a forged completion" {
    var state: State = .{
        .kind = .upload,
        .session = @splat(1),
        .binding = @splat(2),
        .digest = @splat(3),
        .inode = 9,
        .mtime = 8,
        .total = 1025,
        .file_id = -8,
        .random_id = 7,
        .dc = 2,
        .part_size = 1024,
        .parts = 2,
    };
    try state.mark(1);
    state.done = 1;
    var bytes: [capacity]u8 = undefined;
    const wire = try encode(&state, &bytes);
    const decoded = try decode(wire);
    try std.testing.expect(decoded.has(1));
    try std.testing.expectEqual(@as(i64, 7), decoded.random_id);
    bytes[40] ^= 1;
    try std.testing.expectError(error.InvalidCheckpoint, decode(wire));
}
