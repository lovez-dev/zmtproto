//! Current-user DPAPI protection for the opt-in session probe's user-store key.
//! The caller holds the private profile directory's exclusive lock throughout.

const std = @import("std");
const windows = @import("builtin").os.tag == .windows;
const filename = "profile-key.bin";
const max_ciphertext = 4096;
const plain_size = 4 + 8 + 32;

pub const Key = struct {
    api_id: i32,
    user_id: i64,
    bytes: [32]u8,

    pub fn clear(self: *Key) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn validate(self: *const Key) !void {
        if (self.api_id <= 0 or self.user_id <= 0) return error.InvalidProfileKey;
        if (std.crypto.timing_safe.eql([32]u8, self.bytes, @splat(0))) {
            return error.InvalidProfileKey;
        }
    }
};

/// Publish only a complete encrypted key, never replacing an existing entry.
pub fn save(io: std.Io, dir: std.Io.Dir, key: *const Key) !void {
    if (!windows) return error.UnsupportedPlatform;
    try key.validate();
    var encrypted: Output = undefined;
    {
        var plain: [plain_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        std.mem.writeInt(i32, plain[0..4], key.api_id, .little);
        std.mem.writeInt(i64, plain[4..12], key.user_id, .little);
        @memcpy(plain[12..], &key.bytes);
        const input = Input.init(&plain);
        if (CryptProtectData(&input, null, &domain, null, null, ui_forbidden, &encrypted) == 0) {
            return error.ProfileKeyProtectionFailed;
        }
    }
    defer encrypted.release();
    if (encrypted.len == 0 or encrypted.len > max_ciphertext) return error.InvalidProfileKey;
    const ciphertext = encrypted.ptr orelse return error.InvalidProfileKey;

    var atomic = try dir.createFileAtomic(io, filename, .{});
    defer atomic.deinit(io);
    var length: [4]u8 = undefined;
    std.mem.writeInt(u32, &length, encrypted.len, .little);
    try atomic.file.writeStreamingAll(io, &length);
    try atomic.file.writeStreamingAll(io, ciphertext[0..encrypted.len]);
    try atomic.file.sync(io);
    try atomic.link(io);
}

/// Clear the returned key after use. An absent profile returns FileNotFound.
pub fn load(io: std.Io, dir: std.Io.Dir) !Key {
    if (!windows) return error.UnsupportedPlatform;
    const file = try dir.openFile(io, filename, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    var wire: [4 + max_ciphertext]u8 = undefined;
    if (stat.kind != .file or stat.size <= 4 or stat.size > wire.len) {
        return error.InvalidProfileKey;
    }
    const size = try file.readPositionalAll(io, &wire, 0);
    if (size != stat.size or std.mem.readInt(u32, wire[0..4], .little) != size - 4) {
        return error.InvalidProfileKey;
    }

    const input = Input.init(wire[4..size]);
    var plain: Output = undefined;
    if (CryptUnprotectData(&input, null, &domain, null, null, ui_forbidden, &plain) == 0) {
        return error.ProfileKeyUnprotectionFailed;
    }
    defer plain.release();
    if (plain.len != plain_size) return error.InvalidProfileKey;
    var key: Key = undefined;
    errdefer key.clear();
    const bytes = plain.ptr orelse return error.InvalidProfileKey;
    key.api_id = std.mem.readInt(i32, bytes[0..4], .little);
    key.user_id = std.mem.readInt(i64, bytes[4..12], .little);
    @memcpy(&key.bytes, bytes[12..plain_size]);
    try key.validate();
    return key;
}

/// Remove only this profile's local key, not the directory or server authorization.
pub fn remove(io: std.Io, dir: std.Io.Dir) !void {
    if (!windows) return error.UnsupportedPlatform;
    const stat = dir.statFile(io, filename, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    if (stat.kind != .file) return error.InvalidProfileKey;
    try dir.deleteFile(io, filename);
}

// Optional entropy separates this format from other DPAPI uses; it is not a secret.
const domain = Input.init("zmtproto/session-probe/profile-key/v1");
const ui_forbidden = 0x1; // No CRYPTPROTECT_LOCAL_MACHINE: bind to the current user.

const Input = extern struct {
    len: u32,
    ptr: [*]const u8,

    fn init(bytes: []const u8) Input {
        return .{ .len = @intCast(bytes.len), .ptr = bytes.ptr };
    }
};

const Output = extern struct {
    len: u32,
    ptr: ?[*]u8,

    fn release(self: Output) void {
        const ptr = self.ptr orelse return;
        std.crypto.secureZero(u8, ptr[0..self.len]);
        _ = LocalFree(ptr);
    }
};

extern "crypt32" fn CryptProtectData(
    input: *const Input,
    description: ?[*:0]const u16,
    entropy: *const Input,
    reserved: ?*anyopaque,
    prompt: ?*anyopaque,
    flags: u32,
    output: *Output,
) callconv(.winapi) i32;

extern "crypt32" fn CryptUnprotectData(
    input: *const Input,
    description: ?*[*:0]u16,
    entropy: *const Input,
    reserved: ?*anyopaque,
    prompt: ?*anyopaque,
    flags: u32,
    output: *Output,
) callconv(.winapi) i32;

extern "kernel32" fn LocalFree(memory: *anyopaque) callconv(.winapi) ?*anyopaque;

const sample: Key = .{ .api_id = 123, .user_id = 5_000_000_001, .bytes = @splat(0x5a) };

test "profile key round trips without overwriting an existing key or deleting siblings" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    if (!windows) {
        try std.testing.expectError(error.UnsupportedPlatform, save(io, tmp.dir, &sample));
        try std.testing.expectError(error.UnsupportedPlatform, load(io, tmp.dir));
        try std.testing.expectError(error.UnsupportedPlatform, remove(io, tmp.dir));
        return;
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "other", .data = "keep" });
    try save(io, tmp.dir, &sample);
    var replacement = sample;
    defer replacement.clear();
    replacement.bytes[0] ^= 1;
    try std.testing.expectError(error.PathAlreadyExists, save(io, tmp.dir, &replacement));
    var key = try load(io, tmp.dir);
    defer key.clear();
    try std.testing.expectEqualDeep(sample, key);
    var buffer: [4 + max_ciphertext]u8 = undefined;
    const wire = try tmp.dir.readFile(io, filename, &buffer);
    try std.testing.expect(std.mem.indexOf(u8, wire, &sample.bytes) == null);
    key.clear();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&key), 0));

    try remove(io, tmp.dir);
    try remove(io, tmp.dir);
    try std.testing.expectError(error.FileNotFound, load(io, tmp.dir));
    try std.testing.expectEqualStrings("keep", try tmp.dir.readFile(io, "other", &buffer));
}

test "profile key rejects truncated, modified and oversized ciphertext" {
    if (!windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try save(io, tmp.dir, &sample);
    var buffer: [5 + max_ciphertext]u8 = @splat(0);
    const wire = try tmp.dir.readFile(io, filename, &buffer);
    try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = wire[0 .. wire.len - 1] });
    try std.testing.expectError(error.InvalidProfileKey, load(io, tmp.dir));
    buffer[wire.len - 1] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = wire });
    try std.testing.expectError(error.ProfileKeyUnprotectionFailed, load(io, tmp.dir));
    try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = &buffer });
    try std.testing.expectError(error.InvalidProfileKey, load(io, tmp.dir));
}

test "profile key rejects a symlink even when its target is a valid key" {
    if (!windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try save(io, tmp.dir, &sample);
    try tmp.dir.rename(filename, tmp.dir, "other", io);
    tmp.dir.symLink(io, "other", filename, .{}) catch |err| {
        if (err == error.PermissionDenied) return error.SkipZigTest;
        return err;
    };
    try std.testing.expectError(error.InvalidProfileKey, load(io, tmp.dir));
    try std.testing.expectError(error.InvalidProfileKey, remove(io, tmp.dir));
    try std.testing.expectError(error.PathAlreadyExists, save(io, tmp.dir, &sample));
}
