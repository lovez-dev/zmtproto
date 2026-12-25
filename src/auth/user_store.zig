//! One encrypted user authorization per private, single-writer directory.
//! The caller owns the directory and a dedicated random 32-byte key kept elsewhere.
//! Authentication detects edits, not rollback to an older valid file.

const std = @import("std");
const builtin = @import("builtin");
const tl = @import("../tl/root.zig");
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const filename = "user-authorization.bin";
const header = "ZMTUSR01";
const tag_start = header.len + Aead.nonce_length;
const body_start = tag_start + Aead.tag_length;
// TL: API and user IDs, 256-byte auth key with length prefix, then key metadata.
const Plain = [12 + 260 + 32]u8;
const Wire = [body_start + @sizeOf(Plain)]u8;

pub const Snapshot = struct {
    api_id: i32,
    user_id: i64,
    authorization: @import("saved.zig").Authorization,

    /// Erase this instance when finished, including on failed reconnects.
    pub fn clear(self: *Snapshot) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn validate(self: *const Snapshot) !void {
        if (self.api_id <= 0) return error.InvalidApiId;
        if (self.user_id <= 0) return error.InvalidUserId;
        try self.authorization.validate();
    }
};

fn encode(snapshot: *const Snapshot, plain: *Plain) !void {
    try snapshot.validate();
    const auth = &snapshot.authorization;
    var writer: tl.Writer = .{ .output = plain };
    try writer.writeInt(i32, snapshot.api_id);
    try writer.writeInt(i64, snapshot.user_id);
    try writer.writeBytes(&auth.key.bytes);
    try writer.writeInt(u64, auth.key.id);
    try writer.writeInt(u64, auth.key.server_salt);
    try writer.writeInt(i32, auth.key.dc);
    try writer.writeInt(i32, auth.key.server_time);
    try writer.writeInt(i64, auth.clock_offset_ns);
    if ((try writer.written()).len != plain.len) return error.InvalidUserStore;
}

fn decode(plain: *const Plain, expected_api_id: i32, expected_user_id: i64) !Snapshot {
    var reader: tl.Reader = .{ .input = plain };
    const api_id = try reader.readInt(i32);
    const user_id = try reader.readInt(i64);
    if (api_id != expected_api_id or user_id != expected_user_id) {
        return error.UserStoreIdentityMismatch;
    }
    const bytes = try reader.readBytes(256);
    if (bytes.len != 256) return error.InvalidSavedAuthorization;
    var snapshot: Snapshot = undefined;
    errdefer snapshot.clear();
    snapshot.api_id = api_id;
    snapshot.user_id = user_id;
    const auth = &snapshot.authorization;
    @memcpy(&auth.key.bytes, bytes);
    auth.key.id = try reader.readInt(u64);
    auth.key.server_salt = try reader.readInt(u64);
    auth.key.dc = try reader.readInt(i32);
    auth.key.server_time = try reader.readInt(i32);
    auth.clock_offset_ns = try reader.readInt(i64);
    try reader.finish();
    try snapshot.validate();
    return snapshot;
}

fn seal(io: std.Io, key: *const [32]u8, plain: *const Plain, wire: *Wire) !void {
    @memcpy(wire[0..header.len], header);
    const nonce = wire[header.len..tag_start];
    try io.randomSecure(nonce);
    Aead.encrypt(wire[body_start..], wire[tag_start..body_start], plain, header, nonce.*, key.*);
}

/// Save only after verifying the account with Telegram. A POSIX directory sync
/// error can be reported after the replacement has become visible.
pub fn save(io: std.Io, dir: std.Io.Dir, key: *const [32]u8, snapshot: *const Snapshot) !void {
    if (std.crypto.timing_safe.eql([32]u8, key.*, @splat(0))) return error.InvalidUserStoreKey;
    var wire: Wire = undefined;
    defer std.crypto.secureZero(u8, &wire);
    {
        var plain: Plain = undefined;
        defer std.crypto.secureZero(u8, &plain);
        try encode(snapshot, &plain);
        try seal(io, key, &plain, &wire);
    }

    var atomic = try dir.createFileAtomic(io, filename, .{
        .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        .replace = true,
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, &wire);
    try atomic.file.sync(io);
    try atomic.replace(io);
    try syncDirectory(io, dir);
}

/// Returns FileNotFound for an empty store. Clear the returned snapshot after
/// use and establish a fresh session; this file does not prove current access.
pub fn load(
    io: std.Io,
    dir: std.Io.Dir,
    key: *const [32]u8,
    expected_api_id: i32,
    expected_user_id: i64,
) !Snapshot {
    if (std.crypto.timing_safe.eql([32]u8, key.*, @splat(0))) return error.InvalidUserStoreKey;
    const file = try dir.openFile(io, filename, .{ .follow_symlinks = false });
    defer file.close(io);
    var wire: Wire = undefined;
    defer std.crypto.secureZero(u8, &wire);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size != wire.len) return error.InvalidUserStore;
    if (try file.readPositionalAll(io, &wire, 0) != wire.len) return error.InvalidUserStore;
    if (!std.mem.eql(u8, wire[0..header.len], header)) return error.InvalidUserStore;

    var plain: Plain = undefined;
    defer std.crypto.secureZero(u8, &plain);
    Aead.decrypt(
        &plain,
        wire[body_start..],
        wire[tag_start..body_start].*,
        header,
        wire[header.len..tag_start].*,
        key.*,
    ) catch return error.UserStoreAuthenticationFailed;
    return decode(&plain, expected_api_id, expected_user_id);
}

/// Idempotently delete the local file. This does not revoke server authorization.
pub fn remove(io: std.Io, dir: std.Io.Dir) !void {
    dir.deleteFile(io, filename) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    try syncDirectory(io, dir);
}

fn syncDirectory(io: std.Io, dir: std.Io.Dir) !void {
    if (builtin.os.tag == .windows) return;
    // The borrowed handle may be O_PATH on Linux, which cannot be synced.
    const readable = try dir.openDir(io, ".", .{ .iterate = true });
    defer readable.close(io);
    const file: std.Io.File = .{
        .handle = readable.handle,
        .flags = .{ .nonblocking = false },
    };
    try file.sync(io);
}

const test_key: [32]u8 = @splat(0x57);
const test_api_id = 123;
const test_user_id = 5_000_000_001;

fn testSnapshot() Snapshot {
    const bytes: [256]u8 = @splat(0xa3);
    return .{
        .api_id = test_api_id,
        .user_id = test_user_id,
        .authorization = .{
            .key = .{
                .bytes = bytes,
                .id = @import("../crypto/root.zig").kdf.authKeyId(&bytes),
                .server_salt = 123456,
                .dc = 2,
                .server_time = 1_800_000_000,
            },
            .clock_offset_ns = -2_000_000_000,
        },
    };
}

test "user store replaces encrypted snapshots with fresh nonces and deletes only its file" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var value = testSnapshot();
    defer value.clear();
    try tmp.dir.writeFile(io, .{ .sub_path = "checkpoint.bin", .data = "other" });
    try save(io, tmp.dir, &test_key, &value);
    var first: Wire = undefined;
    const original = try tmp.dir.readFile(io, filename, &first);
    try std.testing.expectEqual(first.len, original.len);
    try std.testing.expect(std.mem.indexOf(u8, original, &value.authorization.key.bytes) == null);

    value.authorization.key.server_salt += 1;
    try save(io, tmp.dir, &test_key, &value);
    var second: Wire = undefined;
    const replacement = try tmp.dir.readFile(io, filename, &second);
    try std.testing.expectEqual(second.len, replacement.len);
    const first_nonce = first[header.len..tag_start];
    const second_nonce = second[header.len..tag_start];
    try std.testing.expect(!std.mem.eql(u8, first_nonce, second_nonce));
    var restored = try load(io, tmp.dir, &test_key, value.api_id, value.user_id);
    defer restored.clear();
    try std.testing.expectEqualDeep(value, restored);
    restored.clear();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&restored), 0));

    try remove(io, tmp.dir);
    try remove(io, tmp.dir);
    try std.testing.expectError(
        error.FileNotFound,
        load(io, tmp.dir, &test_key, value.api_id, value.user_id),
    );
    try std.testing.expectEqualStrings("other", try tmp.dir.readFile(io, "checkpoint.bin", &first));
}

test "user store rejects wrong identities and keys and preserves the last valid file" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var value = testSnapshot();
    defer value.clear();
    try save(io, tmp.dir, &test_key, &value);
    try std.testing.expectError(
        error.UserStoreIdentityMismatch,
        load(io, tmp.dir, &test_key, test_api_id + 1, test_user_id),
    );
    try std.testing.expectError(
        error.UserStoreIdentityMismatch,
        load(io, tmp.dir, &test_key, test_api_id, test_user_id + 1),
    );
    const other_key: [32]u8 = @splat(0x58);
    try std.testing.expectError(
        error.UserStoreAuthenticationFailed,
        load(io, tmp.dir, &other_key, test_api_id, test_user_id),
    );

    try std.testing.expectError(
        error.EntropyUnavailable,
        save(std.Io.failing, tmp.dir, &test_key, &value),
    );
    const empty_key: [32]u8 = @splat(0);
    try std.testing.expectError(error.InvalidUserStoreKey, save(io, tmp.dir, &empty_key, &value));
    value.api_id = 0;
    try std.testing.expectError(error.InvalidApiId, save(io, tmp.dir, &test_key, &value));
    value.api_id = test_api_id;
    value.user_id = -1;
    try std.testing.expectError(error.InvalidUserId, save(io, tmp.dir, &test_key, &value));
    value.user_id = test_user_id;
    value.authorization.key.id ^= 1;
    try std.testing.expectError(
        error.InvalidSavedAuthorization,
        save(io, tmp.dir, &test_key, &value),
    );
    var restored = try load(io, tmp.dir, &test_key, test_api_id, test_user_id);
    defer restored.clear();
    try std.testing.expectEqualDeep(testSnapshot(), restored);
}

test "user store revalidates the authorization even when the envelope is authentic" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var value = testSnapshot();
    defer value.clear();
    var plain: Plain = undefined;
    defer std.crypto.secureZero(u8, &plain);
    try encode(&value, &plain);
    const key_offset = std.mem.indexOf(u8, &plain, &value.authorization.key.bytes).?;
    plain[key_offset] ^= 1;
    var wire: Wire = undefined;
    try seal(io, &test_key, &plain, &wire);
    try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = &wire });
    try std.testing.expectError(
        error.InvalidSavedAuthorization,
        load(io, tmp.dir, &test_key, test_api_id, test_user_id),
    );
}

test "user store rejects altered envelope fields, truncation and trailing data" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var value = testSnapshot();
    defer value.clear();
    try save(io, tmp.dir, &test_key, &value);
    var buffer: [@sizeOf(Wire) + 1]u8 = undefined;
    const wire = try tmp.dir.readFile(io, filename, &buffer);
    try std.testing.expectEqual(@sizeOf(Wire), wire.len);
    for ([_]usize{ 0, header.len, tag_start, body_start, wire.len - 1 }) |offset| {
        wire[offset] ^= 1;
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = wire });
        wire[offset] ^= 1;
        try std.testing.expectError(
            if (offset == 0) error.InvalidUserStore else error.UserStoreAuthenticationFailed,
            load(io, tmp.dir, &test_key, test_api_id, test_user_id),
        );
    }
    buffer[wire.len] = 0;
    for ([_]usize{ 0, wire.len - 1, wire.len + 1 }) |len| {
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = buffer[0..len] });
        try std.testing.expectError(
            error.InvalidUserStore,
            load(io, tmp.dir, &test_key, test_api_id, test_user_id),
        );
    }
}
