//! One encrypted checkpoint, protected by a stable advisory lock. A save syncs
//! the replacement file before rename, then its parent directory on POSIX.

const std = @import("std");
const builtin = @import("builtin");
const zmt = @import("zmtproto");
const Snapshot = @import("recovery.zig").Snapshot;
const Flow = @import("flow.zig").Flow;
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const capacity = 64 * 1024;
const header = "ZMTBOT01";

pub const Store = struct {
    dir: std.fs.Dir,
    lock: std.fs.File,
    key: [32]u8,
    plain: [capacity]u8 = undefined,
    wire: [capacity + 48]u8 = undefined,

    pub fn init(self: *Store, path: []const u8, credentials: zmt.auth.bot.Credentials) !void {
        // `iterate = true` keeps the directory fd a real O_RDONLY handle. Without it
        // Linux opens it with O_PATH, and fsync on an O_PATH fd returns EBADF, which
        // Zig maps to unreachable. The parent-directory fsync in save requires a
        // usable fd.
        var dir = try std.fs.cwd().makeOpenPath(path, .{ .iterate = true });
        errdefer dir.close();
        const lock = dir.createFile("checkpoint.lock", .{ .truncate = false, .read = true, .lock = .exclusive, .lock_nonblocking = true, .mode = 0o600 }) catch |err| {
            if (err == error.WouldBlock) return error.StateInUse;
            return err;
        };
        errdefer lock.close();
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("zmtproto bot checkpoint encryption v1\x00");
        hash.update(credentials.api_hash);
        hash.update("\x00");
        hash.update(credentials.bot_token);
        var key: [32]u8 = undefined;
        hash.final(&key);
        defer std.crypto.secureZero(u8, &key);
        self.* = .{ .dir = dir, .lock = lock, .key = key };
    }

    pub fn deinit(self: *Store) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.plain);
        std.crypto.secureZero(u8, &self.wire);
        self.lock.close();
        self.dir.close();
    }

    pub fn save(self: *Store, value: *const Snapshot) !void {
        defer std.crypto.secureZero(u8, &self.plain);
        defer std.crypto.secureZero(u8, &self.wire);
        const bytes = try encode(value, &self.plain);
        @memcpy(self.wire[0..8], header);
        var nonce: [24]u8 = undefined;
        std.crypto.random.bytes(&nonce);
        @memcpy(self.wire[8..32], &nonce);
        var tag: [16]u8 = undefined;
        Aead.encrypt(self.wire[48..][0..bytes.len], &tag, bytes, header, nonce, self.key);
        @memcpy(self.wire[32..48], &tag);
        var atomic = try self.dir.atomicFile("checkpoint.bin", .{ .mode = 0o600 });
        defer atomic.deinit();
        try atomic.file.writeAll(self.wire[0 .. 48 + bytes.len]);
        try atomic.file.sync();
        try atomic.finish();
        if (builtin.os.tag != .windows) try std.posix.fsync(self.dir.fd);
    }

    pub fn load(self: *Store, echo: bool, allowed: ?i64) !?Snapshot {
        defer std.crypto.secureZero(u8, &self.plain);
        defer std.crypto.secureZero(u8, &self.wire);
        const file = self.dir.openFile("checkpoint.bin", .{}) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        defer file.close();
        const size = (try file.stat()).size;
        if (size < 48 or size > self.wire.len) return error.InvalidCheckpoint;
        const len = try file.readAll(self.wire[0..@intCast(size)]);
        if (len != size or !std.mem.eql(u8, self.wire[0..8], header)) return error.InvalidCheckpoint;
        const body_len = len - 48;
        Aead.decrypt(self.plain[0..body_len], self.wire[48..len], self.wire[32..48].*, header, self.wire[8..32].*, self.key) catch return error.CheckpointAuthenticationFailed;
        var value = try decode(self.plain[0..body_len]);
        errdefer value.clear();
        if (value.flow.echo != echo or value.flow.allowed_user_id != allowed) return error.CheckpointConfigMismatch;
        return value;
    }
};

fn boolean(r: *zmt.tl.Reader) !bool {
    return switch (try r.readInt(u32)) {
        0 => false,
        1 => true,
        else => error.InvalidCheckpoint,
    };
}

pub fn encode(value: *const Snapshot, output: []u8) ![]const u8 {
    var w: zmt.tl.Writer = .{ .output = output };
    try w.writeInt(u32, 1);
    try w.writeInt(u32, @intFromBool(value.authorization != null));
    if (value.authorization) |authorization| {
        try authorization.validate();
        try w.writeBytes(&authorization.key.bytes);
        try w.writeInt(u64, authorization.key.id);
        try w.writeInt(u64, authorization.key.server_salt);
        try w.writeInt(i32, authorization.key.dc);
        try w.writeInt(i32, authorization.key.server_time);
        try w.writeInt(i64, authorization.clock_offset_ns);
    }
    try w.writeInt(u32, @intFromBool(value.updates != null));
    if (value.updates) |state| {
        try zmt.api.update_sync.validate(state);
        for ([_]i32{ state.pts, state.qts, state.date, state.seq, state.unread_count }) |item| try w.writeInt(i32, item);
    }
    const flow = &value.flow;
    try w.writeInt(i64, flow.bot_id);
    try w.writeInt(u32, @intFromBool(flow.echo));
    try w.writeInt(i64, flow.allowed_user_id orelse 0);
    try w.writeInt(u32, @intFromBool(flow.peer != null));
    if (flow.peer) |peer| {
        try w.writeInt(i64, peer.id);
        try w.writeInt(i64, peer.access_hash);
    }
    try w.writeInt(u32, @intFromBool(flow.uncertain or flow.intent or flow.pending != null));
    try w.writeInt(i32, flow.rejected orelse 0);
    try w.writeInt(u32, @intCast(flow.len));
    for (flow.queue[0..flow.len]) |*reply| {
        try w.writeInt(i32, reply.message_id);
        try w.writeInt(i64, reply.user_id);
        try w.writeInt(i64, reply.random_id);
        try w.writeBytes(reply.text[0..reply.len]);
    }
    try w.writeInt(u32, @intCast(flow.seen_len));
    try w.writeInt(u32, @intCast(flow.seen_next));
    for (flow.seen[0..flow.seen_len]) |id| try w.writeInt(i32, id);
    for ([_]usize{ flow.received, flow.ignored, flow.confirmed }) |count| try w.writeInt(u64, @intCast(count));
    return w.written();
}

pub fn decode(bytes: []const u8) !Snapshot {
    var r: zmt.tl.Reader = .{ .input = bytes };
    if (try r.readInt(u32) != 1) return error.InvalidCheckpoint;
    var value: Snapshot = .{ .flow = undefined };
    errdefer value.clear();
    if (try boolean(&r)) {
        const key_bytes = try r.readBytes(256);
        if (key_bytes.len != 256) return error.InvalidCheckpoint;
        value.authorization = .{ .key = .{ .bytes = key_bytes[0..256].*, .id = try r.readInt(u64), .server_salt = try r.readInt(u64), .dc = try r.readInt(i32), .server_time = try r.readInt(i32) }, .clock_offset_ns = try r.readInt(i64) };
        try value.authorization.?.validate();
    }
    if (try boolean(&r)) {
        value.updates = .{ .pts = try r.readInt(i32), .qts = try r.readInt(i32), .date = try r.readInt(i32), .seq = try r.readInt(i32), .unread_count = try r.readInt(i32) };
        try zmt.api.update_sync.validate(value.updates.?);
    }
    const bot_id = try r.readInt(i64);
    const echo = try boolean(&r);
    const allowed = try r.readInt(i64);
    value.flow = try Flow.init(echo, if (allowed == 0) null else allowed, bot_id);
    const flow = &value.flow;
    if (try boolean(&r)) {
        const peer_id = try r.readInt(i64);
        const hash = try r.readInt(i64);
        if (peer_id != allowed) return error.InvalidCheckpoint;
        flow.peer = .{ .id = peer_id, .access_hash = hash };
    }
    flow.uncertain = try boolean(&r);
    const rejected = try r.readInt(i32);
    flow.rejected = if (rejected != 0) rejected else null;
    const len = try r.readInt(u32);
    if (len > flow.queue.len or (!echo and len != 0) or (flow.uncertain and len == 0)) return error.InvalidCheckpoint;
    for (flow.queue[0..len]) |*reply| {
        const id = try r.readInt(i32);
        const user_id = try r.readInt(i64);
        const random_id = try r.readInt(i64);
        const text = try r.readBytes(4096);
        if (id <= 0 or user_id != allowed or random_id == 0 or text.len == 0 or !std.unicode.utf8ValidateSlice(text)) return error.InvalidCheckpoint;
        reply.* = .{ .message_id = id, .user_id = user_id, .random_id = random_id, .len = text.len };
        @memcpy(reply.text[0..text.len], text);
    }
    flow.len = len;
    flow.seen_len = try r.readInt(u32);
    flow.seen_next = try r.readInt(u32);
    if (flow.seen_len > flow.seen.len or flow.seen_next >= flow.seen.len or (flow.seen_len < flow.seen.len and flow.seen_next != flow.seen_len)) return error.InvalidCheckpoint;
    for (flow.seen[0..flow.seen_len]) |*id| {
        id.* = try r.readInt(i32);
        if (id.* <= 0) return error.InvalidCheckpoint;
    }
    flow.received = std.math.cast(usize, try r.readInt(u64)) orelse return error.InvalidCheckpoint;
    flow.ignored = std.math.cast(usize, try r.readInt(u64)) orelse return error.InvalidCheckpoint;
    flow.confirmed = std.math.cast(usize, try r.readInt(u64)) orelse return error.InvalidCheckpoint;
    try r.finish();
    return value;
}

test "checkpoint roundtrip preserves queue IDs and restores an attempted send as unknown" {
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    value.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(value.flow.queue[0].text[0..5], "hello");
    value.flow.len = 1;
    try value.flow.prepare();
    var bytes: [65536]u8 = undefined;
    const wire = try encode(&value, &bytes);
    var restored = try decode(wire);
    defer restored.clear();
    try std.testing.expect(restored.flow.uncertain and restored.flow.pending == null);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expectEqualStrings("hello", restored.flow.queue[0].text[0..5]);
    try std.testing.expectEqualDeep(value.updates, restored.updates);
    try std.testing.expectError(error.SendOutcomeUnknown, restored.flow.next());
    try restored.flow.update(.{ .message_id = .{ .id = 99, .random_id = 77 } });
    try std.testing.expect(!restored.flow.uncertain and restored.flow.len == 0);
    for (0..wire.len) |end| if (decode(wire[0..end])) |_| return error.AcceptedTruncatedCheckpoint else |_| {};
}

test "encrypted checkpoint replacement locks readers and fails closed on tampering or different credentials" {
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{std.crypto.random.int(u64)});
    defer allocator.free(path);
    defer std.fs.cwd().deleteTree(path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(path, credentials);
    defer store.deinit();
    try std.testing.expect((try store.load(true, 100)) == null);
    const second = try allocator.create(Store);
    defer allocator.destroy(second);
    try std.testing.expectError(error.StateInUse, second.init(path, credentials));
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    value.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 12 };
    @memcpy(value.flow.queue[0].text[0..12], "private text");
    value.flow.len = 1;
    try store.save(&value);
    const original = try store.dir.readFileAlloc(allocator, "checkpoint.bin", capacity + 48);
    defer allocator.free(original);
    try std.testing.expect(std.mem.indexOf(u8, original, "private text") == null);
    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    try std.testing.expectEqualStrings("private text", restored.flow.queue[0].text[0..12]);
    try std.testing.expectError(error.CheckpointConfigMismatch, store.load(false, 100));
    store.key[0] ^= 1;
    try std.testing.expectError(error.CheckpointAuthenticationFailed, store.load(true, 100));
    store.key[0] ^= 1;
    // An incomplete replacement never changes the published checkpoint.
    try store.dir.writeFile(.{ .sub_path = "orphan.tmp", .data = "incomplete replacement" });
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    value.updates.?.pts = 11;
    try store.save(&value);
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 11), restored.updates.?.pts);
    original[original.len - 1] ^= 1;
    try store.dir.writeFile(.{ .sub_path = "checkpoint.bin", .data = original });
    try std.testing.expectError(error.CheckpointAuthenticationFailed, store.load(true, 100));
    try store.dir.writeFile(.{ .sub_path = "checkpoint.bin", .data = original[0..47] });
    try std.testing.expectError(error.InvalidCheckpoint, store.load(true, 100));
}

test "saved send intent remains unknown after store reopen until explicitly discarded" {
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{std.crypto.random.int(u64)});
    defer allocator.free(path);
    defer std.fs.cwd().deleteTree(path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    var open = false;
    defer if (open) store.deinit();
    try store.init(path, credentials);
    open = true;

    var intent: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer intent.clear();
    intent.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(intent.flow.queue[0].text[0..5], "hello");
    intent.flow.len = 1;
    try intent.flow.prepare();
    try store.save(&intent);

    store.deinit();
    open = false;
    try store.init(path, credentials);
    open = true;
    var recovered = (try store.load(true, 100)).?;
    defer recovered.clear();
    try std.testing.expectError(error.SendOutcomeUnknown, recovered.flow.next());
    try std.testing.expectEqual(@as(i64, 77), recovered.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 0), recovered.flow.confirmed);

    try store.save(&recovered);
    store.deinit();
    open = false;
    try store.init(path, credentials);
    open = true;
    recovered.clear();
    recovered = (try store.load(true, 100)).?;
    try std.testing.expectError(error.SendOutcomeUnknown, recovered.flow.next());
    try recovered.flow.discardUnknown();
    try store.save(&recovered);

    store.deinit();
    open = false;
    try store.init(path, credentials);
    open = true;
    var after_discard = (try store.load(true, 100)).?;
    defer after_discard.clear();
    try std.testing.expectEqual(@as(usize, 0), after_discard.flow.len);
    try std.testing.expectEqual(@as(usize, 0), after_discard.flow.confirmed);
    try std.testing.expect(!after_discard.flow.uncertain);
    try std.testing.expect((try after_discard.flow.next()) == null);
}

test "failed send-intent checkpoint leaves the last committed cursor and queue intact" {
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{std.crypto.random.int(u64)});
    defer allocator.free(path);
    defer std.fs.cwd().deleteTree(path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(path, credentials);
    defer store.deinit();

    var committed: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer committed.clear();
    committed.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(committed.flow.queue[0].text[0..5], "hello");
    committed.flow.len = 1;
    try store.save(&committed);

    var candidate = committed;
    defer candidate.clear();
    try candidate.flow.prepare();
    candidate.updates.?.pts = -1;
    try std.testing.expectError(error.InvalidUpdateState, store.save(&candidate));

    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 2), restored.updates.?.seq);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expect(!restored.flow.uncertain and !restored.flow.intent and restored.flow.pending == null);
}

test "OS replacement failure preserves the isolated checkpoint and removes the temporary file" {
    const fixture = @import("store_test_fixture.zig");
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{std.crypto.random.int(u64)});
    defer allocator.free(path);
    defer std.fs.cwd().deleteTree(path) catch {};
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(path, .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" });
    defer store.deinit();

    var committed: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer committed.clear();
    committed.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(committed.flow.queue[0].text[0..5], "hello");
    committed.flow.len = 1;
    try store.save(&committed);
    const original = try store.dir.readFileAlloc(allocator, "checkpoint.bin", capacity + 48);
    defer allocator.free(original);
    try fixture.blockReplacement(store.dir);

    var candidate = committed;
    defer candidate.clear();
    try candidate.flow.prepare();
    candidate.updates.?.pts = 11;
    if (store.save(&candidate)) |_| return error.ExpectedReplacementFailure else |err| try fixture.expectReplacementError(err);
    try fixture.expectOnlyFiles(store.dir, &.{ "checkpoint.lock", "checkpoint.saved", "checkpoint.bin" });
    for (store.plain) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    for (store.wire) |byte| try std.testing.expectEqual(@as(u8, 0), byte);

    try fixture.restoreCheckpoint(store.dir);
    const unchanged = try store.dir.readFileAlloc(allocator, "checkpoint.bin", capacity + 48);
    defer allocator.free(unchanged);
    try std.testing.expectEqualSlices(u8, original, unchanged);
    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqualDeep(committed.updates, restored.updates);
    try std.testing.expectEqual(@as(i64, 77), restored.flow.queue[0].random_id);
    try std.testing.expect(!restored.flow.uncertain and !restored.flow.intent and restored.flow.pending == null);

    try store.save(&candidate);
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 11), restored.updates.?.pts);
    try std.testing.expect(restored.flow.uncertain);
    try fixture.expectOnlyFiles(store.dir, &.{ "checkpoint.lock", "checkpoint.bin" });
}
