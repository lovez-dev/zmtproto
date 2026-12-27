//! One encrypted checkpoint, protected by a stable advisory lock. A save syncs
//! the replacement file before rename, then its parent directory on POSIX.

const std = @import("std");
const randomInt = @import("io.zig").randomInt;
const builtin = @import("builtin");
const zmt = @import("zmtproto");
const Snapshot = @import("recovery.zig").Snapshot;
const Flow = @import("flow.zig").Flow;
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
// Keep the existing headroom for cursors, authorization and per-reply metadata.
const capacity = @import("flow.zig").queue_bytes + 32 * 1024;
const header = "ZMTBOT01";

pub const Store = struct {
    io: std.Io,
    dir: std.Io.Dir,
    lock: std.Io.File,
    key: [32]u8,
    plain: [capacity]u8 = undefined,
    wire: [capacity + 48]u8 = undefined,

    pub fn init(self: *Store, io: std.Io, path: []const u8, credentials: zmt.auth.bot.Credentials) !void {
        // `iterate = true` keeps the directory fd a real O_RDONLY handle. Without it
        // Linux opens it with O_PATH, and fsync on an O_PATH fd returns EBADF, which
        // Zig maps to unreachable. The parent-directory fsync in save requires a
        // usable fd.
        var dir = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{ .open_options = .{ .iterate = true } });
        errdefer dir.close(io);
        const lock = dir.createFile(io, "checkpoint.lock", .{
            .truncate = false,
            .read = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
        }) catch |err| {
            if (err == error.WouldBlock) return error.StateInUse;
            return err;
        };
        errdefer lock.close(io);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("zmtproto bot checkpoint encryption v1\x00");
        hash.update(credentials.api_hash);
        hash.update("\x00");
        hash.update(credentials.bot_token);
        var key: [32]u8 = undefined;
        hash.final(&key);
        defer std.crypto.secureZero(u8, &key);
        self.* = .{ .io = io, .dir = dir, .lock = lock, .key = key };
    }

    pub fn deinit(self: *Store) void {
        std.crypto.secureZero(u8, &self.key);
        std.crypto.secureZero(u8, &self.plain);
        std.crypto.secureZero(u8, &self.wire);
        self.lock.close(self.io);
        self.dir.close(self.io);
    }

    pub fn save(self: *Store, value: *const Snapshot) !void {
        defer std.crypto.secureZero(u8, &self.plain);
        defer std.crypto.secureZero(u8, &self.wire);
        const bytes = try encode(value, &self.plain);
        @memcpy(self.wire[0..8], header);
        var nonce: [24]u8 = undefined;
        try self.io.randomSecure(&nonce);
        @memcpy(self.wire[8..32], &nonce);
        var tag: [16]u8 = undefined;
        Aead.encrypt(self.wire[48..][0..bytes.len], &tag, bytes, header, nonce, self.key);
        @memcpy(self.wire[32..48], &tag);
        var atomic = try self.dir.createFileAtomic(self.io, "checkpoint.bin", .{
            .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
            .replace = true,
        });
        defer atomic.deinit(self.io);
        try atomic.file.writeStreamingAll(self.io, self.wire[0 .. 48 + bytes.len]);
        try atomic.file.sync(self.io);
        try atomic.replace(self.io);
        if (builtin.os.tag != .windows) {
            // Borrow the readable directory handle for fsync; Store owns its lifetime.
            const directory: std.Io.File = .{
                .handle = self.dir.handle,
                .flags = .{ .nonblocking = false },
            };
            try directory.sync(self.io);
        }
    }

    pub fn load(self: *Store, echo: bool, allowed: ?i64) !?Snapshot {
        defer std.crypto.secureZero(u8, &self.plain);
        defer std.crypto.secureZero(u8, &self.wire);
        const file = self.dir.openFile(self.io, "checkpoint.bin", .{}) catch |err| {
            if (err == error.FileNotFound) return null;
            return err;
        };
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (size < 48 or size > self.wire.len) return error.InvalidCheckpoint;
        const len = try file.readPositionalAll(self.io, self.wire[0..@intCast(size)], 0);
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

fn peerKind(reader: *zmt.tl.Reader) !@import("flow.zig").PeerKind {
    return switch (try reader.readInt(u32)) {
        0 => .private,
        1 => .group,
        2 => .channel,
        else => error.InvalidCheckpoint,
    };
}

fn writePeer(writer: *zmt.tl.Writer, peer: @import("flow.zig").PeerKey, fallback: i64) !void {
    try writer.writeInt(u32, @backingInt(peer.kind));
    try writer.writeInt(i64, if (peer.id == 0 and peer.kind == .private) fallback else peer.id);
}

fn readPeer(reader: *zmt.tl.Reader) !@import("flow.zig").PeerKey {
    return .{ .kind = try peerKind(reader), .id = try reader.readInt(i64) };
}

fn validateSnapshot(value: *const Snapshot) !void {
    try value.channels.validate();
    const flow = &value.flow;
    if (flow.len > flow.queue.len or flow.seen_len > flow.seen.len or
        flow.targets_len > flow.targets.len) return error.InvalidCheckpoint;
    if (flow.echo and flow.allowed_user_id == null and flow.targets_len == 0) {
        return error.InvalidCheckpoint;
    }
    if ((!flow.echo and flow.len != 0) or (flow.uncertain and flow.len == 0) or
        flow.seen_next >= flow.seen.len or
        (flow.seen_len < flow.seen.len and flow.seen_next != flow.seen_len))
    {
        return error.InvalidCheckpoint;
    }
    for (flow.targets[0..flow.targets_len], 0..) |target, index| {
        if (target.id <= 0 or target.kind == .private) return error.InvalidCheckpoint;
        var count: usize = 0;
        for (flow.targets[0..flow.targets_len]) |other| {
            if (other.kind == target.kind) count += 1;
        }
        if (count > 16) return error.InvalidCheckpoint;
        for (flow.targets[0..index]) |other| {
            if (other.kind == target.kind and other.id == target.id) return error.DuplicatePeer;
        }
    }
    for (value.channels.entries[0..value.channels.len]) |entry| {
        if (!flow.permits(.{ .kind = .channel, .id = entry.id })) return error.InvalidCheckpoint;
    }
    for (flow.queue[0..flow.len], 0..) |*reply, index| {
        const peer_id = if (reply.target.id == 0 and reply.target.kind == .private)
            reply.user_id
        else
            reply.target.id;
        if (peer_id <= 0 or !flow.permits(.{ .kind = reply.target.kind, .id = peer_id }) or
            (reply.target.kind == .private and peer_id != reply.user_id) or
            reply.message_id <= 0 or reply.random_id == 0 or reply.len == 0 or
            reply.len > reply.text.len or !std.unicode.utf8ValidateSlice(reply.text[0..reply.len]))
        {
            return error.InvalidCheckpoint;
        }
        for (flow.queue[0..index]) |*other| {
            if (other.random_id == reply.random_id) return error.InvalidCheckpoint;
        }
    }
    for (flow.seen[0..flow.seen_len], flow.seen_peers[0..flow.seen_len], 0..) |id, peer, index| {
        if (id <= 0 or peer.id < 0) return error.InvalidCheckpoint;
        for (flow.seen[0..index], flow.seen_peers[0..index]) |other_id, other_peer| {
            if (other_id == id and other_peer.kind == peer.kind and other_peer.id == peer.id) {
                return error.InvalidCheckpoint;
            }
        }
    }
}

pub fn encode(value: *const Snapshot, output: []u8) ![]const u8 {
    var w: zmt.tl.Writer = .{ .output = output };
    try validateSnapshot(value);
    try w.writeInt(u32, 4);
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
    // Version 2 appends owned peer routing and channel recovery state to the
    // unchanged version-1 prefix. Later versions may append further sections.
    try w.writeInt(u32, @intCast(flow.targets_len));
    for (flow.targets[0..flow.targets_len]) |target| {
        try w.writeInt(u32, @backingInt(target.kind));
        try w.writeInt(i64, target.id);
        try w.writeInt(i64, target.access_hash);
    }
    try w.writeInt(u32, @intCast(value.channels.len));
    for (value.channels.entries[0..value.channels.len]) |entry| {
        try w.writeInt(i64, entry.id);
        try w.writeInt(i64, entry.access_hash);
        try w.writeInt(i32, entry.pts);
        try w.writeInt(u32, @intFromBool(entry.needs_difference));
        try w.writeInt(u32, entry.pages);
        try w.writeInt(i32, entry.last_message_id);
        try w.writeInt(i32, entry.rescan_top);
        try w.writeInt(i32, entry.rescan_pts);
        try w.writeInt(i32, entry.rescan_offset);
    }
    for (flow.queue[0..flow.len]) |*reply| {
        try writePeer(&w, reply.target, reply.user_id);
    }
    for (flow.seen_peers[0..flow.seen_len]) |peer| {
        try writePeer(&w, peer, flow.allowed_user_id orelse 0);
    }
    try value.actions.encode(&w);
    try value.history.encode(&w);
    // Version 4 distinguishes first subscriptions from established cursors.
    for (value.channels.entries[0..value.channels.len]) |entry| {
        try w.writeInt(u32, @intFromBool(entry.initialized));
    }
    return w.written();
}

pub fn decode(bytes: []const u8) !Snapshot {
    var r: zmt.tl.Reader = .{ .input = bytes };
    const version = try r.readInt(u32);
    if (version < 1 or version > 4) return error.InvalidCheckpoint;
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
    value.flow = try Flow.init(
        if (version == 1) echo else false,
        if (allowed == 0) null else allowed,
        bot_id,
    );
    value.flow.echo = echo;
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
        const text = try r.readBytes(zmt.api.messages.response_limits.max_string_bytes);
        if (id <= 0 or (version == 1 and user_id != allowed) or random_id == 0 or
            text.len == 0 or !std.unicode.utf8ValidateSlice(text))
        {
            return error.InvalidCheckpoint;
        }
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
    if (version >= 2) {
        flow.targets_len = try r.readInt(u32);
        if (flow.targets_len > flow.targets.len) return error.InvalidCheckpoint;
        for (flow.targets[0..flow.targets_len]) |*target| {
            target.* = .{
                .kind = try peerKind(&r),
                .id = try r.readInt(i64),
                .access_hash = try r.readInt(i64),
            };
        }
        value.channels.len = try r.readInt(u32);
        if (value.channels.len > value.channels.entries.len) return error.InvalidCheckpoint;
        for (value.channels.entries[0..value.channels.len]) |*entry| {
            entry.* = .{
                .id = try r.readInt(i64),
                .access_hash = try r.readInt(i64),
                .pts = try r.readInt(i32),
                .needs_difference = try boolean(&r),
                .pages = std.math.cast(u16, try r.readInt(u32)) orelse
                    return error.InvalidCheckpoint,
                .last_message_id = try r.readInt(i32),
                .rescan_top = try r.readInt(i32),
                .rescan_pts = try r.readInt(i32),
                .rescan_offset = try r.readInt(i32),
            };
        }
        for (flow.queue[0..flow.len]) |*reply| reply.target = try readPeer(&r);
        for (flow.seen_peers[0..flow.seen_len]) |*peer| peer.* = try readPeer(&r);
    } else {
        for (flow.queue[0..flow.len]) |*reply| reply.target = .{ .id = reply.user_id };
        for (flow.seen_peers[0..flow.seen_len]) |*peer| peer.* = .{ .id = allowed };
    }
    if (version >= 3) {
        value.actions = try @import("actions.zig").State.decodePrefix(&r);
        value.history = try @import("history.zig").State.decodePrefix(&r);
    }
    for (value.channels.entries[0..value.channels.len]) |*entry| {
        entry.initialized = if (version >= 4) try boolean(&r) else true;
    }
    try validateSnapshot(&value);
    try r.finish();
    return value;
}

test "a full difference page of maximum UTF-8 replies can restart and drain" {
    const fixture = @import("recovery.zig").MediaFixture;
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{
        try randomInt(u64, std.testing.io),
    });
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{
        .api_id = 42,
        .api_hash = "abcdef0123456789abcdef0123456789",
        .bot_token = "123:unit-test-token",
    };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    const chars: [4096][4]u8 = @splat("\u{20000}".*);
    const text = std.mem.asBytes(&chars);
    var items: [8]fixture.Item = undefined;
    for (&items, 0..) |*item, i| {
        item.* = .{ .id = @intCast(42 + i), .kind = .text, .text = text };
    }
    const buffer = try allocator.alloc(u8, items.len * text.len + 1024);
    defer allocator.free(buffer);
    const page = try fixture.difference(buffer, &items, false, 18, 3);
    try std.testing.expect(try current.difference(
        std.testing.io,
        try zmt.api.update_sync.Difference.decode(page, zmt.api.messages.response_limits),
    ));
    try std.testing.expectEqual(items.len, current.flow.len);
    var ids: [items.len]i64 = undefined;
    for (&ids, 0..) |*id, i| id.* = current.flow.queue[i].random_id;
    {
        try store.init(std.testing.io, path, credentials);
        defer store.deinit();
        try store.save(&current);
    }
    current.clear();
    @memset(buffer, 0);
    try store.init(std.testing.io, path, credentials);
    defer store.deinit();
    current = (try store.load(true, 100)).?;
    try std.testing.expectEqual(18, current.updates.?.pts);
    for (ids, 0..) |id, i| {
        const reply = (try current.flow.next()).?;
        try std.testing.expectEqual(id, reply.random_id);
        try std.testing.expectEqualStrings(text, reply.message);
        const request_id = 4 * (i + 1);
        try current.flow.sent(request_id);
        var writer: zmt.tl.Writer = .{ .output = buffer };
        try writer.writeInt(u32, zmt.api.constructor_ids.updateShortSentMessage);
        try writer.writeInt(u32, 2);
        for ([_]i32{ @intCast(100 + i), @intCast(19 + i), 1, 1001 }) |field| {
            try writer.writeInt(i32, field);
        }
        _ = try current.flow.complete(request_id, .{ .success = try writer.written() });
    }
    try std.testing.expect((try current.flow.next()) == null);
    try std.testing.expectEqual(ids.len, current.flow.confirmed);
    try store.save(&current);
    current.clear();
    current = (try store.load(true, 100)).?;
    try std.testing.expectEqual(0, current.flow.len);
    try std.testing.expectEqual(18, current.updates.?.pts);
}

test "long UTF-8 echoes survive push, difference, checkpoint and full send confirmation" {
    const fixture = @import("recovery.zig").MediaFixture;
    const limits = zmt.api.messages.response_limits;
    const chars: [1500][3]u8 = @splat("文".*);
    const text = std.mem.asBytes(&chars);
    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    var bytes: [capacity]u8 = undefined;
    const push = try fixture.envelope(&bytes, &.{
        .{ .id = 42, .kind = .text, .text = text },
    }, 11, 3);
    try std.testing.expect(try current.ingest(
        std.testing.io,
        try zmt.api.updates.Updates.decode(push, limits),
    ));
    const page = try fixture.difference(&bytes, &.{
        .{ .id = 43, .kind = .text, .text = text },
    }, false, 12, 4);
    try std.testing.expect(try current.difference(
        std.testing.io,
        try zmt.api.update_sync.Difference.decode(page, limits),
    ));

    var restored = try decode(try encode(&current, &bytes));
    defer restored.clear();
    current.clear();
    @memset(&bytes, 0);
    const query = (try restored.flow.next()).?;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try query.encode(&writer);
    const sent = try zmt.api.full.MessagesSendMessage.decode(try writer.written(), limits);
    try std.testing.expectEqualStrings(text, sent.message);
    try restored.flow.sent(4);

    // Pair a random-ID mapping with the outgoing message in the same envelope.
    writer = .{ .output = &bytes };
    try writer.writeInt(u32, zmt.api.constructor_ids.updates);
    try writer.writeVectorHeader(2);
    try writer.writeInt(u32, zmt.api.constructor_ids.updateMessageID);
    try writer.writeInt(i32, 99);
    try writer.writeInt(i64, query.random_id);
    try writer.writeInt(u32, zmt.api.constructor_ids.updateNewMessage);
    const outgoing: zmt.api.full.Message = .{ .message = .{
        .flags = 2,
        .flags2 = 0,
        .out = true,
        .id = 99,
        .peer_id = .{ .peerUser = .{ .user_id = 100 } },
        .date = 1001,
        .message = text,
    } };
    try outgoing.encode(&writer);
    try writer.writeInt(i32, 13);
    try writer.writeInt(i32, 1);
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 1001);
    try writer.writeInt(i32, 5);
    const id = try restored.flow.complete(4, .{ .success = try writer.written() });
    try std.testing.expectEqual(@as(i32, 99), id);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.len);
    try std.testing.expectEqualStrings(text, (try restored.flow.next()).?.message);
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
    try restored.flow.update(std.testing.io, .{ .message_id = .{ .id = 99, .random_id = 77 } });
    try std.testing.expect(!restored.flow.uncertain and restored.flow.len == 0);
    for (0..wire.len) |end| if (decode(wire[0..end])) |_| return error.AcceptedTruncatedCheckpoint else |_| {};
}

test "encrypted checkpoint replacement locks readers and fails closed on tampering or different credentials" {
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{try randomInt(u64, std.testing.io)});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(std.testing.io, path, credentials);
    defer store.deinit();
    try std.testing.expect((try store.load(true, 100)) == null);
    const second = try allocator.create(Store);
    defer allocator.destroy(second);
    try std.testing.expectError(error.StateInUse, second.init(std.testing.io, path, credentials));
    var value: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer value.clear();
    value.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 12 };
    @memcpy(value.flow.queue[0].text[0..12], "private text");
    value.flow.len = 1;
    try store.save(&value);
    {
        store.io = std.Io.failing;
        defer store.io = std.testing.io;
        try std.testing.expectError(error.EntropyUnavailable, store.save(&value));
    }
    const original = try store.dir.readFileAlloc(std.testing.io, "checkpoint.bin", allocator, .limited(capacity + 48));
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
    try store.dir.writeFile(std.testing.io, .{ .sub_path = "orphan.tmp", .data = "incomplete replacement" });
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 10), restored.updates.?.pts);
    value.updates.?.pts = 11;
    try store.save(&value);
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 11), restored.updates.?.pts);
    original[original.len - 1] ^= 1;
    try store.dir.writeFile(std.testing.io, .{ .sub_path = "checkpoint.bin", .data = original });
    try std.testing.expectError(error.CheckpointAuthenticationFailed, store.load(true, 100));
    try store.dir.writeFile(std.testing.io, .{ .sub_path = "checkpoint.bin", .data = original[0..47] });
    try std.testing.expectError(error.InvalidCheckpoint, store.load(true, 100));
}

test "saved send intent remains unknown after store reopen until explicitly discarded" {
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{try randomInt(u64, std.testing.io)});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    var open = false;
    defer if (open) store.deinit();
    try store.init(std.testing.io, path, credentials);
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
    try store.init(std.testing.io, path, credentials);
    open = true;
    var recovered = (try store.load(true, 100)).?;
    defer recovered.clear();
    try std.testing.expectError(error.SendOutcomeUnknown, recovered.flow.next());
    try std.testing.expectEqual(@as(i64, 77), recovered.flow.queue[0].random_id);
    try std.testing.expectEqual(@as(usize, 0), recovered.flow.confirmed);

    try store.save(&recovered);
    store.deinit();
    open = false;
    try store.init(std.testing.io, path, credentials);
    open = true;
    recovered.clear();
    recovered = (try store.load(true, 100)).?;
    try std.testing.expectError(error.SendOutcomeUnknown, recovered.flow.next());
    try recovered.flow.discardUnknown();
    try store.save(&recovered);

    store.deinit();
    open = false;
    try store.init(std.testing.io, path, credentials);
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
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{try randomInt(u64, std.testing.io)});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(std.testing.io, path, credentials);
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
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{try randomInt(u64, std.testing.io)});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    try store.init(std.testing.io, path, .{ .api_id = 42, .api_hash = "abcdef0123456789abcdef0123456789", .bot_token = "123:unit-test-token" });
    defer store.deinit();

    var committed: Snapshot = .{ .flow = try Flow.init(true, 100, 200), .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 } };
    defer committed.clear();
    committed.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
    @memcpy(committed.flow.queue[0].text[0..5], "hello");
    committed.flow.len = 1;
    try store.save(&committed);
    const original = try store.dir.readFileAlloc(std.testing.io, "checkpoint.bin", allocator, .limited(capacity + 48));
    defer allocator.free(original);
    try fixture.blockReplacement(std.testing.io, store.dir);

    var candidate = committed;
    defer candidate.clear();
    try candidate.flow.prepare();
    candidate.updates.?.pts = 11;
    if (store.save(&candidate)) |_| return error.ExpectedReplacementFailure else |err| try fixture.expectReplacementError(err);
    try fixture.expectOnlyFiles(std.testing.io, store.dir, &.{ "checkpoint.lock", "checkpoint.saved", "checkpoint.bin" });
    for (store.plain) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
    for (store.wire) |byte| try std.testing.expectEqual(@as(u8, 0), byte);

    try fixture.restoreCheckpoint(std.testing.io, store.dir);
    const unchanged = try store.dir.readFileAlloc(std.testing.io, "checkpoint.bin", allocator, .limited(capacity + 48));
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
    try fixture.expectOnlyFiles(std.testing.io, store.dir, &.{ "checkpoint.lock", "checkpoint.bin" });
}

test "media checkpoints reopen with copied text and stable random IDs after buffer reuse" {
    const fixture = @import("recovery.zig").MediaFixture;
    const allocator = std.testing.allocator;
    const path = try std.fmt.allocPrint(allocator, "out/recovery-tests/{x}", .{
        try randomInt(u64, std.testing.io),
    });
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(std.testing.io, path) catch {};
    const credentials: zmt.auth.bot.Credentials = .{
        .api_id = 42,
        .api_hash = "abcdef0123456789abcdef0123456789",
        .bot_token = "123:unit-test-token",
    };
    const store = try allocator.create(Store);
    defer allocator.destroy(store);
    var open = false;
    defer if (open) store.deinit();
    try store.init(std.testing.io, path, credentials);
    open = true;

    var current: Snapshot = .{
        .flow = try Flow.init(true, 100, 200),
        .updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 },
    };
    defer current.clear();
    var storage: [2048]u8 = undefined;
    const items = [_]fixture.Item{
        .{ .id = 42, .kind = .photo },
        .{ .id = 43, .kind = .document },
        .{ .id = 44, .kind = .webpage },
        .{ .id = 46, .kind = .geo },
        .{ .id = 45, .kind = .vote, .qts = 1 },
        .{ .id = 47, .kind = .contact },
        .{ .id = 45, .kind = .text, .text = "persist only this text" },
        .{ .id = 45, .kind = .reaction, .qts = 2 },
        .{ .id = 48, .kind = .venue },
        .{ .id = 49, .kind = .geo_live },
        .{ .id = 50, .kind = .poll },
        .{ .id = 45, .kind = .reactions, .qts = 3 },
        .{ .id = 51, .kind = .dice },
        .{ .id = 52, .kind = .unsupported },
    };
    const mixed = try zmt.api.updates.Updates.decode(
        try fixture.envelope(&storage, &items, 11, 3),
        .{},
    );
    try std.testing.expect(try current.ingest(std.testing.io, mixed));
    const random_id = current.flow.queue[0].random_id;
    @memset(&storage, 0xa5);
    try store.save(&current);
    current.clear();

    store.deinit();
    open = false;
    try store.init(std.testing.io, path, credentials);
    open = true;
    var restored = (try store.load(true, 100)).?;
    defer restored.clear();
    try std.testing.expectEqual(@as(i32, 21), restored.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 3), restored.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 3), restored.updates.?.seq);
    try std.testing.expectEqual(@as(i32, 1001), restored.updates.?.date);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.received);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.seen_len);
    try std.testing.expectEqual(@as(i32, 45), restored.flow.seen[0]);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.len);
    try std.testing.expectEqual(@as(i64, random_id), restored.flow.queue[0].random_id);
    try std.testing.expectEqualStrings(
        "persist only this text",
        (try restored.flow.next()).?.message,
    );

    const replay = try zmt.api.updates.Updates.decode(
        try fixture.envelope(&storage, &items, 11, 3),
        .{},
    );
    try std.testing.expect(try restored.ingest(std.Io.failing, replay));
    const final = try zmt.api.update_sync.Difference.decode(
        try fixture.differenceQts(&storage, &items, false, 23, 8, 5),
        .{},
    );
    try std.testing.expect(try restored.difference(std.Io.failing, final));
    @memset(&storage, 0);
    try store.save(&restored);
    restored.clear();
    restored = (try store.load(true, 100)).?;
    try std.testing.expectEqual(@as(i32, 23), restored.updates.?.pts);
    try std.testing.expectEqual(@as(i32, 8), restored.updates.?.qts);
    try std.testing.expectEqual(@as(i32, 5), restored.updates.?.seq);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.received);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.seen_len);
    try std.testing.expectEqual(@as(usize, 1), restored.flow.len);
    try std.testing.expectEqual(random_id, restored.flow.queue[0].random_id);
    try std.testing.expectEqualStrings(
        "persist only this text",
        (try restored.flow.next()).?.message,
    );
}
