//! Opt-in channel observation probe. Only aggregate counts, operation names
//! and decoder locations may be logged. Channel references stay in memory.
//! It never mutates channel state and exits after a bounded observation window.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const message_limits = zmt.api.messages.response_limits;
const driver = @import("zmtproto_mox");
const Client = driver.ClientWithLimits(mox.DefaultLoop, 64 * 1024, 256 * 1024);
const timeout = 20 * std.time.ns_per_s;

/// Keep the printable summary separate from channel references and cursor values.
const Stats = struct {
    channels: usize = 0,
    forbidden: usize = 0,
    new: usize = 0,
    edits: usize = 0,
    deletions: usize = 0,
    too_long: usize = 0,
    changes: usize = 0,
    gaps: usize = 0,
    duplicates: usize = 0,
    rejected: usize = 0,
    decode_errors: usize = 0,

    pub fn format(self: Stats, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print(
            "Channel observation finished: channels={d} forbidden={d} " ++
                "new={d} edits={d} deletions={d} too_long={d} changes={d} " ++
                "gaps={d} duplicates={d} rejected={d} decode_errors={d}.",
            .{
                self.channels,
                self.forbidden,
                self.new,
                self.edits,
                self.deletions,
                self.too_long,
                self.changes,
                self.gaps,
                self.duplicates,
                self.rejected,
                self.decode_errors,
            },
        );
    }
};

/// The first usable reference is fed back into `updates.getChannelDifference`.
const Obs = struct {
    stats: Stats = .{},
    channel_id: ?i64 = null,
    access_hash: i64 = 0,
    cursor: zmt.api.channel_sync.Cursor = .{},
    seeded: bool = false,

    fn remember(self: *Obs, channel_id: i64, access_hash: i64) void {
        if (self.channel_id != null) return;
        self.channel_id = channel_id;
        self.access_hash = access_hash;
    }

    /// A live update may have advanced the cursor while the page was in flight.
    fn adopt(self: *Obs, pts: i32) void {
        if (pts <= self.cursor.pts) return;
        self.cursor.pts = pts;
        self.seeded = true;
    }

    /// Simulate missed updates only in the request. Keep the live cursor intact
    /// if the response is delayed, malformed or never arrives.
    fn requestPts(self: *const Obs, round: usize) i32 {
        if (round == 0) return 1;
        if (round == 2 and self.cursor.pts > 5) return self.cursor.pts - 5;
        return self.cursor.pts;
    }

    /// Validate a live channel update against the cursor. A gap re-baselines so
    /// observation continues; a real client would recover it with
    /// getChannelDifference.
    fn track(self: *Obs, item: zmt.api.updates.Update) void {
        const cursor = item.cursor() catch {
            self.stats.rejected += 1;
            return;
        };
        if (cursor != .channel or cursor.channel.id != self.channel_id) return;
        const pts = cursor.channel.pts;
        const count = cursor.channel.count;
        if (pts <= 0 or count < 0 or count > pts) {
            self.stats.rejected += 1;
            return;
        }
        if (!self.seeded) {
            self.adopt(pts);
            return;
        }
        const decision = zmt.api.channel_sync.advancePts(&self.cursor, pts, count) catch {
            self.stats.rejected += 1;
            return;
        };
        switch (decision) {
            .apply => {},
            .duplicate => self.stats.duplicates += 1,
            .gap => {
                self.stats.gaps += 1;
                self.cursor.pts = pts;
            },
        }
    }
};

const Store = @import("store.zig").Store;
const Channel = @import("flow.zig").Channel;

/// Validate explicit process configuration before opening the store or connection.
const Config = struct {
    credentials: zmt.auth.bot.Credentials,
    bot_id: i64,
    seconds: u64,
    dc: i32,
    state_dir: ?[]const u8,
    allowed_user_id: ?i64,
    channel: ?Channel,

    fn fromEnvironment(env: *const std.process.Environ.Map) !Config {
        const credentials = try zmt.auth.bot.Credentials.fromEnvironment(env);
        const token = credentials.bot_token;
        const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidBotToken;
        const bot_id = parseDecimal(token[0..colon]) orelse return error.InvalidBotToken;
        if (bot_id <= 0) return error.InvalidBotToken;

        const seconds = std.fmt.parseInt(u64, env.get("ZMTPROTO_PROBE_SECONDS") orelse "30", 10) catch
            return error.InvalidDuration;
        if (seconds == 0 or seconds > 300) return error.InvalidDuration;
        const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "5", 10) catch
            return error.InvalidDc;
        if (dc < 1 or dc > 5) return error.InvalidDc;

        const state_dir = env.get("ZMTPROTO_STATE_DIR");
        if (state_dir) |path| if (path.len == 0) return error.InvalidStateDirectory;
        const allowed = if (env.get("ZMTPROTO_ALLOWED_USER_ID")) |value|
            parseDecimal(value) orelse return error.InvalidAllowedUser
        else
            null;
        if (allowed) |id| if (id <= 0 or id == bot_id) return error.InvalidAllowedUser;
        return .{
            .credentials = credentials,
            .bot_id = bot_id,
            .seconds = seconds,
            .dc = dc,
            .state_dir = state_dir,
            .allowed_user_id = allowed,
            .channel = if (env.get("ZMTPROTO_PROBE_CHANNEL")) |value|
                try parseChannel(value)
            else
                null,
        };
    }

    fn parseDecimal(value: []const u8) ?i64 {
        if (value.len == 0) return null;
        const digits = if (value[0] == '-') value[1..] else value;
        for (digits) |byte| if (!std.ascii.isDigit(byte)) return null;
        return std.fmt.parseInt(i64, value, 10) catch null;
    }

    fn parseChannel(value: []const u8) !Channel {
        const colon = std.mem.indexOfScalar(u8, value, ':') orelse
            return error.InvalidChannelReference;
        const id = parseDecimal(value[0..colon]) orelse return error.InvalidChannelReference;
        const hash = parseDecimal(value[colon + 1 ..]) orelse return error.InvalidChannelReference;
        if (id <= 0 or hash == 0) return error.InvalidChannelReference;
        return .{ .id = id, .access_hash = hash };
    }
};

/// A supplied directory requires a matching checkpoint. Keep its exclusive lock
/// until the client using the saved authorization has closed.
fn openCheckpoint(store: *Store, io: std.Io, config: Config) !?zmt.auth.saved.Authorization {
    const path = config.state_dir orelse return null;
    try store.init(io, path, config.credentials);
    errdefer store.deinit();
    const allowed = config.allowed_user_id;
    var snapshot = (store.load(true, allowed) catch |err| switch (err) {
        error.CheckpointConfigMismatch => try store.load(false, allowed),
        else => return err,
    }) orelse return error.MissingCheckpoint;
    defer snapshot.clear();
    if (snapshot.flow.bot_id != config.bot_id) return error.CheckpointIdentityMismatch;
    return snapshot.authorization orelse error.MissingAuthorization;
}

pub fn main(init: std.process.Init) !void {
    var env = try init.minimal.environ.createMap(std.heap.page_allocator);
    defer {
        for ([_][]const u8{
            "ZMTPROTO_API_ID",
            "ZMTPROTO_API_HASH",
            "ZMTPROTO_BOT_TOKEN",
            "ZMTPROTO_ALLOWED_USER_ID",
            "ZMTPROTO_PROBE_CHANNEL",
        }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    const config = try Config.fromEnvironment(&env);
    const credentials = config.credentials;
    var store: Store = undefined;
    var auth_holder = try openCheckpoint(&store, init.io, config);
    defer if (auth_holder) |*saved| {
        saved.clear();
        store.deinit();
    };

    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    var client: Client = undefined;
    try client.init(init.io, &loop, null);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    if (auth_holder) |*saved| {
        try client.openSaved(saved);
        try client.verifyBot(credentials.api_id, config.bot_id);
        std.debug.print("Restored bot authorization. Subscribing to updates.\n", .{});
    } else {
        try client.open(config.dc);
        _ = client.authorizeBot(credentials) catch |err| {
            if (client.retry_after_seconds != null) {
                std.debug.print("Authorization rate limited.\n", .{});
            } else if (client.migration_dc != null) {
                std.debug.print("Authorization requires DC migration.\n", .{});
            }
            return err;
        };
        std.debug.print("Bot authorized. Subscribing to updates.\n", .{});
    }

    // Subscribe first: getState makes this connection a legitimate updates
    // consumer. Then request an explicit difference so updates sent while the
    // bot was offline are returned instead of only arriving as live pushes.
    const state_request = try client.request(zmt.api.messages.GetState{}, loop.now() + timeout);
    var state: ?zmt.api.messages.State = null;
    var diff_request: ?u64 = null;
    var channel_diff_request: ?u64 = null;
    var channel_diff_round: usize = 0;
    var obs: Obs = .{};
    // A saved channel reference lets the probe exercise getChannelDifference
    // without waiting for a live push: format "channel_id:access_hash".
    if (config.channel) |channel| {
        obs.remember(channel.id, channel.access_hash);
        std.debug.print("Using configured channel reference.\n", .{});
    }
    const until = loop.now() + config.seconds * std.time.ns_per_s;
    while (loop.now() < until) {
        if (state != null and diff_request == null) {
            diff_request = try client.request(zmt.api.update_sync.GetDifference{ .state = state.?, .pts_limit = 100 }, loop.now() + timeout);
            std.debug.print("Requested getDifference.\n", .{});
        }
        // Once a channel reference is known, ask for its own difference: channel
        // history never appears in the global getDifference. Three rounds: full
        // history from pts 1, an up-to-date check from the cursor, then a
        // deliberately stale cursor to force the recovery path.
        if (channel_diff_request == null and obs.channel_id != null and
            channel_diff_round < 3 and (channel_diff_round == 0 or obs.seeded))
        {
            const from_pts = obs.requestPts(channel_diff_round);
            channel_diff_request = try client.request(zmt.api.channel_sync.GetChannelDifference{
                .channel = .{ .channel = .{ .channel_id = obs.channel_id.?, .access_hash = obs.access_hash } },
                .pts = from_pts,
                .limit = 100,
                .force = channel_diff_round != 1,
            }, loop.now() + timeout);
            channel_diff_round += 1;
            std.debug.print("Requested getChannelDifference round {d}.\n", .{channel_diff_round});
        }
        const events = (try client.next(@min(until, loop.now() + 100 * std.time.ns_per_ms))) orelse continue;
        for (events) |event| {
            try client.acknowledge();
            switch (event.message.message) {
                .rpc_result => |result| {
                    const response = event.response.?;
                    if (response == .unmatched) continue;
                    if (result.request_message_id == state_request) {
                        const bytes = switch (response.completed) {
                            .success => |value| value,
                            .rpc_error => return error.StateRejected,
                        };
                        state = try zmt.api.messages.State.decode(bytes, .{});
                        std.debug.print("Subscribed to updates.\n", .{});
                    } else if (diff_request != null and result.request_message_id == diff_request.?) {
                        const bytes = switch (response.completed) {
                            .success => |value| value,
                            .rpc_error => return error.DifferenceRejected,
                        };
                        reportDifference(bytes, &obs);
                    } else if (channel_diff_request != null and result.request_message_id == channel_diff_request.?) {
                        const bytes = switch (response.completed) {
                            .success => |value| value,
                            .rpc_error => return error.ChannelDifferenceRejected,
                        };
                        reportChannelDifference(bytes, &obs);
                        channel_diff_request = null;
                    }
                },
                .updates => |value| reportUpdates(value, &obs),
                .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                else => {},
            }
        }
    }
    if (state == null) return error.StateTimeout;
    std.debug.print("{f}\n", .{obs.stats});
}

fn reportPage(page: zmt.api.update_sync.Difference.Page, obs: *Obs) void {
    var chats = page.chats.iterator();
    while (chats.next() catch null) |chat| reportChat(chat, obs);
    var items = page.other_updates.iterator();
    while (items.next() catch null) |item| reportChannelUpdate(item, obs);
}

fn reportChat(chat: zmt.api.updates.Chat, obs: *Obs) void {
    switch (chat) {
        .channel => |channel| {
            obs.stats.channels += 1;
            if (channel.access_hash != 0) obs.remember(channel.id, channel.access_hash);
        },
        .channel_forbidden => |channel| {
            obs.stats.channels += 1;
            obs.stats.forbidden += 1;
            if (channel.access_hash != 0) obs.remember(channel.id, channel.access_hash);
        },
        else => {},
    }
}

fn reportUpdates(value: zmt.api.updates.Updates, obs: *Obs) void {
    switch (value) {
        .updates, .combined => |container| {
            var chats = container.chats.iterator();
            while (chats.next() catch null) |chat| reportChat(chat, obs);
            var items = container.updates.iterator();
            while (items.next() catch null) |item| reportChannelUpdate(item, obs);
        },
        .short => |short| reportChannelUpdate(short.update, obs),
        else => {},
    }
}

/// Report the first field that failed to decode. Later offsets cannot be
/// trusted once the reader encounters a value of unknown size.
fn locateChannelDifference(bytes: []const u8) void {
    var r: zmt.tl.Reader = .{ .input = bytes };
    const tag = r.readInt(u32) catch |err| {
        std.debug.print("  outer tag at byte 0: {s}\n", .{@errorName(err)});
        return;
    };
    const flags = r.readInt(u32) catch |err| {
        std.debug.print("  outer flags at byte 4: {s}\n", .{@errorName(err)});
        return;
    };
    switch (tag) {
        zmt.api.constructor_ids.@"updates.channelDifferenceEmpty" => { // channelDifferenceEmpty
            _ = r.readInt(i32) catch return; // pts
            if (flags & 0x2 != 0) _ = r.readInt(i32) catch return;
        },
        zmt.api.constructor_ids.@"updates.channelDifference" => { // channelDifference
            _ = r.readInt(i32) catch return; // pts
            if (flags & 0x2 != 0) _ = r.readInt(i32) catch return;
            if (flags & 0x4 != 0) {
                if (!locateVector(zmt.api.full.ForumTopic, &r, "topics")) return;
            }
            if (!locateVector(zmt.api.channel_sync.Message, &r, "new_messages")) return;
            if (!locateVector(zmt.api.channel_sync.Update, &r, "other_updates")) return;
            if (!locateVector(zmt.api.channel_sync.Chat, &r, "chats")) return;
            _ = locateVector(zmt.api.full.User, &r, "users");
        },
        zmt.api.constructor_ids.@"updates.channelDifferenceTooLong" => { // channelDifferenceTooLong
            if (flags & 0x2 != 0) _ = r.readInt(i32) catch return;
            if (flags & 0x4 != 0) {
                if (!locateVector(zmt.api.full.ForumTopic, &r, "topics")) return;
            }
            const dialog_at = r.position;
            _ = zmt.api.channel_sync.Dialog.decodePrefix(&r, message_limits) catch |err| {
                std.debug.print("  dialog byte {d}: {s}.\n", .{ dialog_at, @errorName(err) });
                return;
            };
            if (!locateVector(zmt.api.channel_sync.Message, &r, "messages")) return;
            if (!locateVector(zmt.api.channel_sync.Chat, &r, "chats")) return;
            _ = locateVector(zmt.api.full.User, &r, "users");
        },
        else => std.debug.print("  unrecognised outer constructor.\n", .{}),
    }
}

fn locateVector(comptime T: type, r: *zmt.tl.Reader, comptime label: []const u8) bool {
    const header_at = r.position;
    const count = r.readVectorHeader(4096) catch |err| {
        std.debug.print("  {s} header byte {d}: {s}\n", .{ label, header_at, @errorName(err) });
        return false;
    };
    for (0..count) |index| {
        const start = r.position;
        _ = T.decodePrefix(r, message_limits) catch |err| {
            std.debug.print("  {s} [{d}/{d}] byte {d}: {s}.\n", .{
                label,
                index + 1,
                count,
                start,
                @errorName(err),
            });
            return false;
        };
    }
    return true;
}

/// A failed decode must leave the observation cursor unchanged.
fn reportChannelDifference(bytes: []const u8, obs: *Obs) void {
    const difference = zmt.api.channel_sync.Difference.decode(bytes, message_limits) catch |err| {
        obs.stats.decode_errors += 1;
        std.debug.print("getChannelDifference decode failed: {s}.\n", .{@errorName(err)});
        locateChannelDifference(bytes);
        return;
    };
    switch (difference) {
        .empty => |page| {
            obs.adopt(page.pts);
            std.debug.print("Channel difference empty.\n", .{});
        },
        .slice => |page| reportChannelPage(page, obs, "slice"),
        .complete => |page| reportChannelPage(page, obs, "complete"),
        .too_long => |value| {
            const peer = value.dialog.peer;
            if (peer == .channel and peer.channel == obs.channel_id) {
                if (value.dialog.pts) |pts| obs.adopt(pts);
            }
            std.debug.print("Channel difference too long: messages={d}.\n", .{
                value.messages.count,
            });
        },
    }
}

fn reportChannelPage(
    page: zmt.api.channel_sync.Difference.Page,
    obs: *Obs,
    comptime kind: []const u8,
) void {
    std.debug.print(
        "Channel difference {s}: new_messages={d} other_updates={d} chats={d} users={d}.\n",
        .{
            kind,
            page.new_messages.count,
            page.other_updates.count,
            page.chats.count,
            page.users.count,
        },
    );
    var chats = page.chats.iterator();
    while (chats.next() catch null) |chat| reportChat(chat, obs);
    var items = page.other_updates.iterator();
    while (items.next() catch null) |item| reportChannelUpdate(item, obs);
    obs.adopt(page.pts);
}

fn reportDifference(bytes: []const u8, obs: *Obs) void {
    const difference = zmt.api.update_sync.Difference.decode(bytes, message_limits) catch |err| {
        obs.stats.decode_errors += 1;
        std.debug.print("getDifference decode failed: {s}.\n", .{@errorName(err)});
        return;
    };
    switch (difference) {
        .empty => std.debug.print("Difference empty.\n", .{}),
        .slice => |page| {
            std.debug.print("Difference slice received.\n", .{});
            reportPage(page, obs);
        },
        .complete => |page| {
            std.debug.print("Difference complete received.\n", .{});
            reportPage(page, obs);
        },
        .too_long => std.debug.print("Difference too long; cursor must be rebuilt.\n", .{}),
    }
}

fn reportChannelUpdate(item: zmt.api.updates.Update, obs: *Obs) void {
    switch (item) {
        .new_channel_message => {
            obs.stats.new += 1;
            obs.track(item);
        },
        .edit_channel_message => {
            obs.stats.edits += 1;
            obs.track(item);
        },
        .delete_channel_messages => {
            obs.stats.deletions += 1;
            obs.track(item);
        },
        .channel_too_long => obs.stats.too_long += 1,
        .channel => obs.stats.changes += 1,
        else => {},
    }
}

fn fatal(comptime phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}

test "channel probe requires explicit credentials even with a saved state directory" {
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_STATE_DIR", "synthetic-state");
    try std.testing.expectError(error.MissingApiId, Config.fromEnvironment(&env));
    try env.put("ZMTPROTO_API_ID", "42");
    try std.testing.expectError(error.MissingApiHash, Config.fromEnvironment(&env));
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try std.testing.expectError(error.MissingBotToken, Config.fromEnvironment(&env));
}

test "channel probe defaults to DC 5 and bounds the observation window" {
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_API_ID", "42");
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try env.put("ZMTPROTO_BOT_TOKEN", "42:synthetic");
    const defaults = try Config.fromEnvironment(&env);
    try std.testing.expectEqual(5, defaults.dc);
    try std.testing.expectEqual(30, defaults.seconds);
    try env.put("ZMTPROTO_DC", "2");
    try env.put("ZMTPROTO_PROBE_SECONDS", "300");
    const explicit = try Config.fromEnvironment(&env);
    try std.testing.expectEqual(2, explicit.dc);
    try std.testing.expectEqual(300, explicit.seconds);
    try env.put("ZMTPROTO_DC", "6");
    try std.testing.expectError(error.InvalidDc, Config.fromEnvironment(&env));
    try env.put("ZMTPROTO_DC", "1");
    for ([_][]const u8{ "0", "301", "-1" }) |value| {
        try env.put("ZMTPROTO_PROBE_SECONDS", value);
        try std.testing.expectError(error.InvalidDuration, Config.fromEnvironment(&env));
    }
}

test "channel probe rejects invalid user IDs and channel references before connecting" {
    var env = std.process.Environ.Map.init(std.testing.allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_API_ID", "42");
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try env.put("ZMTPROTO_BOT_TOKEN", "42:synthetic");

    for ([_][]const u8{ "", "abc", "-1", "0", "42", "1_2", "9223372036854775808" }) |value| {
        try env.put("ZMTPROTO_ALLOWED_USER_ID", value);
        try std.testing.expectError(error.InvalidAllowedUser, Config.fromEnvironment(&env));
    }
    try env.put("ZMTPROTO_ALLOWED_USER_ID", "100");
    for ([_][]const u8{
        "",
        "1",
        "x:1",
        "1:",
        ":1",
        "1:2:3",
        "-1:2",
        "0:2",
        "1:0",
        "1:1_2",
        "1:9223372036854775808",
    }) |value| {
        try env.put("ZMTPROTO_PROBE_CHANNEL", value);
        try std.testing.expectError(error.InvalidChannelReference, Config.fromEnvironment(&env));
    }
    try env.put("ZMTPROTO_PROBE_CHANNEL", "9:-12");
    const config = try Config.fromEnvironment(&env);
    try std.testing.expectEqual(100, config.allowed_user_id.?);
    try std.testing.expectEqual(9, config.channel.?.id);
    try std.testing.expectEqual(-12, config.channel.?.access_hash);
    try env.put("ZMTPROTO_STATE_DIR", "");
    try std.testing.expectError(error.InvalidStateDirectory, Config.fromEnvironment(&env));
}

fn checkpointConfig(path: ?[]const u8) Config {
    return .{
        .credentials = .{
            .api_id = 42,
            .api_hash = "abcdef0123456789abcdef0123456789",
            .bot_token = "42:synthetic",
        },
        .bot_id = 42,
        .seconds = 30,
        .dc = 5,
        .state_dir = path,
        .allowed_user_id = 100,
        .channel = null,
    };
}

test "channel probe permits fresh login only when the state directory is absent" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPathFile(io, ".", &buffer)];
    const config = checkpointConfig(path);
    var store: Store = undefined;
    try std.testing.expect(try openCheckpoint(&store, io, checkpointConfig(null)) == null);
    try std.testing.expectError(error.MissingCheckpoint, openCheckpoint(&store, io, config));

    {
        try store.init(io, path, config.credentials);
        defer store.deinit();
        var snapshot: @import("recovery.zig").Snapshot = .{
            .flow = try @import("flow.zig").Flow.init(true, 100, 42),
        };
        defer snapshot.clear();
        try store.save(&snapshot);
    }
    try std.testing.expectError(error.MissingAuthorization, openCheckpoint(&store, io, config));
    var wrong_key = config;
    wrong_key.credentials.api_hash = "00000000000000000000000000000000";
    try std.testing.expectError(
        error.CheckpointAuthenticationFailed,
        openCheckpoint(&store, io, wrong_key),
    );
    try tmp.dir.writeFile(io, .{ .sub_path = "checkpoint.bin", .data = "truncated" });
    try std.testing.expectError(error.InvalidCheckpoint, openCheckpoint(&store, io, config));
}

test "channel probe holds the lock and preserves identity and user bindings across modes" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPathFile(io, ".", &buffer)];
    const bytes: [256]u8 = @splat(9);
    var store: Store = undefined;
    var other: Store = undefined;
    for ([_]bool{ true, false, false }, [_]?i64{ 100, 100, null }) |echo, allowed| {
        var config = checkpointConfig(path);
        config.allowed_user_id = allowed;
        {
            try store.init(io, path, config.credentials);
            defer store.deinit();
            var snapshot: @import("recovery.zig").Snapshot = .{
                .flow = try @import("flow.zig").Flow.init(echo, allowed, config.bot_id),
                .authorization = .{
                    .key = .{
                        .bytes = bytes,
                        .id = zmt.crypto.kdf.authKeyId(&bytes),
                        .server_salt = 17,
                        .dc = 2,
                        .server_time = 1000,
                    },
                    .clock_offset_ns = 0,
                },
            };
            defer snapshot.clear();
            try store.save(&snapshot);
        }
        var wrong = config;
        wrong.allowed_user_id = 101;
        try std.testing.expectError(
            error.CheckpointConfigMismatch,
            openCheckpoint(&store, io, wrong),
        );
        wrong = config;
        wrong.bot_id = 99;
        try std.testing.expectError(
            error.CheckpointIdentityMismatch,
            openCheckpoint(&store, io, wrong),
        );

        var saved = (try openCheckpoint(&store, io, config)) orelse return error.MissingAuthorization;
        defer store.deinit();
        defer saved.clear();
        try std.testing.expectEqualSlices(u8, &bytes, &saved.key.bytes);
        try std.testing.expectError(error.StateInUse, openCheckpoint(&other, io, config));
    }
}

test "channel probe keeps references and cursor values out of the summary" {
    var obs: Obs = .{};
    reportChat(.{ .channel_forbidden = .{
        .flags = 0,
        .id = 123456,
        .access_hash = 654321,
        .title = "Private channel",
        .until_date = null,
    } }, &obs);
    const message: zmt.api.updates.Message = .{ .empty = .{
        .id = 98765,
        .peer = .{ .channel = 123456 },
    } };
    const update: zmt.api.updates.Update = .{ .new_channel_message = .{
        .message = message,
        .pts = 54321,
        .pts_count = 1,
    } };
    reportChannelUpdate(update, &obs);
    reportChannelUpdate(update, &obs);
    reportChannelUpdate(.{ .edit_channel_message = .{
        .message = message,
        .pts = 54325,
        .pts_count = 1,
    } }, &obs);
    try std.testing.expectEqual(@as(?i64, 123456), obs.channel_id);
    try std.testing.expectEqual(654321, obs.access_hash);
    try std.testing.expectEqual(54325, obs.cursor.pts);

    var buffer: [256]u8 = undefined;
    const summary = try std.fmt.bufPrint(&buffer, "{f}", .{obs.stats});
    try std.testing.expectEqualStrings(
        "Channel observation finished: channels=1 forbidden=1 " ++
            "new=2 edits=1 deletions=0 too_long=0 changes=0 " ++
            "gaps=1 duplicates=1 rejected=0 decode_errors=0.",
        summary,
    );
}

test "channel probe counts malformed differences without advancing its cursor" {
    var obs: Obs = .{};
    obs.adopt(12345);
    try std.testing.expectEqual(1, obs.requestPts(0));
    try std.testing.expectEqual(12345, obs.requestPts(1));
    try std.testing.expectEqual(12340, obs.requestPts(2));
    reportChannelDifference("synthetic private payload", &obs);
    reportDifference("synthetic private payload", &obs);
    try std.testing.expectEqual(12345, obs.cursor.pts);
    try std.testing.expectEqual(2, obs.stats.decode_errors);
}

test "only complete responses and updates for the selected channel advance the probe" {
    var obs: Obs = .{};
    obs.remember(101, 202);
    var bytes: [16]u8 = @splat(0);
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try writer.writeInt(u32, zmt.api.constructor_ids.@"updates.channelDifferenceEmpty");
    try writer.writeInt(u32, 1);
    try writer.writeInt(i32, 42);
    reportChannelDifference(&bytes, &obs);
    try std.testing.expect(!obs.seeded);
    try std.testing.expectEqual(1, obs.stats.decode_errors);
    reportChannelDifference(try writer.written(), &obs);
    try std.testing.expect(obs.seeded);
    try std.testing.expectEqual(42, obs.cursor.pts);
    reportChannelUpdate(.{ .new_channel_message = .{
        .message = .{ .empty = .{ .id = 1, .peer = .{ .channel = 303 } } },
        .pts = 97,
        .pts_count = 1,
    } }, &obs);
    obs.adopt(41);
    try std.testing.expectEqual(42, obs.cursor.pts);
    try std.testing.expectEqual(0, obs.stats.gaps);
}
