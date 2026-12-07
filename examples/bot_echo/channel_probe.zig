//! Opt-in channel observation probe: authorizes a bot, subscribes to updates and
//! reports channel IDs, access hashes and channel pts seen on the live service.
//! It never mutates channel state and exits after a bounded observation window.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const Client = driver.ClientWithLimits(mox.DefaultLoop, 64 * 1024, 256 * 1024);
const timeout = 20 * std.time.ns_per_s;

/// Live observation totals plus the first usable channel reference, which the
/// probe feeds back into `updates.getChannelDifference`.
const Obs = struct {
    channels: usize = 0,
    updates: usize = 0,
    channel_id: ?i64 = null,
    access_hash: i64 = 0,
    latest_pts: i32 = 0,
    /// Live per-channel pts cursor, exercised through `checkPts`/`advancePts`.
    cursor: zmt.api.channel_sync.Cursor = .{},
    seeded: bool = false,
    gaps: usize = 0,
    duplicates: usize = 0,

    fn remember(self: *Obs, channel_id: i64, access_hash: i64) void {
        if (self.channel_id != null) return;
        self.channel_id = channel_id;
        self.access_hash = access_hash;
    }

    /// Adopt a difference page as the cursor: the server's pts is authoritative
    /// for the history it just delivered.
    fn adopt(self: *Obs, pts: i32) void {
        self.cursor.pts = pts;
        self.seeded = true;
        self.latest_pts = @max(self.latest_pts, pts);
    }

    /// Validate a live channel update against the cursor. A gap re-baselines so
    /// observation continues; a real client would recover it with
    /// getChannelDifference.
    fn track(self: *Obs, pts: i32, count: i32) void {
        if (!self.seeded) {
            self.cursor.pts = pts;
            self.seeded = true;
            std.debug.print("  cursor seeded at pts {d}.\n", .{pts});
            return;
        }
        const decision = zmt.api.channel_sync.advancePts(&self.cursor, pts, count) catch {
            std.debug.print("  cursor rejected pts={d} count={d}.\n", .{ pts, count });
            self.gaps += 1;
            self.cursor.pts = pts;
            return;
        };
        switch (decision) {
            .apply => {},
            .duplicate => {
                self.duplicates += 1;
                std.debug.print("  cursor duplicate pts={d} count={d}.\n", .{ pts, count });
            },
            .gap => {
                self.gaps += 1;
                std.debug.print("  cursor gap: expected {d}, got pts={d} count={d}; recovering.\n", .{ self.cursor.pts + count, pts, count });
                self.cursor.pts = pts;
            },
        }
    }
};

pub fn main(init: std.process.Init) !void {
    var env = try init.minimal.environ.createMap(std.heap.page_allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    // Local test configuration is kept in out/bot-test.env (gitignored). Load
    // it into this process when the caller did not already source it; no value
    // is copied into source control or into this binary.
    if (env.get("ZMTPROTO_BOT_TOKEN") == null) {
        if (std.Io.Dir.cwd().openFile(init.io, "out/bot-test.env", .{})) |file| {
            defer file.close(init.io);
            const content = try readConfig(file, init.io);
            defer std.heap.page_allocator.free(content);
            var lines = std.mem.splitScalar(u8, content, '\n');
            while (lines.next()) |raw| {
                const line = std.mem.trim(u8, raw, " \r\t");
                if (line.len == 0 or line[0] == '#') continue;
                const separator = std.mem.indexOfScalar(u8, line, '=') orelse continue;
                const key = line[0..separator];
                const value = line[separator + 1 ..];
                if (std.mem.eql(u8, key, "ZMTPROTO_API_ID") or
                    std.mem.eql(u8, key, "ZMTPROTO_API_HASH") or
                    std.mem.eql(u8, key, "ZMTPROTO_BOT_TOKEN") or
                    std.mem.eql(u8, key, "ZMTPROTO_DC") or
                    std.mem.eql(u8, key, "ZMTPROTO_ALLOWED_USER_ID"))
                {
                    try env.put(key, value);
                }
            }
        } else |_| {}
    }
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const seconds: u64 = std.fmt.parseInt(u64, env.get("ZMTPROTO_PROBE_SECONDS") orelse "30", 10) catch return error.InvalidDuration;
    const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "5", 10) catch return error.InvalidDc;
    if (seconds == 0 or seconds > 300) return error.InvalidDuration;

    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    var client: Client = undefined;
    try client.init(init.io, &loop, null);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    // Reuse a saved authorization from a bot-echo state directory when present.
    // Re-importing the bot on every probe run quickly hits Telegram's 420
    // flood-wait; a saved auth key resumes the same identity without that RPC.
    const state_dir = env.get("ZMTPROTO_STATE_DIR");
    const allowed: ?i64 = if (env.get("ZMTPROTO_ALLOWED_USER_ID")) |value| std.fmt.parseInt(i64, value, 10) catch null else null;
    var auth_holder: ?zmt.auth.saved.Authorization = null;
    var expected_bot_id: i64 = 0;
    if (state_dir) |path| {
        var store: @import("store.zig").Store = undefined;
        if (store.init(init.io, path, credentials)) |_| {
            defer store.deinit();
            var snapshot = store.load(true, allowed) catch store.load(false, null) catch null;
            if (snapshot == null) {
                // The saved flow echo flag may differ from this run's environment.
                snapshot = store.load(false, allowed) catch null;
            }
            if (snapshot) |value| {
                if (value.authorization) |auth| {
                    auth_holder = auth;
                    expected_bot_id = value.flow.bot_id;
                }
            }
        } else |err| {
            std.debug.print("Could not open state dir ({s}); authorizing fresh.\n", .{@errorName(err)});
        }
    }
    if (auth_holder) |*saved| {
        const saved_dc = saved.key.dc;
        try client.openSaved(saved);
        try client.verifyBot(credentials.api_id, expected_bot_id);
        std.debug.print("Restored authorization on DC {d}; subscribing for {d}s.\n", .{ saved_dc, seconds });
    } else {
        try client.open(dc);
        const bot_id = client.authorizeBot(credentials) catch |err| {
            if (client.last_rpc_error) |code| std.debug.print("Authorization RPC error: {d}, retry_after={any}s\n", .{ code, client.retry_after_seconds });
            if (client.migration_dc) |dc_target| std.debug.print("Authorization requires DC {d}\n", .{dc_target});
            return err;
        };
        std.debug.print("Authorized on DC {d} as bot {d}; subscribing for {d}s.\n", .{ dc, bot_id, seconds });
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
    if (env.get("ZMTPROTO_PROBE_CHANNEL")) |value| {
        const separator = std.mem.indexOfScalar(u8, value, ':') orelse return error.InvalidChannelReference;
        obs.channel_id = std.fmt.parseInt(i64, value[0..separator], 10) catch return error.InvalidChannelReference;
        obs.access_hash = std.fmt.parseInt(i64, value[separator + 1 ..], 10) catch return error.InvalidChannelReference;
        std.debug.print("Seeded channel reference {d} from the environment.\n", .{obs.channel_id.?});
    }
    const until = loop.now() + seconds * std.time.ns_per_s;
    while (loop.now() < until) {
        if (state != null and diff_request == null) {
            diff_request = try client.request(zmt.api.update_sync.GetDifference{ .state = state.?, .pts_limit = 100 }, loop.now() + timeout);
            std.debug.print("Requested getDifference from pts {d}, seq {d}, date {d}.\n", .{ state.?.pts, state.?.seq, state.?.date });
        }
        // Once a channel reference is known, ask for its own difference: channel
        // history never appears in the global getDifference. Three rounds: full
        // history from pts 1, an up-to-date check from the cursor, then a
        // deliberately stale cursor to force the recovery path.
        if (channel_diff_request == null and obs.channel_id != null and channel_diff_round < 3) {
            if (channel_diff_round == 2 and obs.seeded and obs.cursor.pts > 5) {
                obs.cursor.pts -= 5;
                std.debug.print("Simulated missed updates: cursor rewound to {d}.\n", .{obs.cursor.pts});
            }
            const from_pts: i32 = if (channel_diff_round == 0) 1 else obs.cursor.pts;
            channel_diff_request = try client.request(zmt.api.channel_sync.GetChannelDifference{
                .channel = .{ .channel = .{ .channel_id = obs.channel_id.?, .access_hash = obs.access_hash } },
                .pts = from_pts,
                .limit = 100,
                .force = channel_diff_round != 1,
            }, loop.now() + timeout);
            std.debug.print("Requested getChannelDifference for channel {d} from pts {d}.\n", .{ obs.channel_id.?, from_pts });
            channel_diff_round += 1;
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
                            .rpc_error => |failure| {
                                std.debug.print("getState failed: code {d} {s}\n", .{ failure.code, failure.message });
                                return error.StateRejected;
                            },
                        };
                        state = try zmt.api.messages.State.decode(bytes, .{});
                        std.debug.print("Subscribed at pts {d}, seq {d}, date {d}.\n", .{ state.?.pts, state.?.seq, state.?.date });
                    } else if (diff_request != null and result.request_message_id == diff_request.?) {
                        const bytes = switch (response.completed) {
                            .success => |value| value,
                            .rpc_error => |failure| {
                                std.debug.print("getDifference failed: code {d} {s}\n", .{ failure.code, failure.message });
                                return error.DifferenceRejected;
                            },
                        };
                        reportDifference(bytes, &obs);
                    } else if (channel_diff_request != null and result.request_message_id == channel_diff_request.?) {
                        const bytes = switch (response.completed) {
                            .success => |value| value,
                            .rpc_error => |failure| {
                                std.debug.print("getChannelDifference failed: code {d} {s}\n", .{ failure.code, failure.message });
                                return error.ChannelDifferenceRejected;
                            },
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
    std.debug.print("Channel observation finished: channels={d}, channel updates={d}, cursor pts={d}, gaps={d}, duplicates={d}.\n", .{ obs.channels, obs.updates, obs.cursor.pts, obs.gaps, obs.duplicates });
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
            obs.channels += 1;
            std.debug.print("Channel {d} title=\"{s}\" access_hash={d} flags=0x{x:0>8} flags2=0x{x:0>8}.\n", .{ channel.id, channel.title, channel.access_hash, channel.flags, channel.flags2 });
            if (channel.access_hash != 0) obs.remember(channel.id, channel.access_hash);
        },
        .channel_forbidden => |channel| {
            obs.channels += 1;
            std.debug.print("ChannelForbidden {d} title=\"{s}\" access_hash={d} flags=0x{x:0>8}.\n", .{ channel.id, channel.title, channel.access_hash, channel.flags });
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

/// Walks a `channelDifference` body and names the first nested constructor the
/// subset rejects. It stops at that element: a reader cannot skip a value it
/// could not decode, so later offsets would be meaningless.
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
    std.debug.print("  outer tag 0x{x:0>8} flags=0x{x:0>8} (timeout={any}).\n", .{ tag, flags, flags & 0x2 != 0 });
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
            _ = zmt.api.channel_sync.Dialog.decodePrefix(&r, .{}) catch |err| {
                std.debug.print("  dialog byte {d}: {s}; word 0x{x:0>8}.\n", .{ dialog_at, @errorName(err), wordAt(r.input, dialog_at) });
                return;
            };
            if (!locateVector(zmt.api.channel_sync.Message, &r, "messages")) return;
            if (!locateVector(zmt.api.channel_sync.Chat, &r, "chats")) return;
            _ = locateVector(zmt.api.full.User, &r, "users");
        },
        else => std.debug.print("  unrecognised outer constructor.\n", .{}),
    }
}

fn locateVector(comptime T: type, r: *zmt.tl.Reader, label: []const u8) bool {
    const header_at = r.position;
    const count = r.readVectorHeader(4096) catch |err| {
        std.debug.print("  {s} header byte {d}: {s}\n", .{ label, header_at, @errorName(err) });
        return false;
    };
    for (0..count) |index| {
        const start = r.position;
        _ = T.decodePrefix(r, .{}) catch |err| {
            std.debug.print("  {s} [{d}/{d}] byte {d}: {s}; word 0x{x:0>8}.\n", .{ label, index + 1, count, start, @errorName(err), wordAt(r.input, start) });
            return false;
        };
    }
    return true;
}

/// Prints the response body so an unexpected nested constructor can be decoded
/// by hand against the pinned schema instead of guessed at.
fn dumpHex(bytes: []const u8) void {
    std.debug.print("  body ({d} bytes):\n", .{bytes.len});
    for (bytes, 0..) |byte, index| {
        if (index % 16 == 0) std.debug.print("    {x:0>4}: ", .{index});
        std.debug.print("{x:0>2} ", .{byte});
        if (index % 16 == 15 or index + 1 == bytes.len) std.debug.print("\n", .{});
    }
}

fn wordAt(input: []const u8, at: usize) u32 {
    return if (at + 4 <= input.len) std.mem.readInt(u32, input[at..][0..4], .little) else 0;
}

/// Decodes `updates.getChannelDifference` and reports how much channel
/// history the server returned; a decode failure names its raw constructor
/// instead of aborting the observation.
fn reportChannelDifference(bytes: []const u8, obs: *Obs) void {
    var reader: zmt.tl.Reader = .{ .input = bytes };
    const difference = zmt.api.channel_sync.Difference.decodePrefix(&reader, .{}) catch |err| {
        std.debug.print("getChannelDifference outside the text subset: {s}.\n", .{@errorName(err)});
        locateChannelDifference(bytes);
        dumpHex(bytes);
        return;
    };
    switch (difference) {
        .empty => std.debug.print("Channel difference empty: final={any} pts={d}.\n", .{ difference.empty.final, difference.empty.pts }),
        .slice => |page| reportChannelPage(page, obs, "slice"),
        .complete => |page| reportChannelPage(page, obs, "complete"),
        .too_long => |value| std.debug.print("Channel difference too long: final={any} dialog pts={any} messages={d}.\n", .{ value.final, value.dialog.pts, value.messages.count }),
    }
}

fn reportChannelPage(page: zmt.api.channel_sync.Difference.Page, obs: *Obs, kind: []const u8) void {
    std.debug.print("Channel difference {s}: final={any} pts={d} new_messages={d} other_updates={d} chats={d} users={d}.\n", .{ kind, page.final, page.pts, page.new_messages.count, page.other_updates.count, page.chats.count, page.users.count });
    var messages = page.new_messages.iterator();
    while (messages.next() catch null) |message| std.debug.print("  channel message id={d}.\n", .{messageId(message)});
    var chats = page.chats.iterator();
    while (chats.next() catch null) |chat| reportChat(chat, obs);
    var items = page.other_updates.iterator();
    while (items.next() catch null) |item| reportChannelUpdate(item, obs);
    obs.adopt(page.pts);
}

fn reportDifference(bytes: []const u8, obs: *Obs) void {
    const difference = zmt.api.update_sync.Difference.decode(bytes, .{}) catch |err| {
        std.debug.print("getDifference response outside the text subset: {s}; raw tag 0x{x:0>8}.\n", .{ @errorName(err), if (bytes.len >= 4) std.mem.readInt(u32, bytes[0..4], .little) else 0 });
        return;
    };
    switch (difference) {
        .empty => std.debug.print("Difference empty: date={d}, seq={d}.\n", .{ difference.empty.date, difference.empty.seq }),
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
        .new_channel_message => |value| {
            obs.updates += 1;
            obs.track(value.pts, value.pts_count);
            std.debug.print("new_channel_message pts={d} pts_count={d} message_id={d}.\n", .{ value.pts, value.pts_count, messageId(value.message) });
        },
        .edit_channel_message => |value| {
            obs.updates += 1;
            obs.track(value.pts, value.pts_count);
            std.debug.print("edit_channel_message pts={d} pts_count={d} message_id={d}.\n", .{ value.pts, value.pts_count, messageId(value.message) });
        },
        .delete_channel_messages => |value| {
            obs.updates += 1;
            obs.track(value.pts, value.pts_count);
            std.debug.print("delete_channel_messages channel={d} pts={d} pts_count={d}.\n", .{ value.channel_id, value.pts, value.pts_count });
        },
        .channel_too_long => |value| {
            obs.updates += 1;
            std.debug.print("channel_too_long channel={d} pts={any}.\n", .{ value.channel_id, value.pts });
        },
        .channel => |value| {
            obs.updates += 1;
            std.debug.print("updateChannel channel={d}.\n", .{value.channel_id});
        },
        else => {},
    }
}

fn messageId(message: zmt.api.updates.Message) i32 {
    return switch (message) {
        .empty => |value| value.id,
        .text => |value| value.id,
        .media => |value| value.id,
        .service => |value| value.id,
    };
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}

fn readConfig(file: std.Io.File, io: std.Io) ![]u8 {
    var reader = file.reader(io, &.{});
    return reader.interface.allocRemaining(std.heap.page_allocator, .limited(4096));
}
