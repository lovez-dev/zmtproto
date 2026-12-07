//! Opt-in identity and anonymous probes on the reusable connection driver.
//! Anonymous and ping modes never read the environment or persist session data.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const Client = driver.ClientWithLimits(mox.DefaultLoop, 4096, 16384);

const usage =
    "Usage: auth-key-probe [--ping | --bot-self] [--dc 1..5] [--duration 1..120]\n" ++
    "       auth-key-probe --help\n" ++
    "Default: anonymous DH handshake, DC 2, shared 30-second network deadline.\n" ++
    "--ping adds an encrypted service Ping/Pong with both correlation IDs verified.\n" ++
    "Anonymous and ping modes read no environment or credentials and save no session.\n" ++
    "--bot-self retains the opt-in Bot identity query and its credential environment.\n" ++
    "Cleanup has a separate SDK deadline of 15 seconds.\n";

pub const Mode = enum { anonymous, ping, bot_self };

pub const Options = struct {
    mode: Mode = .anonymous,
    dc: ?i32 = null,
    duration_seconds: u8 = 30,
    help: bool = false,

    /// Arguments exclude argv[0]. Parse before any environment or network access.
    pub fn parse(args: []const []const u8) !Options {
        if (args.len == 1 and
            (std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "-h")))
        {
            return .{ .help = true };
        }
        var options: Options = .{};
        var seen_duration = false;
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const name = args[index];
            if (std.mem.eql(u8, name, "--ping") or std.mem.eql(u8, name, "--bot-self")) {
                if (options.mode != .anonymous) return error.ConflictingMode;
                options.mode = if (std.mem.eql(u8, name, "--ping")) .ping else .bot_self;
            } else if (std.mem.eql(u8, name, "--dc")) {
                if (options.dc != null) return error.DuplicateOption;
                index += 1;
                if (index >= args.len) return error.InvalidArgument;
                options.dc = try number(args[index], 5, error.InvalidDc);
            } else if (std.mem.eql(u8, name, "--duration")) {
                if (seen_duration) return error.DuplicateOption;
                index += 1;
                if (index >= args.len) return error.InvalidArgument;
                options.duration_seconds = try number(args[index], 120, error.InvalidDuration);
                seen_duration = true;
            } else {
                return error.InvalidArgument;
            }
        }
        return options;
    }

    fn number(value: []const u8, maximum: u8, failure: anyerror) !u8 {
        if (value.len == 0) return failure;
        for (value) |byte| {
            if (byte < '0' or byte > '9') return failure;
        }
        const parsed = std.fmt.parseInt(u8, value, 10) catch return failure;
        if (parsed == 0 or parsed > maximum) return failure;
        return parsed;
    }
};

pub fn main(init: std.process.Init) !void {
    execute(init) catch |err| {
        // Static error names only: no protocol buffers, key material or RPC text.
        std.debug.print("Probe failed: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn execute(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(init.gpa);
    defer args.deinit();
    _ = args.next();
    var arguments: [5][]const u8 = undefined;
    var count: usize = 0;
    while (args.next()) |arg| {
        if (count == arguments.len) return error.InvalidArgument;
        arguments[count] = arg;
        count += 1;
    }
    const options = try Options.parse(arguments[0..count]);
    if (options.help) {
        std.debug.print("{s}", .{usage});
        return;
    }

    var env: ?std.process.Environ.Map = null;
    defer if (env) |*values| {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (values.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        values.deinit();
    };
    var credentials: ?zmt.auth.bot.Credentials = null;
    var dc = options.dc orelse 2;
    if (options.mode == .bot_self) {
        // Keep credential access exclusive to the explicitly selected legacy mode.
        env = try init.minimal.environ.createMap(init.gpa);
        credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env.?);
        if (options.dc == null) {
            dc = std.fmt.parseInt(i32, env.?.get("ZMTPROTO_DC") orelse "2", 10) catch
                return error.InvalidDc;
            if (dc < 1 or dc > 5) return error.InvalidDc;
        }
    }

    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 8,
        .resources = 1,
        .events = 8,
        .inbox = 0,
        .file_threads = 0,
    });
    defer {
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    var stopped = std.atomic.Value(bool).init(false);
    var client: Client = undefined;
    try client.init(init.io, &loop, &stopped);
    var closed = false;
    defer if (!closed) closeClient(&client);

    const started = loop.now();
    const until = started + @as(u64, options.duration_seconds) * std.time.ns_per_s;
    // heartbeat/authorizeBot have SDK operation deadlines of their own. The
    // shared cancellation flag bounds those sends and receives as well as open.
    var timer = try init.io.concurrent(expire, .{ init.io, &stopped, options.duration_seconds });
    defer timer.cancel(init.io);
    client.open_deadline = until;
    client.open(dc) catch |err| {
        std.debug.print("Probe handshake failed: {s}\n", .{@errorName(err)});
        return err;
    };
    if (client.key == null or client.rpc == null) return error.HandshakeIncomplete;
    switch (options.mode) {
        .anonymous => {},
        .ping => {
            if (client.now() >= until) return error.PongTimeout;
            try client.heartbeat();
            try awaitPong(&client, until);
        },
        .bot_self => {
            _ = client.authorizeBot(credentials.?) catch |err| {
                if (client.last_rpc_error) |code| {
                    std.debug.print("Bot RPC failed: code {d}\n", .{code});
                }
                if (client.migration_dc) |target| {
                    std.debug.print("Bot authorization requires DC {d}\n", .{target});
                }
                return err;
            };
        },
    }
    closeClient(&client);
    closed = true;
    const stats = loop.stats();
    if (client.key != null or client.rpc != null or stats.active_operations != 0 or
        stats.active_resources != 0 or stats.completions_queued != 0)
    {
        return error.CleanupIncomplete;
    }
    switch (options.mode) {
        .anonymous => std.debug.print("Anonymous DH handshake succeeded: DC {d}\n", .{dc}),
        .ping => std.debug.print(
            "Encrypted ping/pong probe succeeded: DC {d}; correlated=true\n",
            .{dc},
        ),
        .bot_self => std.debug.print("Bot authorization and self-query succeeded: DC {d}\n", .{dc}),
    }
    std.debug.print("Cleanup: key_cleared=true operations=0 resources=0 elapsed_ms={d}\n", .{
        (loop.now() - started) / std.time.ns_per_ms,
    });
}

fn expire(io: std.Io, stopped: *std.atomic.Value(bool), seconds: u8) void {
    io.sleep(.fromSeconds(seconds), .awake) catch return;
    stopped.store(true, .release);
}

fn closeClient(client: *Client) void {
    client.close() catch |err| {
        // Keep I/O buffers alive until process exit on failed drain, but erase
        // the independent key storage even when transport retirement fails.
        client.handshake.clear();
        if (client.key) |*key| key.clear();
        fatal("connection close", err);
    };
}

/// Success requires a wire Pong matching the SDK's actual pending heartbeat,
/// including both request message ID and ping ID, before the shared deadline.
/// A correlated salt rejection allows at most two fresh pings without extending
/// that deadline. Only service messages and required acknowledgments are sent.
pub fn awaitPong(client: anytype, until: u64) !void {
    var expected = client.ping orelse return error.PingNotPending;
    var retries: usize = 0;
    for (0..16) |_| {
        const deadline = @min(until, expected.deadline);
        if (client.now() >= deadline) return error.PongTimeout;
        const events = (try client.next(deadline)) orelse return error.PongTimeout;
        if (client.now() >= deadline) return error.PongTimeout;
        var matched = false;
        var retry_ping = false;
        for (events) |event| {
            switch (event.message.message) {
                .pong => |pong| {
                    if (matched or pong.msg_id != expected.message_id or
                        pong.ping_id != expected.ping_id or client.ping != null)
                    {
                        return error.UnexpectedPong;
                    }
                    matched = true;
                },
                .msgs_ack, .new_session_created => {},
                .bad_server_salt => |bad| {
                    if (retry_ping or bad.bad_msg_id != expected.message_id or
                        bad.error_code != 48 or event.message.action == null)
                    {
                        return error.UnexpectedSaltRepair;
                    }
                    retry_ping = true;
                },
                else => return error.ServerRejectedPing,
            }
        }
        if (retry_ping and matched) return error.ConflictingPingResult;
        try client.acknowledgeUntil(deadline);
        if (client.now() >= deadline) return error.PongTimeout;
        if (matched) return;
        if (client.ping == null) return error.PingTrackingLost;
        if (retry_ping) {
            if (retries == 2) return error.RepairLimit;
            retries += 1;
            client.ping = null;
            if (client.now() >= until) return error.PongTimeout;
            try client.heartbeat();
            expected = client.ping orelse return error.PingNotPending;
        }
    }
    return error.PongMessageLimit;
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}

test {
    _ = @import("auth_key_probe_test.zig");
}
