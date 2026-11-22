//! Opt-in identity and anonymous probes on the reusable connection driver.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const Client = driver.ClientWithLimits(mox.DefaultLoop, 4096, 16384);

pub fn main() !void {
    var env = try std.process.getEnvMap(std.heap.page_allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    var args = try std.process.argsWithAllocator(std.heap.page_allocator);
    defer args.deinit();
    _ = args.next();
    const Mode = enum { anonymous, ping, bot_self };
    const mode: Mode = if (args.next()) |arg| blk: {
        if (args.next() != null) return error.InvalidArgument;
        if (std.mem.eql(u8, arg, "--ping")) break :blk .ping;
        if (std.mem.eql(u8, arg, "--bot-self")) break :blk .bot_self;
        return error.InvalidArgument;
    } else .anonymous;
    const credentials = if (mode == .bot_self) try zmt.auth.bot.Credentials.fromEnvironment(&env) else null;
    const dc: i32 = if (mode == .bot_self) std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "2", 10) catch return error.InvalidDc else 2;
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    var client: Client = undefined;
    try client.init(&loop, null);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    try client.open(dc);
    switch (mode) {
        .anonymous => std.debug.print("Anonymous auth-key probe authorized: DC {d}, server time {d}\n", .{ dc, client.key.?.server_time }),
        .ping => {
            try client.heartbeat();
            var retries: usize = 0;
            for (0..16) |_| {
                const until = loop.now() + 15 * std.time.ns_per_s;
                const events = (try client.next(until)) orelse return error.PongTimeout;
                var retry_ping = false;
                for (events) |event| switch (event.message.message) {
                    .pong, .msgs_ack, .new_session_created => {},
                    .bad_server_salt => |bad| {
                        const ping = client.ping orelse return error.UnexpectedSaltRepair;
                        if (bad.bad_msg_id != ping.message_id or bad.error_code != 48 or event.message.action == null) return error.UnexpectedSaltRepair;
                        retry_ping = true;
                    },
                    else => return error.ServerRejectedPing,
                };
                try client.acknowledge();
                if (client.ping == null) {
                    if (retry_ping) return error.ConflictingPingResult;
                    std.debug.print("Encrypted ping/pong probe succeeded: DC {d}\n", .{dc});
                    return;
                }
                if (retry_ping) {
                    if (retries == 2) return error.RepairLimit;
                    retries += 1;
                    client.ping = null;
                    try client.heartbeat();
                }
            }
            return error.PongMessageLimit;
        },
        .bot_self => {
            _ = client.authorizeBot(credentials.?) catch |err| {
                if (client.last_rpc_error) |code| std.debug.print("Bot RPC failed: code {d}\n", .{code});
                if (client.migration_dc) |target| std.debug.print("Bot authorization requires DC {d}\n", .{target});
                return err;
            };
            std.debug.print("Bot authorization and self-query succeeded: DC {d}\n", .{dc});
        },
    }
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
