//! Test-only process entry. No production endpoints or environment credentials.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const runtime = @import("runtime.zig");
const stop = @import("stop.zig");
const builtin = @import("builtin");
const console = @import("process_console.zig");

var signal_console = false;

var port: u16 = 0;
const credentials: zmt.auth.bot.Credentials = .{
    .api_id = 42,
    .api_hash = "abcdef0123456789abcdef0123456789",
    .bot_token = "123:offline-process-test",
};

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    signal_console = builtin.os.tag == .windows and args.len == 5 and
        std.mem.eql(u8, args[4], "--windows-signal");
    if (args.len != 4 and !signal_console) return error.InvalidArgument;
    port = try std.fmt.parseInt(u16, args[3], 10);
    if (port == 0) return error.InvalidArgument;
    const state = try std.Io.Dir.cwd().openDir(init.io, args[1], .{});
    defer state.close(init.io);
    const cursors: driver.cursor_store.Store = .{ .io = init.io, .dir = state };
    const writer = try cursors.lockWriter();
    defer writer.close(init.io);
    // Allocate before installing Guard: changing consoles resets handlers.
    if (builtin.os.tag == .windows) {
        if (signal_console) try console.init();
    }
    defer {
        if (builtin.os.tag == .windows) {
            if (signal_console) console.deinit();
        }
    }
    var guard = try stop.Guard.init();
    defer guard.deinit();
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 16, .resources = 1, .events = 16, .inbox = 0, .file_threads = 0 });
    const client = try allocator.create(driver.Client);
    defer allocator.destroy(client);
    try client.init(init.io, &loop, &stop.requested);
    defer {
        client.close() catch @panic("client cleanup failed");
        loop.shutdown() catch @panic("loop shutdown failed");
        const stats = loop.stats();
        if (stats.active_operations != 0 or stats.active_resources != 0) @panic("live I/O after close");
        loop.deinit() catch @panic("loop deinit failed");
        std.debug.print("CLEAN signal={} operations=0 resources=0\n", .{stop.requested.load(.acquire)});
    }
    try runtime.runWithSession(client, credentials, 2, 100, .{
        .echo = true,
        .duration = 20,
        .state_dir = args[1],
        .stop_file = args[2],
    }, localSession);
}

fn localSession(rt: anytype, _: zmt.auth.bot.Credentials, _: i32) !void {
    const client = rt.client;
    const loop = client.loop;
    client.handle = try loop.openTcp(.ipv4);
    const until = loop.now() + 3 * std.time.ns_per_s;
    const id = try loop.connect(client.handle.?, mox.types.Address.loopback(port), .{ .deadline = until });
    var completions: [1]mox.types.Completion = undefined;
    while (true) {
        if (loop.now() >= until) return error.ConnectTimeout;
        if (try loop.poll(&completions, .{ .until = until }) == 0) continue;
        const result = completions[0];
        if (result.kind != .connect or result.status != .ok or result.id == null or result.id.?.index != id.index or result.id.?.generation != id.generation) return error.ConnectFailed;
        break;
    }
    const restored = rt.current.updates != null;
    const previous_pts: i32 = if (rt.current.updates) |state| state.pts else 10;
    const bytes: [256]u8 = @splat(0x5a);
    if (rt.current.authorization) |saved| {
        if (!std.mem.eql(u8, &saved.key.bytes, &bytes) or saved.key.id != zmt.crypto.kdf.authKeyId(&bytes) or saved.key.server_salt != 9 or saved.key.dc != 2) return error.RestartAuthorizationMismatch;
        client.key = saved.key;
    } else {
        client.key = .{ .bytes = bytes, .id = zmt.crypto.kdf.authKeyId(&bytes), .server_salt = 9, .dc = 2, .server_time = 1000 };
    }
    const session_id = try @import("io.zig").randomInt(u64, client.io);
    const now = try driver.wallTime(client.io);
    client.rpc = try driver.Client.Rpc.init(session_id, client.key.?.server_salt, now.unix_seconds, now);
    rt.valid_authorization = true;
    rt.candidate.* = rt.current.*;
    if (!restored) {
        rt.candidate.updates = .{ .pts = 10, .qts = 0, .date = 1000, .seq = 2, .unread_count = 0 };
        rt.candidate.flow.queue[0] = .{ .message_id = 42, .user_id = 100, .random_id = 77, .len = 5 };
        @memcpy(rt.candidate.flow.queue[0].text[0..5], "hello");
        rt.candidate.flow.len = 1;
        // The shared preserve path must mark this unresolved intent uncertain.
        rt.candidate.flow.intent = true;
    } else {
        const flow = &rt.current.flow;
        if (flow.len != 1 or flow.queue[0].message_id != 42 or flow.queue[0].user_id != 100 or flow.queue[0].random_id != 77 or !std.mem.eql(u8, flow.queue[0].text[0..flow.queue[0].len], "hello") or !flow.uncertain or rt.current.authorization == null) return error.RestartStateMismatch;
    }
    rt.candidate.updates.?.pts += 1;
    try rt.commit();
    _ = try client.next(loop.now() + 50 * std.time.ns_per_ms);
    if (client.read_id == null) return error.PendingReceiveMissing;
    std.debug.print("READY restored={} previous_pts={d} pts={d} queue={d} uncertain={} session={d} pending_receive=true\n", .{ restored, previous_pts, rt.current.updates.?.pts, rt.current.flow.len, rt.current.flow.uncertain, session_id });
    if (builtin.os.tag == .windows) {
        if (signal_console) try console.deliver(client.io);
    }
    while (!try rt.stopped()) {
        _ = client.next(loop.now() + 100 * std.time.ns_per_ms) catch |err| {
            if (err == error.Canceled and stop.requested.load(.acquire)) return;
            return err;
        };
    }
}
