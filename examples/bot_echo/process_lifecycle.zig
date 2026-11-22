//! Bounded offline lifecycle checks driven entirely in Zig.
//!
//! Launches the test-only `bot-process-fixture` and the real `bot-echo` CLI as
//! owned child processes against a loopback listener, then asserts: startup lock
//! refusal, an already-present stop file, a running stop file, a real POSIX
//! signal, two sequential state restarts, socket EOF, zero residual I/O, final
//! lock release and bounded child reaping. Only owned children and loopback
//! sockets are touched; no production endpoint, credential file or application
//! state is read.

const std = @import("std");
const builtin = @import("builtin");

const timeout_ms: i64 = 15_000;
const poll_ms: u64 = 20;

const Error = error{
    ReadinessTimeout,
    UnexpectedOutput,
    ChildExitedEarly,
    ChildExitCode,
    UnexpectedStateFiles,
    MissingArgument,
    AssertionFailed,
};

/// Redirected child stderr, drained on a background thread so a chatty child
/// cannot fill the pipe while the parent polls for readiness.
const Capture = struct {
    file: std.fs.File,
    mutex: std.Thread.Mutex = .{},
    buffer: std.ArrayList(u8),
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn runLoop(self: *Capture) void {
        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = self.file.read(&chunk) catch break;
            if (n == 0) break;
            self.mutex.lock();
            defer self.mutex.unlock();
            self.buffer.appendSlice(chunk[0..n]) catch break;
        }
        self.done.store(true, .release);
    }

    fn snapshot(self: *Capture, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        return allocator.dupe(u8, self.buffer.items);
    }
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const fixture = args.next() orelse return Error.MissingArgument;
    const cli = args.next() orelse return Error.MissingArgument;

    var env = try std.process.getEnvMap(allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_API_ID", "42");
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try env.put("ZMTPROTO_BOT_TOKEN", "123:offline-process-test");
    try env.put("ZMTPROTO_ALLOWED_USER_ID", "100");

    try runChecks(allocator, &env, fixture, cli);
    std.debug.print("PASS lifecycle: all bounded offline checks completed\n", .{});
}

fn runChecks(
    allocator: std.mem.Allocator,
    env: *const std.process.EnvMap,
    fixture: []const u8,
    cli: []const u8,
) !void {
    try std.fs.cwd().makePath("out/process-tests");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    var random: [8]u8 = undefined;
    std.crypto.random.bytes(&random);
    const root = try std.fmt.bufPrint(&root_buf, "out/process-tests/run-{x}", .{std.mem.readInt(u64, &random, .little)});
    try std.fs.cwd().makePath(root);
    defer std.fs.cwd().deleteTree(root) catch {};

    var state_buf: [std.fs.max_path_bytes]u8 = undefined;
    const state = try std.fmt.bufPrint(&state_buf, "{s}/state", .{root});
    try std.fs.cwd().makePath(state);
    var stop_buf: [std.fs.max_path_bytes]u8 = undefined;
    const stop = try std.fmt.bufPrint(&stop_buf, "{s}/stop", .{root});
    var cli_stop_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cli_stop = try std.fmt.bufPrint(&cli_stop_buf, "{s}/cli.stop", .{root});

    const address = try std.net.Address.parseIp4("127.0.0.1", 0);
    var listener = try address.listen(.{ .reuse_address = true });
    defer listener.deinit();
    var port_buf: [8]u8 = undefined;
    const port = try std.fmt.bufPrint(&port_buf, "{d}", .{listener.listen_address.getPort()});

    var first = try launch(allocator, &listener, fixture, state, stop, port, env);
    var first_ready: ?[]u8 = null;
    defer if (first_ready) |text| allocator.free(text);
    defer first.deinit();

    const initial = try first.capture();
    first_ready = initial;
    try requireContains(initial, "restored=false previous_pts=10 pts=11 queue=1 uncertain=false");
    try requireContains(initial, "pending_receive=true");

    // A live child holds the checkpoint lock, so the real CLI must refuse.
    try runCli(allocator, cli, state, cli_stop, env, .locked);
    std.debug.print("PASS lock refusal: real CLI reports StateInUse while a child is live\n", .{});

    // A running session exits cleanly on a stop file and closes its socket.
    try first.finish(false, stop);
    try expectStateFiles(state);
    std.debug.print("PASS stop-file: running session with pending receive exits cleanly; socket EOF and zero I/O\n", .{});

    // A pre-existing stop file exits offline and leaves the checkpoint untouched.
    const before = try hashCheckpoint(allocator, state);
    defer allocator.free(before);
    try std.fs.cwd().writeFile(.{ .sub_path = cli_stop, .data = "stop\n" });
    try runCli(allocator, cli, state, cli_stop, env, .clean);
    const after = try hashCheckpoint(allocator, state);
    defer allocator.free(after);
    try require(std.mem.eql(u8, before, after));
    std.debug.print("PASS pre-existing stop-file: loads checkpoint, releases lock, makes no connection\n", .{});

    var previous_session = try extractSession(allocator, initial);
    defer allocator.free(previous_session);
    var attempt: usize = 2;
    while (attempt <= 3) : (attempt += 1) {
        std.fs.cwd().deleteFile(stop) catch {};
        var next = try launch(allocator, &listener, fixture, state, stop, port, env);
        defer next.deinit();
        const ready = try next.capture();
        defer allocator.free(ready);
        var expected_buf: [96]u8 = undefined;
        const expected = try std.fmt.bufPrint(
            &expected_buf,
            "restored=true previous_pts={d} pts={d} queue=1 uncertain=true",
            .{ attempt + 9, attempt + 10 },
        );
        try requireContains(ready, expected);
        const session = try extractSession(allocator, ready);
        try require(!std.mem.eql(u8, session, previous_session));
        allocator.free(previous_session);
        previous_session = session;

        const via_signal = attempt == 2 and supportsSignal();
        try next.finish(via_signal, stop);
        if (via_signal) {
            std.debug.print("PASS SIGTERM: no stop-file; handler flag true, zero exit, socket EOF and zero I/O\n", .{});
        } else if (attempt == 2) {
            std.debug.print("SKIP signal: no reliable isolated process-group signal on this platform\n", .{});
        }
        std.debug.print("PASS restart {d}: OS lock reacquired, authorization/cursor/queue/uncertainty restored, fresh session\n", .{attempt - 1});
    }

    // The final child released its lock, so the real CLI can load and exit.
    try runCli(allocator, cli, state, cli_stop, env, .clean);
    std.debug.print("PASS final lock release and bounded child reaping\n", .{});
}

fn supportsSignal() bool {
    return switch (builtin.os.tag) {
        .windows, .wasi => false,
        else => true,
    };
}

const Child = struct {
    process: std.process.Child,
    thread: std.Thread,
    capture_state: *Capture,
    allocator: std.mem.Allocator,
    peer: std.net.Stream,
    joined: bool = false,

    fn capture(self: *Child) ![]u8 {
        return self.capture_state.snapshot(self.allocator);
    }

    fn finish(self: *Child, via_signal: bool, stop: []const u8) !void {
        if (via_signal) {
            try signalChild(self.process.id);
        } else {
            try std.fs.cwd().writeFile(.{ .sub_path = stop, .data = "stop\n" });
        }
        const deadline = std.time.milliTimestamp() + timeout_ms;
        while (!self.capture_state.done.load(.acquire)) {
            if (std.time.milliTimestamp() >= deadline) {
                _ = self.process.kill() catch {};
                break;
            }
            std.time.sleep(poll_ms * std.time.ns_per_ms);
        }
        self.thread.join();
        self.joined = true;
        const term = try self.process.wait();
        switch (term) {
            .Exited => |code| try require(code == 0),
            else => return Error.ChildExitCode,
        }
        const text = try self.capture();
        defer self.allocator.free(text);
        var expected_buf: [48]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buf, "CLEAN signal={} operations=0 resources=0", .{via_signal});
        try requireContains(text, expected);
        try requireContains(text, "checkpoint retained");
        var eof: [1]u8 = undefined;
        const received = self.peer.read(&eof) catch 0;
        try require(received == 0);
        self.peer.close();
    }

    fn deinit(self: *Child) void {
        _ = self.process.kill() catch {};
        _ = self.process.wait() catch {};
        if (!self.joined) self.thread.join();
        self.capture_state.buffer.deinit();
        self.allocator.destroy(self.capture_state);
    }
};

fn launch(
    allocator: std.mem.Allocator,
    listener: *std.net.Server,
    fixture: []const u8,
    state: []const u8,
    stop: []const u8,
    port: []const u8,
    env: *const std.process.EnvMap,
) !Child {
    var child = std.process.Child.init(&.{ fixture, state, stop, port }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Pipe;
    child.env_map = env;
    try child.spawn();

    const capture_state = try allocator.create(Capture);
    errdefer allocator.destroy(capture_state);
    capture_state.* = .{ .file = child.stderr.?, .buffer = std.ArrayList(u8).init(allocator) };
    const thread = try std.Thread.spawn(.{}, Capture.runLoop, .{capture_state});
    var result: Child = .{
        .process = child,
        .thread = thread,
        .capture_state = capture_state,
        .allocator = allocator,
        .peer = undefined,
    };

    const deadline = std.time.milliTimestamp() + timeout_ms;
    while (std.time.milliTimestamp() < deadline) {
        const text = try capture_state.snapshot(allocator);
        defer allocator.free(text);
        if (std.mem.indexOf(u8, text, "pending_receive=true\n") != null) {
            result.peer = (try listener.accept()).stream;
            return result;
        }
        if (capture_state.done.load(.acquire)) return Error.ChildExitedEarly;
        std.time.sleep(poll_ms * std.time.ns_per_ms);
    }
    return Error.ReadinessTimeout;
}

fn signalChild(id: std.process.Child.Id) !void {
    switch (builtin.os.tag) {
        .windows, .wasi => return Error.AssertionFailed,
        else => std.posix.kill(@intCast(id), std.posix.SIG.TERM) catch {},
    }
}

const Expect = enum { clean, locked };

fn runCli(
    allocator: std.mem.Allocator,
    cli: []const u8,
    state: []const u8,
    stop: []const u8,
    env: *const std.process.EnvMap,
    expected: Expect,
) !void {
    var child = std.process.Child.init(&.{ cli, "--echo", "--state-dir", state, "--stop-file", stop }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Pipe;
    child.env_map = env;
    try child.spawn();
    const text = try child.stderr.?.readToEndAlloc(allocator, 64 * 1024);
    defer allocator.free(text);
    const term = try child.wait();
    switch (expected) {
        .clean => {
            switch (term) {
                .Exited => |code| try require(code == 0),
                else => return Error.ChildExitCode,
            }
            try requireContains(text, "checkpoint retained");
        },
        .locked => try requireContains(text, "StateInUse"),
    }
}

fn expectStateFiles(state: []const u8) !void {
    var dir = try std.fs.cwd().openDir(state, .{ .iterate = true });
    defer dir.close();
    var iterator = dir.iterate();
    var found_bin = false;
    var found_lock = false;
    while (try iterator.next()) |entry| {
        if (std.mem.eql(u8, entry.name, "checkpoint.bin")) {
            found_bin = true;
        } else if (std.mem.eql(u8, entry.name, "checkpoint.lock")) {
            found_lock = true;
        } else {
            return Error.UnexpectedStateFiles;
        }
    }
    try require(found_bin and found_lock);
}

fn hashCheckpoint(allocator: std.mem.Allocator, state: []const u8) ![]u8 {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/checkpoint.bin", .{state});
    var file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    const data = try file.readToEndAlloc(allocator, 1024 * 1024);
    defer allocator.free(data);
    var out: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return allocator.dupe(u8, &out);
}

fn extractSession(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const marker = "session=";
    var search: usize = 0;
    while (std.mem.indexOfPos(u8, text, search, marker)) |start| {
        var end = start + marker.len;
        while (end < text.len and std.ascii.isDigit(text[end])) : (end += 1) {}
        if (end > start + marker.len) return allocator.dupe(u8, text[start + marker.len .. end]);
        search = end;
    }
    return Error.UnexpectedOutput;
}

fn require(condition: bool) !void {
    if (!condition) return Error.AssertionFailed;
}

fn requireContains(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, haystack, needle) == null) {
        std.debug.print("expected to find '{s}' in:\n{s}\n", .{ needle, haystack });
        return Error.UnexpectedOutput;
    }
}
