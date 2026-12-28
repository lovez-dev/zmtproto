//! Bounded offline lifecycle checks driven entirely in Zig.
//!
//! Launches the test-only `bot-process-fixture` and the real `bot-echo` CLI as
//! owned child processes against a loopback listener, then asserts: startup lock
//! refusal, stop files, real POSIX/Windows console signals, sequential state
//! restarts, socket EOF, zero residual I/O, final
//! lock release and bounded child reaping. Only owned children and loopback
//! sockets are touched; no production endpoint, credential file or application
//! state is read.

const std = @import("std");
const builtin = @import("builtin");
const cursors = @import("zmtproto_mox").cursor_store;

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

/// Redirected stderr is drained concurrently and retained up to a fixed limit.
/// Child cleanup joins or cancels the task before closing its captured pipe.
const Capture = struct {
    file: std.Io.File,
    io: std.Io,
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex = .init,
    buffer: std.ArrayList(u8) = .empty,
    done: std.atomic.Value(bool) = .init(false),

    fn runLoop(self: *Capture) anyerror!void {
        defer self.done.store(true, .release);
        var chunk: [4096]u8 = undefined;
        var truncated = false;
        while (true) {
            const n = self.file.readStreaming(self.io, &.{&chunk}) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            if (n == 0) break;
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            const retained = @min(n, 64 * 1024 - self.buffer.items.len);
            try self.buffer.appendSlice(self.allocator, chunk[0..retained]);
            truncated = truncated or retained != n;
        }
        if (truncated) return error.StreamTooLong;
    }

    fn snapshot(self: *Capture, allocator: std.mem.Allocator) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        return allocator.dupe(u8, self.buffer.items);
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const fixture = args.next() orelse return Error.MissingArgument;
    const cli = args.next() orelse return Error.MissingArgument;

    var env = try init.environ_map.clone(allocator);
    defer env.deinit();
    try env.put("ZMTPROTO_API_ID", "42");
    try env.put("ZMTPROTO_API_HASH", "abcdef0123456789abcdef0123456789");
    try env.put("ZMTPROTO_BOT_TOKEN", "123:offline-process-test");
    try env.put("ZMTPROTO_ALLOWED_USER_ID", "100");

    try runChecks(allocator, init.io, &env, fixture, cli);
    std.debug.print("PASS lifecycle: all bounded offline checks completed\n", .{});
}

fn runChecks(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    fixture: []const u8,
    cli: []const u8,
) !void {
    try std.Io.Dir.cwd().createDirPath(io, "out/process-tests");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    var random: [8]u8 = undefined;
    try io.randomSecure(&random);
    const root = try std.fmt.bufPrint(
        &root_buf,
        "out/process-tests/run-{x}",
        .{std.mem.readInt(u64, &random, .little)},
    );
    try std.Io.Dir.cwd().createDirPath(io, root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch |err| {
        std.debug.panic("test directory cleanup failed: {s}", .{@errorName(err)});
    };

    var state_buf: [std.fs.max_path_bytes]u8 = undefined;
    const state = try std.fmt.bufPrint(&state_buf, "{s}/state", .{root});
    try std.Io.Dir.cwd().createDirPath(io, state);
    var stop_buf: [std.fs.max_path_bytes]u8 = undefined;
    const stop = try std.fmt.bufPrint(&stop_buf, "{s}/stop", .{root});
    var cli_stop_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cli_stop = try std.fmt.bufPrint(&cli_stop_buf, "{s}/cli.stop", .{root});

    const address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var port_buf: [8]u8 = undefined;
    const port = try std.fmt.bufPrint(&port_buf, "{d}", .{listener.socket.address.getPort()});

    var first = try launch(allocator, io, &listener, fixture, state, stop, port, env, .stop_file);
    var first_ready: ?[]u8 = null;
    defer if (first_ready) |text| allocator.free(text);
    defer first.deinit();

    const initial = try first.capture();
    first_ready = initial;
    try requireContains(initial, "restored=false previous_pts=10 pts=11 queue=1 uncertain=false");
    try requireContains(initial, "pending_receive=true");

    const dir = try std.Io.Dir.cwd().openDir(io, state, .{});
    defer dir.close(io);
    const store: cursors.Store = .{ .io = io, .dir = dir };
    if (store.lockWriter()) |unexpected| {
        unexpected.close(io);
        return Error.AssertionFailed;
    } else |err| if (err != error.CursorInUse) return err;
    std.debug.print("PASS cursor lock refusal across processes\n", .{});

    // A live child holds the checkpoint lock, so the real CLI must refuse.
    try runCli(allocator, io, cli, state, cli_stop, env, .locked);
    std.debug.print("PASS lock refusal: real CLI reports StateInUse while a child is live\n", .{});

    // A running session exits cleanly on a stop file and closes its socket.
    try first.finish(.stop_file, stop);
    (try store.lockWriter()).close(io);
    try expectStateFiles(io, state);
    std.debug.print("PASS stop-file: running session with pending receive exits cleanly; socket EOF and zero I/O\n", .{});

    // A pre-existing stop file exits offline and leaves the checkpoint untouched.
    const before = try hashCheckpoint(allocator, io, state);
    defer allocator.free(before);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = cli_stop, .data = "stop\n" });
    try runCli(allocator, io, cli, state, cli_stop, env, .clean);
    const after = try hashCheckpoint(allocator, io, state);
    defer allocator.free(after);
    try require(std.mem.eql(u8, before, after));
    std.debug.print("PASS pre-existing stop-file: loads checkpoint, releases lock, makes no connection\n", .{});

    var previous_session = try extractSession(allocator, initial);
    defer allocator.free(previous_session);
    var attempt: usize = 2;
    const last_attempt: usize = if (builtin.os.tag == .windows) 4 else 3;
    while (attempt <= last_attempt) : (attempt += 1) {
        std.Io.Dir.cwd().deleteFile(io, stop) catch {};
        const shutdown = Shutdown.forAttempt(attempt);
        var next = try launch(allocator, io, &listener, fixture, state, stop, port, env, shutdown);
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

        try next.finish(shutdown, stop);
        try expectStateFiles(io, state);
        if (shutdown != .stop_file) {
            std.debug.print(
                "PASS signal {s}: no stop-file; handler flag true, zero exit, socket EOF and zero I/O\n",
                .{shutdown.label()},
            );
        } else if (attempt == 2) {
            std.debug.print("SKIP signal: unsupported on WASI\n", .{});
        }
        std.debug.print("PASS restart {d}: OS lock reacquired, authorization/cursor/queue/uncertainty restored, fresh session\n", .{attempt - 1});
    }

    if (builtin.os.tag == .windows) {
        // Exercise the failure cleanup while the isolated child waits for a
        // signal command with a receive still pending. Only its handle is killed.
        try std.Io.Dir.cwd().deleteFile(io, stop);
        var abandoned = try launch(
            allocator,
            io,
            &listener,
            fixture,
            state,
            stop,
            port,
            env,
            .ctrl_break,
        );
        defer abandoned.deinit();
        const deadline = newDeadline(io);
        terminate(&abandoned.process, io);
        while (!abandoned.capture_state.done.load(.acquire)) {
            if (expired(io, deadline)) return error.ChildTimeout;
            try io.sleep(.fromMilliseconds(poll_ms), .awake);
        }
        try abandoned.task.await(io);
        try require(abandoned.process.id == null);
        try abandoned.expectClosed(deadline, true);
        try expectMissingStop(io, stop);
        std.debug.print("PASS forced cleanup: isolated pending child killed/reaped; socket closed\n", .{});
    }

    // The final child released its lock, so the real CLI can load and exit.
    (try store.lockWriter()).close(io);
    std.debug.print("PASS cursor lock release after child exit\n", .{});
    try runCli(allocator, io, cli, state, cli_stop, env, .clean);
    std.debug.print("PASS final lock release and bounded child reaping\n", .{});
}

const Shutdown = enum {
    stop_file,
    sigterm,
    ctrl_break,
    ctrl_c,

    fn forAttempt(attempt: usize) Shutdown {
        return switch (builtin.os.tag) {
            .windows => switch (attempt) {
                2 => .ctrl_break,
                3 => .ctrl_c,
                else => .stop_file,
            },
            .wasi => .stop_file,
            else => if (attempt == 2) .sigterm else .stop_file,
        };
    }

    fn label(self: Shutdown) []const u8 {
        return switch (self) {
            .stop_file => "stop-file",
            .sigterm => "SIGTERM",
            .ctrl_break => "CTRL_BREAK",
            .ctrl_c => "CTRL_C",
        };
    }
};

const Child = struct {
    process: std.process.Child,
    task: std.Io.Future(anyerror!void),
    capture_state: *Capture,
    allocator: std.mem.Allocator,
    io: std.Io,
    peer: ?std.Io.net.Stream = null,

    fn start(
        allocator: std.mem.Allocator,
        io: std.Io,
        argv: []const []const u8,
        env: *const std.process.Environ.Map,
    ) !Child {
        const signal_console = builtin.os.tag == .windows and
            std.mem.eql(u8, argv[argv.len - 1], "--windows-signal");
        var process = try std.process.spawn(io, .{
            .argv = argv,
            .stdin = if (signal_console) .pipe else .ignore,
            .stdout = .ignore,
            .stderr = .pipe,
            .environ_map = env,
            .create_no_window = signal_console,
        });
        errdefer terminate(&process, io);
        const capture_state = try allocator.create(Capture);
        errdefer allocator.destroy(capture_state);
        capture_state.* = .{
            .file = process.stderr.?,
            .io = io,
            .allocator = allocator,
        };
        const task = try io.concurrent(Capture.runLoop, .{capture_state});
        // wait/kill close Child pipes; transfer stderr to the capture owner.
        process.stderr = null;
        return .{
            .process = process,
            .task = task,
            .capture_state = capture_state,
            .allocator = allocator,
            .io = io,
        };
    }

    fn capture(self: *Child) ![]u8 {
        return self.capture_state.snapshot(self.allocator);
    }

    fn wait(self: *Child, deadline: std.Io.Timestamp) !std.process.Child.Term {
        var term: ?std.process.Child.Term = null;
        while (true) {
            if (term == null) term = try self.tryWait();
            if (term != null and self.capture_state.done.load(.acquire)) break;
            if (expired(self.io, deadline)) return error.ChildTimeout;
            try self.io.sleep(.fromMilliseconds(poll_ms), .awake);
        }
        try self.task.await(self.io);
        return term.?;
    }

    /// Poll only this owned child. POSIX waitpid reaps it, so clear its id to
    /// prevent Child.kill or Child.wait from reaping the same process twice.
    fn tryWait(self: *Child) !?std.process.Child.Term {
        const id = self.process.id orelse return Error.ChildExitedEarly;
        switch (builtin.os.tag) {
            .windows => {
                const windows = std.os.windows;
                const zero: windows.LARGE_INTEGER = 0;
                switch (windows.ntdll.NtWaitForSingleObject(id, .FALSE, &zero)) {
                    .WAIT_0 => return try self.process.wait(self.io),
                    .TIMEOUT => return null,
                    else => |status| return windows.unexpectedStatus(status),
                }
            },
            .wasi => return error.OperationUnsupported,
            else => {
                const posix = std.posix;
                var status: if (builtin.link_libc) c_int else i32 = undefined;
                const result = posix.system.waitpid(id, &status, posix.W.NOHANG);
                switch (posix.errno(result)) {
                    .SUCCESS => {
                        if (result == 0) return null;
                        self.process.id = null;
                        const bits: u32 = @bitCast(status);
                        if (posix.W.IFEXITED(bits)) return .{ .exited = posix.W.EXITSTATUS(bits) };
                        if (posix.W.IFSIGNALED(bits)) return .{ .signal = posix.W.TERMSIG(bits) };
                        return .{ .unknown = bits };
                    },
                    .INTR => return null,
                    else => |err| return posix.unexpectedErrno(err),
                }
            },
        }
    }

    fn finish(self: *Child, shutdown: Shutdown, stop: []const u8) !void {
        const deadline = newDeadline(self.io);
        const via_signal = shutdown != .stop_file;
        if (via_signal) try expectMissingStop(self.io, stop);
        switch (shutdown) {
            .stop_file => try std.Io.Dir.cwd().writeFile(self.io, .{
                .sub_path = stop,
                .data = "stop\n",
            }),
            .sigterm => try signalChild(self.process.id.?),
            .ctrl_break, .ctrl_c => {
                // This pipe belongs only to the isolated fixture we spawned.
                // The fixture generates the OS event; IPC never sets its stop flag.
                try self.process.stdin.?.writeStreamingAll(
                    self.io,
                    if (shutdown == .ctrl_break) "B" else "C",
                );
                self.process.stdin.?.close(self.io);
                self.process.stdin = null;
            },
        }
        const term = try self.wait(deadline);
        const text = try self.capture();
        defer self.allocator.free(text);
        if (!term.success()) {
            std.debug.print("child {s}: {f}\n{s}\n", .{ shutdown.label(), term, text });
            return Error.ChildExitCode;
        }
        if (via_signal) try expectMissingStop(self.io, stop);
        if (shutdown == .ctrl_break or shutdown == .ctrl_c) {
            try requireContains(text, "CONSOLE isolated=true members=1\n");
            var generated_buf: [80]u8 = undefined;
            const generated = try std.fmt.bufPrint(
                &generated_buf,
                "SIGNAL generated={s} isolated=true members=1\n",
                .{shutdown.label()},
            );
            try requireContains(text, generated);
        }
        var expected_buf: [48]u8 = undefined;
        const expected = try std.fmt.bufPrint(
            &expected_buf,
            "CLEAN signal={} operations=0 resources=0",
            .{via_signal},
        );
        try requireContains(text, expected);
        try requireContains(text, "checkpoint retained");
        try self.expectClosed(deadline, false);
    }

    fn expectClosed(self: *Child, deadline: std.Io.Timestamp, allow_reset: bool) !void {
        var eof: [1]u8 = undefined;
        var buffers = [_][]u8{&eof};
        // Threaded on Windows cannot batch net_read with a timeout. Race a
        // cancelable stream read against the same deadline instead.
        const Result = union(enum) {
            read: std.Io.net.Stream.Reader.Error!usize,
            timeout: std.Io.Cancelable!void,
        };
        var results: [2]Result = undefined;
        var select: std.Io.Select(Result) = .init(self.io, &results);
        defer while (select.cancel()) |_| {};
        try select.concurrent(.read, std.Io.net.Stream.read, .{ &self.peer.?, self.io, &buffers });
        try select.concurrent(.timeout, std.Io.Timeout.sleep, .{
            .{ .deadline = deadline.withClock(.awake) }, self.io,
        });
        const received = switch (try select.await()) {
            .read => |result| result catch |err| blk: {
                // Force termination may reset TCP; graceful signal shutdown
                // must still return a real EOF.
                if (allow_reset and err == error.ConnectionResetByPeer) break :blk 0;
                return err;
            },
            .timeout => |result| {
                try result;
                return error.ChildTimeout;
            },
        };
        try require(received == 0);
        self.peer.?.close(self.io);
        self.peer = null;
    }

    fn deinit(self: *Child) void {
        terminate(&self.process, self.io);
        self.task.cancel(self.io) catch {};
        self.capture_state.file.close(self.io);
        if (self.peer) |peer| peer.close(self.io);
        self.capture_state.buffer.deinit(self.allocator);
        self.allocator.destroy(self.capture_state);
    }
};

fn newDeadline(io: std.Io) std.Io.Timestamp {
    return std.Io.Clock.awake.now(io).addDuration(.fromMilliseconds(timeout_ms));
}

fn expired(io: std.Io, deadline: std.Io.Timestamp) bool {
    return std.Io.Clock.awake.now(io).compare(.gte, deadline);
}

fn terminate(child: *std.process.Child, io: std.Io) void {
    if (child.id) |id| {
        // Child.kill sends SIGTERM on POSIX; force termination before reaping
        // so a fixture ignoring its normal shutdown signal cannot hang cleanup.
        switch (builtin.os.tag) {
            .windows => {
                const windows = std.os.windows;
                const status = windows.ntdll.NtTerminateProcess(id, .SUCCESS);
                // Never enter Child.kill's unbounded Windows termination wait.
                const limit: windows.LARGE_INTEGER = -5 * 10_000_000;
                const waited = windows.ntdll.NtWaitForSingleObject(id, .FALSE, &limit);
                if (waited != windows.NTSTATUS.WAIT_0) {
                    std.debug.panic("owned child cleanup failed: terminate={t} wait={t}", .{
                        status, waited,
                    });
                }
                _ = child.wait(io) catch @panic("owned child reap failed");
                return;
            },
            .wasi => {},
            else => std.posix.kill(id, .KILL) catch {},
        }
        child.kill(io);
    }
}

fn launch(
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: *std.Io.net.Server,
    fixture: []const u8,
    state: []const u8,
    stop: []const u8,
    port: []const u8,
    env: *const std.process.Environ.Map,
    shutdown: Shutdown,
) !Child {
    const signal_console = shutdown == .ctrl_break or shutdown == .ctrl_c;
    const argv = [_][]const u8{ fixture, state, stop, port, "--windows-signal" };
    var result = try Child.start(allocator, io, argv[0..if (signal_console) 5 else 4], env);
    errdefer result.deinit();
    const deadline = newDeadline(io);
    while (!expired(io, deadline)) {
        const text = try result.capture();
        defer allocator.free(text);
        if (std.mem.indexOf(u8, text, "pending_receive=true\n") != null) {
            result.peer = try acceptBounded(io, listener, deadline);
            return result;
        }
        if (result.capture_state.done.load(.acquire)) {
            try result.task.await(io);
            std.debug.print("fixture exited before readiness:\n{s}\n", .{text});
            return Error.ChildExitedEarly;
        }
        try io.sleep(.fromMilliseconds(poll_ms), .awake);
    }
    return Error.ReadinessTimeout;
}

fn acceptBounded(
    io: std.Io,
    listener: *std.Io.net.Server,
    deadline: std.Io.Timestamp,
) !std.Io.net.Stream {
    const Result = union(enum) {
        accepted: std.Io.net.Server.AcceptError!std.Io.net.Stream,
        timeout: std.Io.Cancelable!void,
    };
    var buffer: [2]Result = undefined;
    var select: std.Io.Select(Result) = .init(io, &buffer);
    defer while (select.cancel()) |result| {
        switch (result) {
            .accepted => |accepted| if (accepted) |stream| stream.close(io) else |_| {},
            .timeout => {},
        }
    };
    try select.concurrent(.accepted, std.Io.net.Server.accept, .{ listener, io });
    try select.concurrent(.timeout, std.Io.Timeout.sleep, .{
        .{ .deadline = deadline.withClock(.awake) }, io,
    });
    return switch (try select.await()) {
        .accepted => |accepted| accepted,
        .timeout => |timeout| {
            try timeout;
            return Error.ReadinessTimeout;
        },
    };
}

fn signalChild(id: std.process.Child.Id) !void {
    switch (builtin.os.tag) {
        .windows, .wasi => return Error.AssertionFailed,
        else => try std.posix.kill(id, .TERM),
    }
}

fn expectMissingStop(io: std.Io, path: []const u8) !void {
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    file.close(io);
    return Error.AssertionFailed;
}

const Expect = enum { clean, locked };

fn runCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    cli: []const u8,
    state: []const u8,
    stop: []const u8,
    env: *const std.process.Environ.Map,
    expected: Expect,
) !void {
    var child = try Child.start(allocator, io, &.{
        cli, "--echo", "--state-dir", state, "--stop-file", stop,
    }, env);
    defer child.deinit();
    const term = try child.wait(newDeadline(io));
    const text = try child.capture();
    defer allocator.free(text);
    switch (expected) {
        .clean => {
            switch (term) {
                .exited => |code| try require(code == 0),
                else => return Error.ChildExitCode,
            }
            try requireContains(text, "checkpoint retained");
        },
        .locked => try requireContains(text, "StateInUse"),
    }
}

fn expectStateFiles(io: std.Io, state: []const u8) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, state, .{ .iterate = true });
    defer dir.close(io);
    var iterator = dir.iterate();
    var found_bin = false;
    var found_lock = false;
    var found_cursor_lock = false;
    while (try iterator.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, "checkpoint.bin")) {
            found_bin = true;
        } else if (std.mem.eql(u8, entry.name, "checkpoint.lock")) {
            found_lock = true;
        } else if (std.mem.eql(u8, entry.name, cursors.lock_filename)) {
            found_cursor_lock = true;
        } else {
            return Error.UnexpectedStateFiles;
        }
    }
    try require(found_bin and found_lock and found_cursor_lock);
}

fn hashCheckpoint(allocator: std.mem.Allocator, io: std.Io, state: []const u8) ![]u8 {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/checkpoint.bin", .{state});
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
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
