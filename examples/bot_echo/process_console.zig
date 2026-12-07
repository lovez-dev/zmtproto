//! Test-only Windows console owner. No target PID is accepted from a caller.
const std = @import("std");

extern "kernel32" fn FreeConsole() callconv(.winapi) i32;
extern "kernel32" fn AllocConsole() callconv(.winapi) i32;
extern "kernel32" fn GetConsoleProcessList([*]u32, u32) callconv(.winapi) u32;
extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
extern "kernel32" fn GenerateConsoleCtrlEvent(u32, u32) callconv(.winapi) i32;
extern "kernel32" fn SetConsoleCtrlHandler(
    ?*const fn (u32) callconv(.winapi) i32,
    i32,
) callconv(.winapi) i32;

pub fn init() !void {
    // This child alone changes its console. The test runner and host never do.
    _ = FreeConsole();
    if (AllocConsole() == 0) return failed("AllocConsole");
    errdefer deinit();
    try requireExclusive();
    // Clear any inherited CTRL_C ignore setting before Guard is registered.
    if (SetConsoleCtrlHandler(null, 0) == 0) return failed("SetConsoleCtrlHandler");
    std.debug.print("CONSOLE isolated=true members=1\n", .{});
}

pub fn deinit() void {
    _ = FreeConsole();
}

fn requireExclusive() !void {
    var members: [2]u32 = undefined;
    const count = GetConsoleProcessList(&members, members.len);
    if (count == 0) return failed("GetConsoleProcessList");
    if (count != 1 or members[0] != GetCurrentProcessId()) {
        return error.ConsoleNotExclusive;
    }
}

/// A single byte requests a real OS event after pending-receive readiness.
/// IPC never mutates stop.requested; only the installed native handler does.
pub fn deliver(io: std.Io) !void {
    var command: [1]u8 = undefined;
    const Result = union(enum) {
        read: std.Io.File.ReadStreamingError!usize,
        timeout: std.Io.Cancelable!void,
    };
    var results: [2]Result = undefined;
    var select: std.Io.Select(Result) = .init(io, &results);
    defer while (select.cancel()) |_| {};
    try select.concurrent(.read, std.Io.File.readStreaming, .{
        std.Io.File.stdin(), io, &.{&command},
    });
    try select.concurrent(.timeout, std.Io.Timeout.sleep, .{
        .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } }, io,
    });
    const received = switch (try select.await()) {
        .read => |result| try result,
        .timeout => |result| {
            try result;
            return error.SignalCommandTimeout;
        },
    };
    if (received != 1) return error.SignalCommandMissing;
    const event: u32 = switch (command[0]) {
        'B' => 1, // CTRL_BREAK_EVENT
        'C' => 0, // CTRL_C_EVENT
        else => return error.InvalidSignalCommand,
    };

    // Broadcast is safe only inside the newly allocated, exclusive console.
    // No AttachConsole, parent console, or caller-supplied process ID is used.
    try requireExclusive();
    if (GenerateConsoleCtrlEvent(event, 0) == 0) return failed("GenerateConsoleCtrlEvent");
    std.debug.print("SIGNAL generated={s} isolated=true members=1\n", .{
        if (event == 1) "CTRL_BREAK" else "CTRL_C",
    });
}

fn failed(api: []const u8) error{WindowsConsoleUnavailable} {
    const code = std.os.windows.GetLastError();
    std.debug.print("Windows console limitation: {s} failed: {t} ({d})\n", .{
        api, code, @backingInt(code),
    });
    return error.WindowsConsoleUnavailable;
}
