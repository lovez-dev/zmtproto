const std = @import("std");
const builtin = @import("builtin");

extern "kernel32" fn SetConsoleCtrlHandler(
    handler: ?*const fn (u32) callconv(.winapi) i32,
    add: i32,
) callconv(.winapi) i32;

// Handlers only set an atomic flag. Socket cancellation and cleanup occur on
// the event-loop thread after its next short poll.
pub var requested = std.atomic.Value(bool).init(false);

pub const Guard = if (builtin.os.tag == .windows) struct {
    pub fn init() !@This() {
        requested.store(false, .release);
        if (SetConsoleCtrlHandler(onConsole, 1) == 0) {
            return std.os.windows.unexpectedError(std.os.windows.GetLastError());
        }
        return .{};
    }
    pub fn deinit(_: *@This()) void {
        _ = SetConsoleCtrlHandler(onConsole, 0);
    }
} else struct {
    previous_int: std.posix.Sigaction,
    previous_term: std.posix.Sigaction,
    pub fn init() !@This() {
        requested.store(false, .release);
        const action: std.posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
        var guard: @This() = undefined;
        std.posix.sigaction(std.posix.SIG.INT, &action, &guard.previous_int);
        std.posix.sigaction(std.posix.SIG.TERM, &action, &guard.previous_term);
        return guard;
    }
    pub fn deinit(self: *@This()) void {
        std.posix.sigaction(std.posix.SIG.INT, &self.previous_int, null);
        std.posix.sigaction(std.posix.SIG.TERM, &self.previous_term, null);
    }
};

fn onSignal(_: std.posix.SIG) callconv(.c) void {
    requested.store(true, .release);
}

fn onConsole(event: u32) callconv(.winapi) i32 {
    if (event != 0 and event != 1) return 0;
    requested.store(true, .release);
    return 1;
}
