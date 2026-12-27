//! Own a Session and its dedicated native event loop at stable addresses.
const std = @import("std");
const mox = @import("mox_io");
const Session = @import("session.zig").Session;
const Handlers = @import("events.zig").Handlers;
const Network = @import("mox.zig").Network;

pub const Runtime = struct {
    session: Session,
    loop: mox.DefaultLoop,
    allocator: std.mem.Allocator,

    pub const Options = struct {
        handlers: Handlers = .{},
        stop: ?*const std.atomic.Value(bool) = null,
        network: Network = .{},
    };

    /// No connection is opened. Keep the allocator, I/O, stop flag and handler
    /// contexts alive until destroy succeeds. Use only on the creating thread.
    pub fn create(allocator: std.mem.Allocator, io: std.Io, options: Options) !*Runtime {
        try options.network.validate();
        const self = try allocator.create(Runtime);
        errdefer allocator.destroy(self);
        self.allocator = allocator;
        try self.loop.init(mox.mem.PageAllocator.allocator(), .{
            .operations = 64,
            .resources = 8,
            .events = 64,
            .inbox = 0,
            .file_threads = 0,
        });
        // The loop has no operations or resources before the first connection.
        errdefer self.loop.deinit() catch unreachable;
        try self.session.init(io, &self.loop, options.stop, options.handlers);
        try self.session.setNetwork(options.network);
        return self;
    }

    /// Disconnect without logging out. On failure retain the runtime and retry
    /// destruction on the owner thread after leaving any active callback.
    pub fn destroy(self: *Runtime) !void {
        if (self.loop.owner != mox.os.threadId()) return error.WrongThread;
        try self.session.close();
        try self.loop.shutdown();
        try self.loop.deinit();
        const allocator = self.allocator;
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        allocator.destroy(self);
    }
};

test "owned runtime preserves its loop and settings across close and failed destruction" {
    var stop = std.atomic.Value(bool).init(false);
    const runtime = try Runtime.create(std.testing.allocator, std.testing.io, .{
        .stop = &stop,
        .network = .{ .prefer_ipv6 = true },
    });
    defer runtime.destroy() catch @panic("runtime cleanup failed");
    const session = &runtime.session;
    try std.testing.expect(session.identity() == null);
    try std.testing.expectEqual(0, runtime.loop.stats().active_resources);
    session.client.notification_active = true;
    try std.testing.expectError(error.NotificationReentry, runtime.destroy());
    session.client.notification_active = false;
    try session.close();
    try std.testing.expect(session.client.network.prefer_ipv6);
    try std.testing.expect(session.client.stop == &stop);
    try std.testing.expect(session.client.loop == &runtime.loop);
    try std.testing.expectEqual(0, runtime.loop.stats().active_operations);
}

test "owned runtime validates network options before allocating" {
    try std.testing.expectError(error.InvalidProxyAddress, Runtime.create(
        std.testing.failing_allocator,
        std.testing.io,
        .{ .network = .{ .tunnel = .{ .kind = .socks5, .address = .loopback(0) } } },
    ));
    try std.testing.expectError(error.OutOfMemory, Runtime.create(
        std.testing.failing_allocator,
        std.testing.io,
        .{},
    ));
}
