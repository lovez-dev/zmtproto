const std = @import("std");
const mox = @import("mox_io");

fn next(loop: anytype) !mox.types.Completion {
    var output: [1]mox.types.Completion = undefined;
    const deadline = loop.now() + 5_000_000_000;
    while (loop.now() < deadline) {
        if (try loop.poll(&output, .{ .until = deadline }) == 1) {
            return output[0];
        }
    }
    return error.TestTimeout;
}

fn cleanup(loop: anytype) void {
    loop.shutdown() catch @panic("shutdown failed");
    const deadline = loop.now() + 5_000_000_000;
    var output: [8]mox.types.Completion = undefined;
    while (true) {
        loop.deinit() catch |err| {
            if (err != error.Busy or loop.now() >= deadline) {
                @panic("loop did not retire");
            }
            _ = loop.poll(&output, .{ .until = deadline }) catch @panic("poll failed");
            continue;
        };
        return;
    }
}

fn network(comptime Backend: type) !void {
    var loop: mox.Loop(Backend) = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 16,
        .resources = 8,
        .events = 8,
        .inbox = 8,
        .file_threads = 0,
    });
    defer cleanup(&loop);

    const listener = try loop.listen(mox.types.Address.loopback(0), 8);
    const outgoing = try loop.openTcp(.ipv4);
    _ = try loop.accept(listener, .{});
    _ = try loop.connect(outgoing, try loop.localAddress(listener), .{});
    var incoming: ?mox.types.Handle = null;
    for (0..2) |_| {
        const completion = try next(&loop);
        try std.testing.expectEqual(mox.types.Status.ok, completion.status);
        if (completion.kind == .accept) {
            incoming = completion.accepted;
        } else {
            try std.testing.expectEqual(mox.types.Kind.connect, completion.kind);
        }
    }
    const accepted = incoming orelse return error.NoAcceptedSocket;
    var output: [5]u8 = undefined;
    const socket: mox.net.Tcp(@TypeOf(loop)) = .{ .loop = &loop, .handle = outgoing };
    _ = try loop.recvExact(accepted, &output, .{});
    _ = try socket.sendAll("hello", .{});
    for (0..2) |_| {
        const completion = try next(&loop);
        try std.testing.expectEqual(mox.types.Status.ok, completion.status);
        try std.testing.expectEqual(@as(usize, 5), completion.bytes);
    }
    try std.testing.expectEqualSlices(u8, "hello", &output);

    const pending = try loop.recv(accepted, &output, .{});
    var empty: [1]mox.types.Completion = undefined;
    try std.testing.expectEqual(@as(usize, 0), try loop.poll(&empty, .none));
    _ = try loop.cancel(pending);
    const canceled = try next(&loop);
    try std.testing.expectEqual(mox.types.Status.canceled, canceled.status);
    try std.testing.expectEqual(pending, canceled.id.?);

    _ = try loop.recv(accepted, &output, .{ .deadline = loop.now() });
    try std.testing.expectEqual(mox.types.Status.timed_out, (try next(&loop)).status);

    _ = try loop.recv(accepted, &output, .{});
    try loop.close(accepted, .cancel, 42);
    const retired = try next(&loop);
    try std.testing.expectEqual(mox.types.Status.canceled, retired.status);
    const closed = try next(&loop);
    try std.testing.expectEqual(mox.types.Kind.close, closed.kind);
    try std.testing.expectEqual(mox.types.Status.ok, closed.status);
    try std.testing.expectEqual(@as(usize, 42), closed.tag);
}

test "native TCP transfer, cancellation, deadlines and close retirement" {
    try network(mox.DefaultBackend);
}

test "io_uring TCP lifecycle" {
    if (@import("builtin").os.tag != .linux) {
        return error.SkipZigTest;
    }
    if (!try mox.backends.Uring.probe()) {
        return error.SkipZigTest;
    }
    try network(mox.backends.Uring);
}
