const std = @import("std");

test {
    _ = @import("probe_ping.zig");
    _ = @import("probe_wire.zig");
}

pub const Id = struct { index: u32, generation: u64 };
pub const Handle = struct { index: u32, generation: u64 };
pub const Kind = enum { connect, send, recv };
pub const Status = enum { ok, eof, canceled, timed_out, failed };

pub const Completion = union(enum) {
    operation: struct { id: Id, kind: Kind, status: Status, bytes: usize },
    close: struct { handle: Handle, status: Status },
};

pub const Event = enum { operation, close };
pub const Error = error{ UnexpectedCompletion, OperationFailed, ByteCountMismatch, CloseFailed };

/// Tracks one accepted operation and one closing handle; caller storage remains owned until ready().
pub const Tracker = struct {
    pending: ?struct { id: Id, kind: Kind, exact_bytes: ?usize = null } = null,
    closing: ?Handle = null,
    close_seen: bool = false,

    pub fn expectOperation(self: *Tracker, id: Id, kind: Kind, exact_bytes: ?usize) void {
        std.debug.assert(self.pending == null);
        self.pending = .{ .id = id, .kind = kind, .exact_bytes = exact_bytes };
    }

    pub fn expectClose(self: *Tracker, handle: Handle) void {
        std.debug.assert(self.closing == null and !self.close_seen);
        self.closing = handle;
    }

    pub fn consume(self: *Tracker, completion: Completion) Error!Event {
        switch (completion) {
            .operation => |op| {
                const expected = self.pending orelse return error.UnexpectedCompletion;
                if (op.id.index != expected.id.index or op.id.generation != expected.id.generation or op.kind != expected.kind) return error.UnexpectedCompletion;
                self.pending = null;
                if (op.status != .ok) return error.OperationFailed;
                if (expected.exact_bytes) |n| if (op.bytes != n) return error.ByteCountMismatch;
                return .operation;
            },
            .close => |closed| {
                const expected = self.closing orelse return error.UnexpectedCompletion;
                if (closed.handle.index != expected.index or closed.handle.generation != expected.generation or self.close_seen) return error.UnexpectedCompletion;
                if (closed.status != .ok) return error.CloseFailed;
                self.close_seen = true;
                return .close;
            },
        }
    }

    pub fn ready(self: *const Tracker) bool {
        return self.pending == null and self.close_seen;
    }
};

test "probe lifecycle keeps receive buffers until canceled operation and close retire" {
    var tracker: Tracker = .{};
    tracker.expectOperation(.{ .index = 1, .generation = 2 }, .recv, null);
    tracker.expectClose(.{ .index = 4, .generation = 9 });
    try std.testing.expect(!tracker.ready());
    try std.testing.expectError(error.OperationFailed, tracker.consume(.{ .operation = .{
        .id = .{ .index = 1, .generation = 2 },
        .kind = .recv,
        .status = .canceled,
        .bytes = 3,
    } }));
    try std.testing.expect(!tracker.ready());
    try std.testing.expectEqual(Event.close, try tracker.consume(.{ .close = .{
        .handle = .{ .index = 4, .generation = 9 },
        .status = .ok,
    } }));
    try std.testing.expect(tracker.ready());
}

test "probe lifecycle validates send completion length, identity, and late close generation" {
    var tracker: Tracker = .{};
    tracker.expectOperation(.{ .index = 5, .generation = 11 }, .send, 17);
    tracker.expectClose(.{ .index = 3, .generation = 7 });
    try std.testing.expectError(error.UnexpectedCompletion, tracker.consume(.{ .close = .{
        .handle = .{ .index = 3, .generation = 8 },
        .status = .ok,
    } }));
    try std.testing.expectError(error.ByteCountMismatch, tracker.consume(.{ .operation = .{
        .id = .{ .index = 5, .generation = 11 },
        .kind = .send,
        .status = .ok,
        .bytes = 16,
    } }));
    try std.testing.expect(!tracker.ready());
    try std.testing.expectEqual(Event.close, try tracker.consume(.{ .close = .{
        .handle = .{ .index = 3, .generation = 7 },
        .status = .ok,
    } }));
    try std.testing.expect(tracker.ready());
}

test "probe lifecycle does not release after cleanup failure without terminal close" {
    var tracker: Tracker = .{};
    tracker.expectOperation(.{ .index = 0, .generation = 1 }, .send, 4);
    tracker.expectClose(.{ .index = 2, .generation = 3 });
    try std.testing.expectError(error.OperationFailed, tracker.consume(.{ .operation = .{
        .id = .{ .index = 0, .generation = 1 },
        .kind = .send,
        .status = .timed_out,
        .bytes = 2,
    } }));
    try std.testing.expect(!tracker.ready());
    try std.testing.expectError(error.CloseFailed, tracker.consume(.{ .close = .{
        .handle = .{ .index = 2, .generation = 3 },
        .status = .failed,
    } }));
    try std.testing.expect(!tracker.ready());
}
