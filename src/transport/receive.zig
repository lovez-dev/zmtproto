//! Bounded frame accumulation for raw TCP receives; no allocation or socket state.

const std = @import("std");
const abridged = @import("abridged.zig");
const intermediate = @import("intermediate.zig");

pub const Kind = enum { abridged, intermediate };
pub const Error = abridged.Error || intermediate.Error || error{ BufferTooSmall, BufferFull, InvalidCommit, TruncatedFrame, OverlappingBuffers };
pub const Event = union(enum) { payload: []const u8, transport_error: i32 };

/// The caller supplies storage and consumes events before writable/feed can move
/// bytes. Drain next until null, then receive into writable and commit the actual
/// byte count. No transport selector is expected in incoming server frames.
pub const Stream = struct {
    kind: Kind,
    storage: []u8,
    max_frame_bytes: usize,
    start: usize = 0,
    end: usize = 0,
    offered: ?usize = null,

    pub fn init(kind: Kind, storage: []u8, max_frame_bytes: usize) Error!Stream {
        if (max_frame_bytes == 0 or max_frame_bytes % 4 != 0) return error.InvalidLength;
        if (storage.len < 4 or max_frame_bytes > storage.len - 4) return error.BufferTooSmall;
        return .{ .kind = kind, .storage = storage, .max_frame_bytes = max_frame_bytes };
    }

    pub fn writable(self: *Stream) Error![]u8 {
        if (self.offered != null) return error.InvalidCommit;
        const buffered = self.end - self.start;
        if (self.start != 0) std.mem.copyForwards(u8, self.storage[0..buffered], self.storage[self.start..self.end]);
        self.start = 0;
        self.end = buffered;
        if (self.end == self.storage.len) return error.BufferFull;
        self.offered = self.storage.len - self.end;
        return self.storage[self.end..];
    }

    /// A pending writable view must be committed, including commit(0) on a
    /// receive that delivered no bytes, before the stream can be used again.
    pub fn commit(self: *Stream, count: usize) Error!void {
        const capacity = self.offered orelse return error.InvalidCommit;
        if (count > capacity) return error.InvalidCommit;
        self.end += count;
        self.offered = null;
    }

    /// Copies as much input as fits; return value is the consumed input length.
    /// On a short feed, drain complete frames before feeding the remaining bytes.
    pub fn feed(self: *Stream, input: []const u8) Error!usize {
        if (input.len == 0) return 0;
        const a = @intFromPtr(input.ptr);
        const b = @intFromPtr(self.storage.ptr);
        if (a < b + self.storage.len and b < a + input.len) return error.OverlappingBuffers;
        const output = try self.writable();
        const count = @min(input.len, output.len);
        @memcpy(output[0..count], input[0..count]);
        try self.commit(count);
        return count;
    }

    pub fn next(self: *Stream) Error!?Event {
        if (self.offered != null) return error.InvalidCommit;
        const input = self.storage[self.start..self.end];
        // The existing parsers return distinct union types with identical fields.
        switch (self.kind) {
            inline else => |kind| {
                const codec = if (kind == .abridged) abridged else intermediate;
                return switch (try codec.parseFrame(input, self.max_frame_bytes)) {
                    .need_more => null,
                    .frame => |frame| blk: {
                        self.start += frame.consumed;
                        break :blk .{ .payload = frame.payload };
                    },
                    .transport_error => |failure| blk: {
                        self.start += failure.consumed;
                        break :blk .{ .transport_error = failure.code };
                    },
                };
            },
        }
    }

    /// At EOF, all complete events must have been drained. Remaining bytes are
    /// an incomplete frame; the caller decides how to report the closed socket.
    pub fn finish(self: *const Stream) Error!void {
        if (self.offered != null) return error.InvalidCommit;
        if (self.start != self.end) return error.TruncatedFrame;
    }
};

test "stream accumulates fragmented and coalesced frames for both transports" {
    for ([_]Kind{ .abridged, .intermediate }) |kind| {
        var storage: [20]u8 = undefined;
        var stream = try Stream.init(kind, &storage, 16);
        var frame_storage: [12]u8 = undefined;
        const frame = switch (kind) {
            .abridged => try abridged.encodeFrame(&.{ 1, 2, 3, 4 }, &frame_storage, 16),
            .intermediate => try intermediate.encodeFrame(&.{ 1, 2, 3, 4 }, &frame_storage, 16),
        };
        for (frame, 0..) |byte, index| {
            try std.testing.expectEqual(@as(usize, 1), try stream.feed(&.{byte}));
            const event = try stream.next();
            if (index + 1 == frame.len) try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, event.?.payload) else try std.testing.expect(event == null);
        }
        var combined: [24]u8 = undefined;
        @memcpy(combined[0..frame.len], frame);
        @memcpy(combined[frame.len..][0..frame.len], frame);
        try std.testing.expectEqual(frame.len * 2, try stream.feed(combined[0 .. frame.len * 2]));
        try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, (try stream.next()).?.payload);
        try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, (try stream.next()).?.payload);
        try std.testing.expect((try stream.next()) == null);
        try stream.finish();
    }
}

test "stream preserves partial frames across compaction and validates receive commits" {
    var storage: [12]u8 = undefined;
    var stream = try Stream.init(.intermediate, &storage, 8);
    const frame = [_]u8{ 4, 0, 0, 0, 1, 2, 3, 4 };
    var pair: [16]u8 = undefined;
    @memcpy(pair[0..8], &frame);
    @memcpy(pair[8..], &frame);
    try std.testing.expectEqual(@as(usize, 12), try stream.feed(&pair));
    try std.testing.expectError(error.BufferFull, stream.feed(&frame));
    _ = (try stream.next()).?;
    try std.testing.expect((try stream.next()) == null);
    try std.testing.expectError(error.TruncatedFrame, stream.finish());
    try std.testing.expectEqual(@as(usize, 4), try stream.feed(pair[12..]));
    try std.testing.expectEqualSlices(u8, frame[4..], (try stream.next()).?.payload);
    const output = try stream.writable();
    try std.testing.expectError(error.InvalidCommit, stream.commit(output.len + 1));
    try std.testing.expectError(error.InvalidCommit, stream.next());
    try stream.commit(0);
    try std.testing.expectError(error.InvalidCommit, stream.commit(0));
    try std.testing.expectError(error.OverlappingBuffers, stream.feed(storage[0..1]));
    try stream.finish();
}

test "stream reports framing limits and transport errors without losing following frames" {
    var storage: [20]u8 = undefined;
    var stream = try Stream.init(.abridged, &storage, 16);
    _ = try stream.feed(&.{ 1, 0xfe, 0xff, 0xff, 0xff, 1, 1, 2, 3, 4 });
    try std.testing.expectEqual(@as(i32, -2), (try stream.next()).?.transport_error);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, (try stream.next()).?.payload);
    _ = try stream.feed(&.{5});
    try std.testing.expectError(error.LengthLimit, stream.next());
    try std.testing.expectError(error.BufferTooSmall, Stream.init(.abridged, storage[0..8], 8));
    try std.testing.expectError(error.InvalidLength, Stream.init(.abridged, &storage, 5));
}
