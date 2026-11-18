const std = @import("std");

pub const SessionId = struct { value: u64 };
pub const Error = error{RandomUnavailable};

/// Calls the caller's entropy source exactly once and preserves all returned bits.
pub fn createSessionId(context: anytype, fill: *const fn (@TypeOf(context), []u8) anyerror!void) Error!SessionId {
    var bytes: [8]u8 = undefined;
    fill(context, &bytes) catch return error.RandomUnavailable;
    return .{ .value = std.mem.readInt(u64, &bytes, .little) };
}

/// MTProto sequence counter scoped to one session. Content count changes only on content messages.
pub const SequenceCounter = struct {
    content_count: u32 = 0,

    pub fn next(self: *SequenceCounter, content_related: bool) error{Overflow}!i32 {
        if (self.content_count > (@as(u32, std.math.maxInt(i32)) - 1) / 2) return error.Overflow;
        const sequence: i32 = @intCast(self.content_count * 2 + @intFromBool(content_related));
        if (content_related) self.content_count += 1;
        return sequence;
    }

    pub fn reset(self: *SequenceCounter) void {
        self.content_count = 0;
    }
};

test "session IDs use injected entropy verbatim" {
    const Context = struct {
        calls: u32 = 0,
        fn fill(self: *@This(), output: []u8) anyerror!void {
            self.calls += 1;
            const bytes = [_]u8{ 0x08, 7, 6, 5, 4, 3, 2, 1 };
            @memcpy(output, &bytes);
        }
    };
    var context: Context = .{};
    const id = try createSessionId(&context, Context.fill);
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), id.value);
    try std.testing.expectEqual(@as(u32, 1), context.calls);
}

test "sequence numbers allocate content increments and non-content without increment" {
    var counter: SequenceCounter = .{};
    for ([_]bool{ false, true, false, true, false }) |content| {
        const expected: i32 = if (content) @intCast(counter.content_count * 2 + 1) else @intCast(counter.content_count * 2);
        try std.testing.expectEqual(expected, try counter.next(content));
    }
    try std.testing.expectEqual(@as(u32, 2), counter.content_count);
    counter.reset();
    try std.testing.expectEqual(@as(i32, 0), try counter.next(false));
    counter.content_count = @intCast((@as(u32, std.math.maxInt(i32)) - 1) / 2);
    try std.testing.expectEqual(std.math.maxInt(i32), try counter.next(true));
    const prior = counter.content_count;
    try std.testing.expectError(error.Overflow, counter.next(false));
    try std.testing.expectEqual(prior, counter.content_count);
}
