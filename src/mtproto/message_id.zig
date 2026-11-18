const std = @import("std");

pub const Direction = enum { client, server };
pub const MessageId = struct { value: u64 };
pub const Time = struct { unix_seconds: u32, nanoseconds: u32 };
pub const Error = error{ InvalidNanoseconds, InvalidParity, Overflow };

/// Client IDs are divisible by four; server replies and notifications have odd IDs.
pub fn validateParity(id: MessageId, direction: Direction) Error!void {
    const remainder = id.value & 3;
    switch (direction) {
        .client => if (remainder != 0) return error.InvalidParity,
        .server => if (remainder & 1 == 0) return error.InvalidParity,
    }
}

/// Pure client ID clock: callers provide Unix wall time, adjusted for server offset if known.
pub const Generator = struct {
    last: ?MessageId = null,

    pub fn next(self: *Generator, now: Time) Error!MessageId {
        if (now.nanoseconds >= 1_000_000_000) return error.InvalidNanoseconds;
        const fraction = (@as(u64, now.nanoseconds) * (@as(u64, 1) << 32)) / 1_000_000_000;
        var low: u32 = @truncate(fraction & ~@as(u64, 3));
        if (low == 0) low = 4;
        var candidate = (@as(u64, now.unix_seconds) << 32) | low;
        if (self.last) |last| {
            if (candidate <= last.value) {
                if (last.value > std.math.maxInt(u64) - 4) return error.Overflow;
                candidate = last.value + 4;
            }
        }
        if (@as(u32, @truncate(candidate)) == 0) {
            candidate = std.math.add(u64, candidate, 4) catch return error.Overflow;
        }
        const id = MessageId{ .value = candidate };
        try validateParity(id, .client);
        self.last = id;
        return id;
    }
};

test "direction parity and exact wall-time generation" {
    try validateParity(.{ .value = 0x1234 }, .client);
    try validateParity(.{ .value = 0x1235 }, .server);
    try validateParity(.{ .value = 0x1237 }, .server);
    try std.testing.expectError(error.InvalidParity, validateParity(.{ .value = 0x1236 }, .server));
    try std.testing.expectError(error.InvalidParity, validateParity(.{ .value = 0x1234 }, .server));
    try std.testing.expectError(error.InvalidParity, validateParity(.{ .value = 0x1235 }, .client));
    var generator: Generator = .{};
    const id = try generator.next(.{ .unix_seconds = 1, .nanoseconds = 0 });
    try std.testing.expectEqual(@as(u64, 0x0000000100000004), id.value);
    try std.testing.expectEqual(@as(u64, 0), id.value & 3);
}

test "outbound IDs remain monotonic at repeated time and clock rollback" {
    var generator: Generator = .{};
    var previous: u64 = 0;
    for (0..20) |_| {
        const id = try generator.next(.{ .unix_seconds = 10, .nanoseconds = 100 });
        try std.testing.expect(id.value > previous);
        try std.testing.expectEqual(@as(u64, 0), id.value & 3);
        previous = id.value;
    }
    const rollback = try generator.next(.{ .unix_seconds = 1, .nanoseconds = 0 });
    try std.testing.expect(rollback.value > previous);
    const forward = try generator.next(.{ .unix_seconds = 20, .nanoseconds = 0 });
    try std.testing.expect(forward.value > rollback.value);
    try std.testing.expectEqual(@as(u64, 0), forward.value & 3);
}

test "fraction rollover skips the zero low word" {
    var generator: Generator = .{};
    const now: Time = .{ .unix_seconds = 1, .nanoseconds = 999_999_999 };
    _ = try generator.next(now);
    _ = try generator.next(now);
    const id = try generator.next(now);
    try std.testing.expectEqual(@as(u64, 0x200000004), id.value);
}

test "fraction, invalid clock and overflow failures preserve state" {
    var generator: Generator = .{};
    const first = try generator.next(.{ .unix_seconds = 0, .nanoseconds = 500_000_000 });
    try std.testing.expectEqual(@as(u64, 0x80000000), first.value & 0xffffffff);
    try std.testing.expectError(error.InvalidNanoseconds, generator.next(.{ .unix_seconds = 0, .nanoseconds = 1_000_000_000 }));
    try std.testing.expectEqual(first.value, generator.last.?.value);
    generator.last = .{ .value = std.math.maxInt(u64) - 3 };
    try std.testing.expectError(error.Overflow, generator.next(.{ .unix_seconds = 0, .nanoseconds = 0 }));
    try std.testing.expectEqual(std.math.maxInt(u64) - 3, generator.last.?.value);
}
