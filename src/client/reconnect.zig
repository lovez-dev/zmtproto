//! Retry timing for connection recovery only. Never replay a failed business RPC.
const std = @import("std");

pub const Policy = struct {
    /// Includes the immediate first attempt. The caller enforces this budget.
    max_attempts: u8 = 4,
    initial_delay_ns: u64 = std.time.ns_per_s,
    max_delay_ns: u64 = 30 * std.time.ns_per_s,
    /// Optional stable listening interval after a successful catch-up. By
    /// default max_attempts applies to the entire follow call.
    reset_after_ns: ?u64 = null,

    /// Allow 1 to 16 attempts and positive delays of at most five minutes.
    pub fn validate(self: Policy) !void {
        if (self.reset_after_ns) |interval| {
            if (interval < std.time.ns_per_min) return error.InvalidReconnectPolicy;
        }
        if (self.max_attempts == 0 or self.max_attempts > 16 or
            self.initial_delay_ns == 0 or self.initial_delay_ns > self.max_delay_ns or
            self.max_delay_ns > 300 * std.time.ns_per_s) return error.InvalidReconnectPolicy;
    }

    pub fn remainingFailures(self: Policy, used: u8, listening_since: ?u64, now: u64) u8 {
        const interval = self.reset_after_ns orelse return used;
        const start = listening_since orelse return used;
        return if (now -| start >= interval) 0 else used;
    }

    /// Zero failures means no wait. Each failure doubles the base starting at
    /// initial_delay_ns. Add up to 25% jitter without exceeding the hard cap.
    pub fn delay(self: Policy, failed_attempts: u8, entropy: u64) u64 {
        if (failed_attempts == 0) return 0;
        const shift: u6 = @intCast(@min(failed_attempts - 1, 63));
        const base = @min(self.initial_delay_ns <<| shift, self.max_delay_ns);
        const jitter_limit = @min(base / 4, self.max_delay_ns - base);
        return base + entropy % (jitter_limit + 1);
    }
};

/// Classify transport failures from the connection driver, not application callbacks.
pub fn retryable(err: anyerror) bool {
    return switch (err) {
        error.ConnectionClosed,
        error.TruncatedFrame,
        error.ConnectionResetByPeer,
        error.ConnectionRefused,
        error.NetworkUnreachable,
        error.OperationFailed,
        error.ReceiveFailed,
        error.OperationTimeout,
        error.HandshakeTimeout,
        error.PingTimeout,
        error.RpcTimeout,
        => true,
        else => false,
    };
}

test "reconnection starts immediately and doubles with bounded additive jitter" {
    const policy: Policy = .{ .initial_delay_ns = 100, .max_delay_ns = 450 };
    try policy.validate();
    try std.testing.expectEqual(0, policy.delay(0, 123));
    try std.testing.expectEqual(100, policy.delay(1, 0));
    try std.testing.expectEqual(125, policy.delay(1, 25));
    try std.testing.expectEqual(200, policy.delay(2, 0));
    try std.testing.expectEqual(450, policy.delay(3, 50));
    try std.testing.expectEqual(450, policy.delay(4, 0));
    try std.testing.expectEqual(450, policy.delay(255, std.math.maxInt(u64)));
}

test "reconnection rejects empty or excessive budgets and invalid delay bounds" {
    try (Policy{}).validate();
    try (Policy{ .max_attempts = 1, .initial_delay_ns = 1, .max_delay_ns = 1 }).validate();
    for ([_]Policy{
        .{ .max_attempts = 0 },
        .{ .max_attempts = 17 },
        .{ .initial_delay_ns = 0 },
        .{ .initial_delay_ns = 2, .max_delay_ns = 1 },
        .{ .max_delay_ns = 300 * std.time.ns_per_s + 1 },
        .{ .reset_after_ns = std.time.ns_per_min - 1 },
    }) |policy| {
        try std.testing.expectError(error.InvalidReconnectPolicy, policy.validate());
    }
}

test "only a sustained listening interval replenishes an opt-in retry budget" {
    const interval = 5 * std.time.ns_per_min;
    const policy: Policy = .{ .reset_after_ns = interval };
    try policy.validate();
    try std.testing.expectEqual(4, (Policy{}).remainingFailures(4, 1, interval + 1));
    try std.testing.expectEqual(4, policy.remainingFailures(4, null, interval + 1));
    try std.testing.expectEqual(4, policy.remainingFailures(4, 1, interval));
    try std.testing.expectEqual(0, policy.remainingFailures(4, 1, interval + 1));
    try std.testing.expectEqual(4, policy.remainingFailures(4, interval, 1));
}

test "reconnection only retries transient driver failures" {
    try std.testing.expect(retryable(error.ConnectionClosed));
    try std.testing.expect(retryable(error.TruncatedFrame));
    try std.testing.expect(retryable(error.RpcTimeout));
    try std.testing.expect(retryable(error.PingTimeout));
    try std.testing.expect(retryable(error.ReceiveFailed));

    for ([_]anyerror{
        error.Canceled,
        error.FloodWait,
        error.AuthorizationExpired,
        error.TemporaryKeyExpired,
        error.DcMigration,
        error.RemoteTransportError,
        error.ServerRejectedRequest,
        error.InvalidLength,
        error.LengthLimit,
        error.Replay,
        error.UnknownFlags,
        error.UnexpectedFailure,
    }) |err| {
        try std.testing.expect(!retryable(err));
    }
}
