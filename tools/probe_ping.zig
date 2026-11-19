//! Correlates a probe pong without accepting an unrelated or replayed result.
const std = @import("std");
pub const Correlation = struct {
    message_id: u64,
    ping_id: u64,
    matched: bool = false,

    pub fn accept(self: *Correlation, response_message_id: u64, message_id: u64, ping_id: u64) error{ UnexpectedPong, DuplicatePong }!void {
        if (response_message_id & 3 != 1 or message_id != self.message_id or ping_id != self.ping_id) return error.UnexpectedPong;
        if (self.matched) return error.DuplicatePong;
        self.matched = true;
    }
};

test "probe pong needs both IDs and accepts only one result" {
    var correlation: Correlation = .{ .message_id = 100, .ping_id = 200 };
    try std.testing.expectError(error.UnexpectedPong, correlation.accept(0x102, 100, 200));
    try std.testing.expectError(error.UnexpectedPong, correlation.accept(0x107, 100, 200));
    try std.testing.expectError(error.UnexpectedPong, correlation.accept(0x101, 101, 200));
    try std.testing.expectError(error.UnexpectedPong, correlation.accept(0x101, 100, 201));
    try std.testing.expect(!correlation.matched);
    try correlation.accept(0x101, 100, 200);
    try std.testing.expect(correlation.matched);
    try std.testing.expectError(error.DuplicatePong, correlation.accept(0x101, 100, 200));
}
