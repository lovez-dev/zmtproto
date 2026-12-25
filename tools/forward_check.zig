const std = @import("std");
const sdk = @import("zmtproto_mox");

/// Run once for a verified private command recovered by the caller. Only the
/// bot's newly confirmed test message may be forwarded, never the command.
pub fn run(
    session: *sdk.Session,
    io: std.Io,
    sender_id: i64,
    command_id: i32,
    until: u64,
) !void {
    if (command_id <= 0) return error.InvalidCommandId;
    const peer = try session.resolveBotSender(sender_id, until);
    const send_random_id = try sdk.newRandomId(io);
    const forward_random_id = try sdk.newRandomId(io);
    if (send_random_id == forward_random_id) return error.DuplicateRandomId;

    const source_id = try session.sendText(.{
        .peer = peer,
        .message = "zmtproto: Recovery succeeded. This message is for the forwarding test.",
        .random_id = send_random_id,
    }, until);
    try checkReceipt(source_id, &.{command_id});
    std.debug.print("Forwarding test message confirmed.\n", .{});

    const receipt = try session.forwardMessages(.{
        .from_peer = peer,
        .to_peer = peer,
        .ids = &.{source_id},
        .random_ids = &.{forward_random_id},
    }, until);
    if (receipt.count != 1) return error.InvalidForwardReceipt;
    try checkReceipt(receipt.ids()[0], &.{ command_id, source_id });
    std.debug.print("Forward confirmed in the same private chat.\n", .{});
}

fn checkReceipt(id: i32, excluded: []const i32) !void {
    if (id <= 0 or std.mem.indexOfScalar(i32, excluded, id) != null)
        return error.InvalidForwardReceipt;
}

test "forwarding rejects nonpositive receipts and never reuses the command or source" {
    for ([_]i32{ -1, 0, 10 }) |id| {
        try std.testing.expectError(error.InvalidForwardReceipt, checkReceipt(id, &.{10}));
    }
    try checkReceipt(11, &.{10});

    const excluded = [_]i32{ 10, 11 };
    for (excluded) |id| {
        try std.testing.expectError(error.InvalidForwardReceipt, checkReceipt(id, &excluded));
    }
    try checkReceipt(12, &excluded);
}
