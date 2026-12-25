//! Force a real TCP outage and accept the private challenge only from getDifference.
const std = @import("std");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const media = @import("media_roundtrip.zig");
const forward = @import("forward_check.zig");
const sync = zmt.api.update_sync;
const Dir = std.Io.Dir;
const second = std.time.ns_per_s;

// Do not register an on_text handler on the live stream. Even an exact match
// delivered as an ordinary push would not demonstrate recovery from the cursor.
fn difference(context: ?*anyopaque, page: sync.Difference.Page) !void {
    const callbacks: sdk.events.Handlers = .{ .context = context, .on_text = media.Trigger.receive };
    try callbacks.dispatchDifference(page);
}

fn resumeRequested(io: std.Io, parent: Dir, name: []const u8) !bool {
    const file = parent.openFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size != 0) return error.InvalidResumeMarker;
    return true;
}

fn verifyRecovery(old_id: u64, new_id: u64, previous: sync.State, current: sync.State, saved: ?sync.State) !void {
    if (new_id == 0 or new_id == old_id) return error.SessionNotReplaced;
    if (current.pts <= previous.pts) return error.CursorNotAdvanced;
    if (!std.meta.eql(current, saved orelse return error.MissingCheckpoint))
        return error.CheckpointMismatch;
}

fn recover(
    session: *sdk.Session,
    io: std.Io,
    parent: Dir,
    dir: Dir,
    baseline: sync.State,
) !void {
    const identity = session.identity() orelse return error.ConnectionNotReady;
    if (identity != .bot) return error.BotAccountRequired;
    const binding: sdk.cursor_store.Binding = .{
        .api_id = session.api_id,
        .account_id = identity.bot,
        .bot = true,
    };
    const store: sdk.cursor_store.Store = .{ .io = io, .dir = dir };
    try store.save(binding, baseline);
    const client = &session.client;
    const old_id = (client.rpc orelse return error.ConnectionNotReady).session.session_id;
    const handle = client.handle orelse return error.ConnectionNotReady;
    try client.loop.shutdownSocket(handle, .both);

    var nonce: [6]u8 = undefined;
    try io.randomSecure(&nonce);
    const command = "recover-" ++ std.fmt.bytesToHex(nonce, .lower);
    const marker = command ++ ".resume";
    std.debug.print("TCP offline. Send privately: {s}\n", .{command});
    std.debug.print("Then create empty file {s} in ZMTPROTO_STATE_DIR within 1800 s.\n", .{marker});
    const expires = session.now() +| 1800 * second;
    while (!try resumeRequested(io, parent, marker)) {
        if (session.now() >= expires) return error.RecoveryTriggerTimeout;
        try io.sleep(.fromMilliseconds(250), .awake);
    }

    var trigger: media.Trigger = .{ .command = command };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{ .context = &trigger, .on_difference = difference };
    // The first RPC must fail on the shut-down socket. Only follow may reconnect.
    const current = try session.follow(.{ .dir = dir, .max_frames = 1 }, session.now() +| 20 * second);
    const restored = session.identity() orelse return error.ConnectionNotReady;
    if (!std.meta.eql(identity, restored)) return error.UnexpectedAccountIdentity;
    const new_id = (client.rpc orelse return error.ConnectionNotReady).session.session_id;
    try verifyRecovery(old_id, new_id, baseline, current, try store.load(binding));
    const incoming = trigger.incoming orelse return error.PrivateCommandNotRecovered;
    std.debug.print("New session verified. Private challenge recovered; checkpoint advanced.\n", .{});
    try forward.run(session, io, incoming.sender, incoming.id, session.now() +| 45 * second);
}

/// Use an isolated checkpoint and never resume or replay a previous forward.
pub fn run(session: *sdk.Session, io: std.Io, parent: Dir, baseline: sync.State) !void {
    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const name = "recovery-probe-" ++ std.fmt.bytesToHex(nonce, .lower);
    const dir = try media.privateDir(io, parent, name);
    const result = recover(session, io, parent, dir, baseline);
    dir.close(io);
    try parent.deleteTree(io, name);
    try result;
}

test {
    _ = forward;
}

test "recovery requires a different session and a durable pts increase" {
    const old: sync.State = .{ .pts = 10, .qts = 1, .seq = 2, .date = 100, .unread_count = 0 };
    var next = old;
    next.pts += 1;
    try std.testing.expectError(error.SessionNotReplaced, verifyRecovery(1, 1, old, next, next));
    try std.testing.expectError(error.CursorNotAdvanced, verifyRecovery(1, 2, old, old, old));
    try std.testing.expectError(error.MissingCheckpoint, verifyRecovery(1, 2, old, next, null));
    try std.testing.expectError(error.CheckpointMismatch, verifyRecovery(1, 2, old, next, old));
    try verifyRecovery(1, 2, old, next, next);
}

test "resume requires an empty regular file for this run" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const name = "challenge.resume";
    try std.testing.expect(!try resumeRequested(io, tmp.dir, name));
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "unexpected" });
    try std.testing.expectError(error.InvalidResumeMarker, resumeRequested(io, tmp.dir, name));
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "" });
    try std.testing.expect(try resumeRequested(io, tmp.dir, name));
}
