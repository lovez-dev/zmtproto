//! Fixed-work offline benchmarks. Fixture construction and warm-up are not timed.
const std = @import("std");
const zmt = @import("zmtproto");
const mox = @import("zmtproto_mox");
const Updates = zmt.api.updates.Updates;
const ids = zmt.api.constructor_ids;

const payload = "Synthetic message for the offline runtime benchmark.";
const messages_per_batch = 4;
const batches = 20_000;
const requests = 200_000;

pub fn main(init: std.process.Init) !void {
    var input: [1024]u8 = undefined;
    const wire = try makeUpdates(&input);
    try receive(wire, 256);
    try send(1024);

    std.debug.print("Static type sizes in bytes (not RSS): Session={d} Client={d} Updates={d}\n", .{
        @sizeOf(mox.Session), @sizeOf(mox.Client), @sizeOf(Updates),
    });

    const start = std.Io.Timestamp.now(init.io, .awake);
    try receive(wire, batches);
    const receive_ns = start.untilNow(init.io, .awake).toNanoseconds();
    std.debug.print("Updates.decode + dispatch: batches={d} callbacks={d} elapsed_ns={d}\n", .{
        batches, batches * messages_per_batch, receive_ns,
    });

    const encode_start = std.Io.Timestamp.now(init.io, .awake);
    try send(requests);
    const encode_ns = encode_start.untilNow(init.io, .awake).toNanoseconds();
    std.debug.print("messages.sendMessage encode: requests={d} elapsed_ns={d}\n", .{
        requests, encode_ns,
    });
}

fn receive(wire: []const u8, count: usize) !void {
    var calls: usize = 0;
    const handlers: mox.events.Handlers = .{ .context = &calls, .on_text = onText };
    for (0..count) |_| {
        std.mem.doNotOptimizeAway(wire.ptr);
        try handlers.dispatch(try Updates.decode(wire, .{}));
    }
    if (calls != count * messages_per_batch) return error.UnexpectedCallbackCount;
}

fn onText(context: ?*anyopaque, event: mox.events.Text) !void {
    const calls: *usize = @ptrCast(@alignCast(context.?));
    const expected_id: i32 = @intCast(calls.* % messages_per_batch + 1);
    if (event.id != expected_id or !std.mem.eql(u8, event.text, payload)) {
        return error.UnexpectedMessage;
    }
    calls.* += 1;
}

fn send(count: usize) !void {
    var output: [256]u8 = undefined;
    for (0..count) |i| {
        var writer: zmt.tl.Writer = .{ .output = &output };
        const request: zmt.api.messages.SendMessage = .{
            .peer = .{ .chat = 42 },
            .message = payload,
            .random_id = @intCast(i + 1),
        };
        try request.encode(&writer);
        std.mem.doNotOptimizeAway((try writer.written()).ptr);
    }
}

fn makeUpdates(storage: []u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try writer.writeInt(u32, ids.updates);
    try writer.writeVectorHeader(messages_per_batch);
    for (1..messages_per_batch + 1) |id| {
        try writer.writeInt(u32, ids.updateNewMessage);
        try writer.writeInt(u32, ids.message);
        try writer.writeInt(u32, 0); // flags
        try writer.writeInt(u32, 0); // flags2
        try writer.writeInt(i32, @intCast(id));
        try writer.writeInt(u32, ids.peerUser);
        try writer.writeInt(i64, 42);
        try writer.writeInt(i32, 1000); // date
        try writer.writeString(payload);
        try writer.writeInt(i32, @intCast(id)); // pts
        try writer.writeInt(i32, 1); // pts_count
    }
    try writer.writeVectorHeader(0); // users
    try writer.writeVectorHeader(0); // chats
    try writer.writeInt(i32, 1000); // date
    try writer.writeInt(i32, 1); // seq
    return writer.written();
}
