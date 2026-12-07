//! Opt-in production media probe: uploads one document with the part codecs and
//! sends it to an explicitly authorized user. Requires a real bot token and a
//! target user ID; it is never part of the offline test matrix.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const part_size: usize = 256 * 1024;
// The client encodes each request into a buffer of `frame_bytes`, so the frame
// must cover a whole part plus its TL overhead. A 16 KiB frame (the test-sized
// default) rejects every real upload part with NoSpace.
const frame_bytes: usize = part_size + 16 * 1024;
const Client = driver.ClientWithLimits(mox.DefaultLoop, frame_bytes, 64 * 1024);
const upload = zmt.api.upload;
const timeout = 20 * std.time.ns_per_s;

fn randomInt(comptime T: type, io: std.Io) std.Io.RandomSecureError!T {
    const bits = @typeInfo(T).int.bits;
    const byte_count = @divCeil(bits, 8);
    var bytes: [byte_count]u8 = undefined;
    try io.randomSecure(&bytes);
    const value = std.mem.readInt(@Int(.unsigned, byte_count * 8), &bytes, .little);
    const truncated: @Int(.unsigned, bits) = @truncate(value);
    return @bitCast(truncated);
}

pub fn main(init: std.process.Init) !void {
    var env = try init.minimal.environ.createMap(std.heap.page_allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "5", 10) catch return error.InvalidDc;
    const target = std.fmt.parseInt(i64, env.get("ZMTPROTO_ALLOWED_USER_ID") orelse return error.MissingTarget, 10) catch return error.InvalidTarget;

    // A deterministic payload makes the uploaded size and part count verifiable.
    var payload: [part_size + 1234]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = @intCast(index % 251);
    const total = payload.len;

    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{ .operations = 8, .resources = 1, .events = 8, .inbox = 0, .file_threads = 0 });
    // Client carries several frame-sized arrays; keep it off the stack.
    const client = try std.heap.page_allocator.create(Client);
    defer std.heap.page_allocator.destroy(client);
    try client.init(init.io, &loop, null);
    defer {
        client.close() catch |err| fatal("connection close", err);
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    try client.open(dc);
    _ = client.authorizeBot(credentials) catch |err| {
        if (client.last_rpc_error) |code| std.debug.print("Authorization RPC error: {d}\n", .{code});
        if (client.migration_dc) |dc_target| std.debug.print("Authorization requires DC {d}\n", .{dc_target});
        return err;
    };

    // Learn the peer's access hash from the dialog list; a bot cannot invent it.
    const peer = try resolvePeer(client, &loop, target);
    std.debug.print("Resolved peer {d} (access_hash present).\n", .{peer.id});

    const count = try upload.partCount(total, part_size);
    const file_id = try upload.FileId.random(init.io);
    std.debug.print("Uploading {d} bytes in {d} parts of {d} bytes (file id {d}).\n", .{ total, count, part_size, file_id.value });

    var part_index: u32 = 0;
    while (part_index < count) : (part_index += 1) {
        const start = @as(usize, part_index) * part_size;
        const end = @min(start + part_size, total);
        const is_final = part_index + 1 == count;
        try upload.checkPart(payload[start..end], part_size, is_final);
        try callBool(client, &loop, upload.SaveFilePart{
            .file_id = file_id.value,
            .file_part = @intCast(part_index),
            .bytes = payload[start..end],
        });
        std.debug.print("  part {d}/{d} accepted ({d} bytes).\n", .{ part_index + 1, count, end - start });
    }

    const name = std.fmt.allocPrint(std.heap.page_allocator, "zmtproto-{d}.bin", .{total}) catch return error.OutOfMemory;
    defer std.heap.page_allocator.free(name);
    const media: upload.UploadedDocument = .{
        .file = .{ .small = .{
            .id = file_id.value,
            .parts = @intCast(count),
            .name = name,
            .md5_checksum = "",
        } },
        .mime_type = "application/octet-stream",
        .file_name = name,
        .force_file = true,
    };

    const request_id = try client.request(upload.SendMedia{
        .peer = .{ .user = .{ .id = peer.id, .access_hash = peer.access_hash } },
        .media = media,
        .message = "zmtproto upload probe",
        .random_id = @intCast(try randomInt(i63, init.io)),
    }, loop.now() + timeout);
    std.debug.print("sendMedia submitted as message {d}; awaiting result.\n", .{request_id});

    var confirmed: ?i32 = null;
    for (0..64) |_| {
        const events = (try client.next(loop.now() + timeout)) orelse continue;
        for (events) |event| {
            try client.acknowledge();
            switch (event.message.message) {
                .rpc_result => |result| {
                    if (result.request_message_id != request_id) continue;
                    const response = event.response.?;
                    if (response == .unmatched) continue;
                    switch (response.completed) {
                        .rpc_error => |failure| {
                            std.debug.print("sendMedia failed: code {d} {s}\n", .{ failure.code, failure.message });
                            return error.SendMediaRejected;
                        },
                        .success => |bytes| {
                            // RPC success confirms server acceptance. Preserve that
                            // outcome if an unsupported response still cannot decode.
                            confirmed = sentMessageId(bytes) catch |err| blk: {
                                std.debug.print("Response envelope outside the supported update subset ({s}); raw tag 0x{x:0>8}.\n", .{ @errorName(err), if (bytes.len >= 4) std.mem.readInt(u32, bytes[0..4], .little) else 0 });
                                break :blk -1;
                            };
                        },
                    }
                },
                .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                else => {},
            }
        }
        if (confirmed != null) break;
    }
    const message_id = confirmed orelse return error.SendMediaTimeout;
    if (message_id > 0) {
        std.debug.print("Upload probe succeeded: sent document as message {d}.\n", .{message_id});
    } else {
        std.debug.print("Upload probe succeeded: server accepted the document; the reply carries media bodies this client does not decode.\n", .{});
    }
}

const Peer = struct { id: i64, access_hash: i64 };

/// `messages.getDialogs` is outside the pinned subset, so the peer is resolved
/// through a users query on the authorized ID instead.
fn resolvePeer(client: *Client, loop: *mox.DefaultLoop, target: i64) !Peer {
    const input_users = [_]zmt.api.full.InputUser{.{ .inputUser = .{ .user_id = target, .access_hash = 0 } }};
    const request_id = try client.request(zmt.api.full.UsersGetUsers{
        .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
    }, loop.now() + timeout);
    for (0..64) |_| {
        const events = (try client.next(loop.now() + timeout)) orelse continue;
        for (events) |event| {
            try client.acknowledge();
            switch (event.message.message) {
                .rpc_result => |result| {
                    if (result.request_message_id != request_id) continue;
                    const response = event.response.?;
                    if (response == .unmatched) continue;
                    const bytes = switch (response.completed) {
                        .success => |value| value,
                        .rpc_error => |failure| {
                            std.debug.print("Peer lookup failed: code {d} {s}\n", .{ failure.code, failure.message });
                            return error.PeerLookupRejected;
                        },
                    };
                    const users = try zmt.api.full.UsersGetUsers.Result.decode(bytes, .{});
                    var it = users.iterator();
                    while (try it.next()) |user| switch (user) {
                        .user => |profile| if (profile.id == target) return .{ .id = profile.id, .access_hash = profile.access_hash orelse return error.MissingAccessHash },
                        .userEmpty => {},
                    };
                    return error.PeerNotFound;
                },
                .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                else => {},
            }
        }
    }
    return error.PeerLookupTimeout;
}

fn callBool(client: *Client, loop: *mox.DefaultLoop, query: anytype) !void {
    const request_id = try client.request(query, loop.now() + timeout);
    for (0..64) |_| {
        const events = (try client.next(loop.now() + timeout)) orelse continue;
        for (events) |event| {
            try client.acknowledge();
            switch (event.message.message) {
                .rpc_result => |result| {
                    if (result.request_message_id != request_id) continue;
                    const response = event.response.?;
                    if (response == .unmatched) continue;
                    switch (response.completed) {
                        .rpc_error => |failure| {
                            std.debug.print("Part upload failed: code {d} {s}\n", .{ failure.code, failure.message });
                            return error.PartRejected;
                        },
                        .success => |bytes| {
                            if (bytes.len != 4 or std.mem.readInt(u32, bytes[0..4], .little) != 0x997275b5) return error.UnexpectedPartReply;
                            return;
                        },
                    }
                },
                .bad_server_salt, .bad_msg_notification => return error.ServerRejectedRequest,
                else => {},
            }
        }
    }
    return error.PartTimeout;
}

/// Extracts the sent message ID from a `messages.sendMedia` update envelope.
fn sentMessageId(bytes: []const u8) !i32 {
    const value = try zmt.api.updates.Updates.decode(bytes, .{});
    return switch (value) {
        .short_sent_message => |sent| sent.id,
        .updates, .combined => |container| blk: {
            var it = container.updates.iterator();
            while (try it.next()) |item| if (item == .new_message) {
                switch (item.new_message.message) {
                    .text, .media => |message| break :blk message.id,
                    else => {},
                }
            };
            return error.MissingSentMessage;
        },
        else => error.MissingSentMessage,
    };
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}
