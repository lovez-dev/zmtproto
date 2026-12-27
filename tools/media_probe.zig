//! Opt-in production probe. Uploads one deterministic document in parts and sends
//! it to the configured user. Requires Bot credentials and an allowed user ID.
//! Never print identifiers, wire bytes or server-supplied error text.

const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const upload = zmt.api.upload;

const part_size: usize = 256 * 1024;
// Leave room for the TL, encryption and transport envelopes around a full part.
const frame_bytes: usize = part_size + 16 * 1024;
const Client = driver.ClientWithLimits(mox.DefaultLoop, frame_bytes, 64 * 1024);
const timeout_ns = 20 * std.time.ns_per_s;

pub fn main(init: std.process.Init) u8 {
    execute(init) catch |err| {
        std.debug.print("Upload probe failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    std.debug.print("Upload probe succeeded. Document accepted.\n", .{});
    return 0;
}

fn execute(init: std.process.Init) !void {
    var env = try init.minimal.environ.createMap(std.heap.page_allocator);
    defer {
        for ([_][]const u8{
            "ZMTPROTO_API_ID",
            "ZMTPROTO_API_HASH",
            "ZMTPROTO_BOT_TOKEN",
            "ZMTPROTO_ALLOWED_USER_ID",
        }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const dc = std.fmt.parseInt(i32, env.get("ZMTPROTO_DC") orelse "5", 10) catch
        return error.InvalidDc;
    const target_id = env.get("ZMTPROTO_ALLOWED_USER_ID") orelse return error.MissingTarget;
    const target = std.fmt.parseInt(i64, target_id, 10) catch return error.InvalidTarget;
    if (target <= 0) return error.InvalidTarget;

    // A deterministic payload makes the uploaded size and part count verifiable.
    var payload: [part_size + 1234]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = @intCast(index % 251);
    const total = payload.len;

    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 8,
        .resources = 1,
        .events = 8,
        .inbox = 0,
        .file_threads = 0,
    });
    defer {
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }

    // Client carries several frame-sized arrays; keep it off the stack.
    const client = try std.heap.page_allocator.create(Client);
    defer std.heap.page_allocator.destroy(client);
    try client.init(init.io, &loop, null);
    defer client.close() catch |err| {
        // Keep I/O storage alive on a failed drain, but erase the independent key storage.
        client.handshake.clear();
        if (client.key) |*key| key.clear();
        fatal("connection close", err);
    };

    try client.open(dc);
    _ = client.authorizeBot(credentials) catch |err| {
        if (client.last_rpc_error) |code| {
            std.debug.print("Authorization RPC error: {d}\n", .{code});
        }
        return err;
    };

    const peer = try resolvePeer(client, target);
    const count = try upload.partCount(total, part_size);
    const file_id = try upload.FileId.random(init.io);
    std.debug.print("Uploading {d} bytes in {d} parts.\n", .{ total, count });

    var part_index: u32 = 0;
    while (part_index < count) : (part_index += 1) {
        const start = @as(usize, part_index) * part_size;
        const end = @min(start + part_size, total);
        const is_final = part_index + 1 == count;
        try upload.checkPart(payload[start..end], part_size, is_final);
        const reply = try requestOnce(client, .part, upload.SaveFilePart{
            .file_id = file_id.value,
            .file_part = @intCast(part_index),
            .bytes = payload[start..end],
        });
        if (reply.len != 4 or std.mem.readInt(u32, reply[0..4], .little) != 0x997275b5) {
            return error.UnexpectedPartReply;
        }
        std.debug.print("Part {d}/{d} accepted.\n", .{ part_index + 1, count });
    }

    const name = std.fmt.comptimePrint("zmtproto-{d}.bin", .{total});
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

    std.debug.print("Sending document.\n", .{});
    const result = try requestOnce(client, .send, upload.SendMedia{
        .peer = .{ .user = .{ .id = peer.id, .access_hash = peer.access_hash } },
        .media = media,
        .message = "zmtproto upload probe",
        .random_id = try driver.newRandomId(init.io),
    });
    // A correlated RPC success confirms acceptance even if the update cannot be decoded.
    _ = sentMessageId(result) catch |err| {
        std.debug.print("Send result decoding failed: {s}\n", .{@errorName(err)});
        return;
    };
}

const Peer = struct { id: i64, access_hash: i64 };

/// Resolve only the configured user through users.getUsers. Bots cannot list dialogs.
fn resolvePeer(client: *Client, target: i64) !Peer {
    const input_users = [_]zmt.api.full.InputUser{
        .{ .inputUser = .{ .user_id = target, .access_hash = 0 } },
    };
    const bytes = try requestOnce(client, .lookup, zmt.api.full.UsersGetUsers{
        .id = try zmt.api.full.Vector(zmt.api.full.InputUser).fromSlice(&input_users, .{}),
    });
    const users = try zmt.api.full.UsersGetUsers.Result.decode(bytes, .{});
    var it = users.iterator();
    while (try it.next()) |user| switch (user) {
        .user => |profile| if (profile.id == target) return .{
            .id = profile.id,
            .access_hash = profile.access_hash orelse return error.MissingAccessHash,
        },
        .userEmpty => {},
    };
    return error.PeerNotFound;
}

const Stage = enum { lookup, part, send };

/// The result borrows receive storage until the next receive. Unrelated frames
/// cannot extend the request deadline or trigger another submission.
fn requestOnce(client: anytype, comptime stage: Stage, query: anytype) ![]const u8 {
    const deadline = client.now() +| timeout_ns;
    const request_id = try client.request(query, deadline);
    for (0..64) |_| {
        if (client.now() >= deadline) break;
        const events = (try client.next(deadline)) orelse break;
        try client.acknowledgeUntil(deadline);

        var result: ?[]const u8 = null;
        for (events) |event| switch (event.message.message) {
            .rpc_result => |reply| {
                if (reply.request_message_id != request_id) continue;
                const response = event.response orelse continue;
                if (response == .unmatched) continue;
                switch (response.completed) {
                    .success => |bytes| result = bytes,
                    .rpc_error => |failure| {
                        std.debug.print("{s} RPC error: {d}\n", .{ @tagName(stage), failure.code });
                        return switch (stage) {
                            .lookup => error.PeerLookupRejected,
                            .part => error.PartRejected,
                            .send => error.SendMediaRejected,
                        };
                    },
                }
            },
            inline .bad_server_salt, .bad_msg_notification => |notice| {
                if (notice.bad_msg_id == request_id) return error.ServerRejectedRequest;
            },
            else => {},
        };
        if (result) |bytes| return bytes;
    }
    return switch (stage) {
        .lookup => error.PeerLookupTimeout,
        .part => error.PartTimeout,
        .send => error.SendMediaTimeout,
    };
}

/// Extracts the sent message ID from a `messages.sendMedia` update envelope.
fn sentMessageId(bytes: []const u8) !i32 {
    const value = try zmt.api.updates.Updates.decode(bytes, zmt.api.messages.response_limits);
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

const ProbeClient = struct {
    const Event = zmt.mtproto.rpc_session.Event;
    const deadline = 10 + timeout_ns;

    clock: u64 = 10,
    sends: usize = 0,
    polls: usize = 0,
    acks: usize = 0,
    unrelated_frames: usize = 1,
    reply: ?zmt.mtproto.rpc.Outcome = null,
    frame: ?[]const Event = null,
    event: Event = undefined,

    fn now(self: *ProbeClient) u64 {
        return self.clock;
    }

    fn request(self: *ProbeClient, _: void, until: u64) !u64 {
        try std.testing.expectEqual(deadline, until);
        self.sends += 1;
        self.clock += 1;
        return 4;
    }

    fn next(self: *ProbeClient, until: u64) !?[]const Event {
        try std.testing.expectEqual(deadline, until);
        self.polls += 1;
        self.clock += 1;
        if (self.frame) |frame| return if (self.polls == 1) frame else null;
        const unrelated = self.polls <= self.unrelated_frames;
        if (!unrelated and self.reply == null) return null;

        self.event = .{
            .message = .{
                .message_id = 9,
                .sequence_no = 1,
                .message = .{ .rpc_result = .{
                    .request_message_id = if (unrelated) 8 else 4,
                    .result = "",
                } },
            },
            .response = if (unrelated) .unmatched else .{ .completed = self.reply.? },
        };
        return (&self.event)[0..1];
    }

    fn acknowledgeUntil(self: *ProbeClient, until: u64) !void {
        try std.testing.expectEqual(deadline, until);
        self.acks += 1;
    }
};

test "unrelated replies and ACKs share the original media request deadline" {
    var client: ProbeClient = .{ .reply = .{ .success = "accepted" } };
    const bytes = try requestOnce(&client, .send, {});
    try std.testing.expectEqualStrings("accepted", bytes);
    try std.testing.expectEqual(1, client.sends);
    try std.testing.expectEqual(2, client.acks);
}

fn rejectionEvents(id: u64, seqno: i32) [2]ProbeClient.Event {
    return .{
        .{ .message = .{
            .message_id = 13,
            .sequence_no = 0,
            .message = .{ .bad_server_salt = .{
                .bad_msg_id = id,
                .bad_msg_seqno = seqno,
                .error_code = 48,
                .new_server_salt = 1,
            } },
        } },
        .{ .message = .{
            .message_id = 13,
            .sequence_no = 0,
            .message = .{ .bad_msg_notification = .{
                .bad_msg_id = id,
                .bad_msg_seqno = seqno,
                .error_code = 32,
            } },
        } },
    };
}

test "a media result survives another request or ACK rejection in either order" {
    const result: ProbeClient.Event = .{
        .message = .{
            .message_id = 9,
            .sequence_no = 1,
            .message = .{ .rpc_result = .{ .request_message_id = 4, .result = "accepted" } },
        },
        .response = .{ .completed = .{ .success = "accepted" } },
    };
    for ([_]i32{ 1, 2 }) |seqno| {
        for (rejectionEvents(8, seqno)) |notice| {
            for ([_][2]ProbeClient.Event{ .{ notice, result }, .{ result, notice } }) |frame| {
                var client: ProbeClient = .{ .frame = &frame };
                const bytes = try requestOnce(&client, .send, {});

                try std.testing.expectEqualStrings("accepted", bytes);
                try std.testing.expectEqual(1, client.sends);
                try std.testing.expectEqual(1, client.acks);
            }
        }
    }
}

test "a rejection for the media request fails without resubmission" {
    for (rejectionEvents(4, 1)) |notice| {
        var client: ProbeClient = .{ .frame = &.{notice} };
        try std.testing.expectError(error.ServerRejectedRequest, requestOnce(&client, .part, {}));
        try std.testing.expectEqual(1, client.sends);
        try std.testing.expectEqual(1, client.acks);
    }
}

test "a receive timeout or an RPC rejection never resubmits the media request" {
    var expired: ProbeClient = .{ .reply = null };
    try std.testing.expectError(error.SendMediaTimeout, requestOnce(&expired, .send, {}));
    try std.testing.expectEqual(1, expired.sends);
    try std.testing.expectEqual(2, expired.polls);

    var rejected: ProbeClient = .{ .reply = .{ .rpc_error = .{
        .code = 400,
        .message = "synthetic-private-detail",
    } } };
    try std.testing.expectError(error.PartRejected, requestOnce(&rejected, .part, {}));
    try std.testing.expectEqual(1, rejected.sends);
    try std.testing.expectEqual(2, rejected.acks);
}

test "an unrelated stream cannot exceed the media probe frame budget" {
    var client: ProbeClient = .{ .reply = null, .unrelated_frames = 65 };
    try std.testing.expectError(error.PeerLookupTimeout, requestOnce(&client, .lookup, {}));
    try std.testing.expectEqual(1, client.sends);
    try std.testing.expectEqual(64, client.polls);
    try std.testing.expectEqual(64, client.acks);
}
