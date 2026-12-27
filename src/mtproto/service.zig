//! Bounded, borrowed MTProto service objects. No allocation or nested containers.

const std = @import("std");
const tl = @import("../tl/root.zig");

pub const Error = tl.Error || error{ UnsupportedConstructor, NestedContainer, InvalidBodyLength, OverlappingBuffers };
pub const Limits = struct { max_body_bytes: usize = 1024 * 1024, max_ack_ids: u32 = 1024, max_container_messages: u32 = 1024 };
pub const Constructor = enum(u32) {
    ping = 0x7abe77ec,
    pong = 0x347773c5,
    msgs_ack = 0x62d6b459,
    new_session_created = 0x9ec20908,
    bad_msg_notification = 0xa7eff811,
    bad_server_salt = 0xedab447b,
    get_future_salts = 0xb921bd04,
    future_salts = 0xae500895,
    msg_container = 0x73f1f8dc,
    rpc_result = 0xf35c6d01,
};
pub const Pong = struct { msg_id: u64, ping_id: u64 };
pub const NewSession = struct { first_msg_id: u64, unique_id: u64, server_salt: u64 };
pub const BadMessage = struct { bad_msg_id: u64, bad_msg_seqno: i32, error_code: i32 };
pub const BadSalt = struct { bad_msg_id: u64, bad_msg_seqno: i32, error_code: i32, new_server_salt: u64 };
/// The boxed result object borrows the remaining body bytes, with no bytes/string prefix.
pub const RpcResult = struct { request_message_id: u64, result: []const u8 };
pub const Ids = struct {
    bytes: []const u8,
    pub fn count(self: Ids) usize {
        return self.bytes.len / 8;
    }
    pub fn at(self: Ids, index: usize) u64 {
        return std.mem.readInt(u64, self.bytes[index * 8 ..][0..8], .little);
    }
};
pub const max_future_salts: u32 = 64;
pub const FutureSalt = struct { valid_since: u32, valid_until: u32, salt: u64 };

/// The vector and its entries are bare. Only the entries borrow the input bytes.
pub const FutureSalts = struct {
    req_msg_id: u64,
    now: u32,
    bytes: []const u8,

    const entry_size = 16;

    pub fn count(self: FutureSalts) usize {
        return self.bytes.len / entry_size;
    }

    pub fn at(self: FutureSalts, index: usize) FutureSalt {
        const entry = self.bytes[index * entry_size ..][0..entry_size];
        return .{
            .valid_since = std.mem.readInt(u32, entry[0..4], .little),
            .valid_until = std.mem.readInt(u32, entry[4..8], .little),
            .salt = std.mem.readInt(u64, entry[8..16], .little),
        };
    }
};

pub const Inner = struct { message_id: u64, sequence_no: i32, body: []const u8 };
pub const Container = struct {
    bytes: []const u8,
    count: u32,
    pub fn iterator(self: Container) Iterator {
        return .{ .bytes = self.bytes, .remaining = self.count };
    }
};
pub const Iterator = struct {
    bytes: []const u8,
    remaining: u32,
    pub fn next(self: *Iterator) Error!?Inner {
        if (self.remaining == 0) return null;
        var reader: tl.Reader = .{ .input = self.bytes };
        const id = try reader.readInt(u64);
        const seq = try reader.readInt(i32);
        const length = try reader.readInt(i32);
        if (length < 4 or @mod(length, 4) != 0) return error.InvalidBodyLength;
        const n: usize = @intCast(length);
        if (n > self.bytes.len - reader.position) return error.EndOfInput;
        const body = self.bytes[reader.position..][0..n];
        self.bytes = self.bytes[reader.position + n ..];
        self.remaining -= 1;
        return .{ .message_id = id, .sequence_no = seq, .body = body };
    }
};
pub const Message = union(Constructor) {
    ping: u64,
    pong: Pong,
    msgs_ack: Ids,
    new_session_created: NewSession,
    bad_msg_notification: BadMessage,
    bad_server_salt: BadSalt,
    get_future_salts: u32,
    future_salts: FutureSalts,
    msg_container: Container,
    rpc_result: RpcResult,
};

pub fn decode(body: []const u8, limits: Limits) Error!Message {
    return decodeObject(body, limits, false, true);
}

/// Validates the outer service object and all container entry boundaries. The
/// caller must decode every child before accepting a packet containing API data.
pub fn decodeEnvelope(body: []const u8, limits: Limits) Error!Message {
    return decodeObject(body, limits, false, false);
}

fn checkSaltCount(count: usize) Error!void {
    if (count == 0) return error.InvalidLength;
    if (count > max_future_salts) return error.LengthLimit;
}

fn readSaltCount(reader: *tl.Reader) Error!u32 {
    const count = try reader.readInt(i32);
    if (count < 0) return error.InvalidLength;
    try checkSaltCount(@intCast(count));
    return @intCast(count);
}

fn decodeObject(body: []const u8, limits: Limits, inner: bool, validate_children: bool) Error!Message {
    if (body.len < 4 or body.len % 4 != 0) return error.InvalidBodyLength;
    if (body.len > limits.max_body_bytes) return error.LengthLimit;
    var r: tl.Reader = .{ .input = body };
    const tag = std.enums.fromInt(Constructor, try r.readInt(u32)) orelse return error.UnsupportedConstructor;
    const result: Message = switch (tag) {
        .ping => .{ .ping = try r.readInt(u64) },
        .pong => .{ .pong = .{ .msg_id = try r.readInt(u64), .ping_id = try r.readInt(u64) } },
        .msgs_ack => blk: {
            const n = try r.readVectorHeader(limits.max_ack_ids);
            if (n > (body.len - r.position) / 8) return error.EndOfInput;
            const bytes = body[r.position..][0 .. @as(usize, n) * 8];
            r.position += bytes.len;
            break :blk .{ .msgs_ack = .{ .bytes = bytes } };
        },
        .new_session_created => .{ .new_session_created = .{ .first_msg_id = try r.readInt(u64), .unique_id = try r.readInt(u64), .server_salt = try r.readInt(u64) } },
        .bad_msg_notification => .{ .bad_msg_notification = .{ .bad_msg_id = try r.readInt(u64), .bad_msg_seqno = try r.readInt(i32), .error_code = try r.readInt(i32) } },
        .bad_server_salt => .{ .bad_server_salt = .{ .bad_msg_id = try r.readInt(u64), .bad_msg_seqno = try r.readInt(i32), .error_code = try r.readInt(i32), .new_server_salt = try r.readInt(u64) } },
        .get_future_salts => .{ .get_future_salts = try readSaltCount(&r) },
        .future_salts => blk: {
            const req_msg_id = try r.readInt(u64);
            const now = try r.readInt(u32);
            const count = try readSaltCount(&r);
            const length = count * FutureSalts.entry_size;
            if (length > body.len - r.position) return error.EndOfInput;
            const bytes = body[r.position..][0..length];
            r.position += length;
            break :blk .{ .future_salts = .{
                .req_msg_id = req_msg_id,
                .now = now,
                .bytes = bytes,
            } };
        },
        .rpc_result => blk: {
            const request_message_id = try r.readInt(u64);
            const result = body[r.position..];
            if (result.len < 4 or result.len % 4 != 0) return error.InvalidBodyLength;
            r.position = body.len;
            break :blk .{ .rpc_result = .{ .request_message_id = request_message_id, .result = result } };
        },
        .msg_container => blk: {
            if (inner) return error.NestedContainer;
            const count = try r.readInt(i32);
            if (count < 0) return error.InvalidLength;
            const n: u32 = @intCast(count);
            if (n > @min(limits.max_container_messages, 1024)) return error.LengthLimit;
            const container: Container = .{ .count = n, .bytes = body[r.position..] };
            var it = container.iterator();
            while (try it.next()) |entry| {
                if (validate_children) _ = try decodeObject(entry.body, limits, true, true);
            }
            if (it.bytes.len != 0) return error.TrailingData;
            r.position = body.len;
            break :blk .{ .msg_container = container };
        },
    };
    try r.finish();
    return result;
}

/// Input views must not overlap output. Validates completely before writing.
fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

pub fn encode(message: Message, output: []u8, limits: Limits) Error![]const u8 {
    const borrowed: []const u8 = switch (message) {
        .msgs_ack => |ids| ids.bytes,
        .future_salts => |salts| salts.bytes,
        .msg_container => |container| container.bytes,
        .rpc_result => |rpc| rpc.result,
        else => &.{},
    };
    if (overlaps(output, borrowed)) return error.OverlappingBuffers;
    const length: usize = switch (message) {
        .ping => 12,
        .pong, .bad_msg_notification => 20,
        .new_session_created, .bad_server_salt => 28,
        .get_future_salts => |num| blk: {
            try checkSaltCount(num);
            break :blk 8;
        },
        .future_salts => |salts| blk: {
            if (salts.bytes.len % FutureSalts.entry_size != 0) return error.InvalidLength;
            try checkSaltCount(salts.count());
            break :blk 20 + salts.bytes.len;
        },
        .msgs_ack => |ids| blk: {
            if (ids.bytes.len % 8 != 0) return error.InvalidLength;
            if (ids.count() > limits.max_ack_ids or ids.count() > std.math.maxInt(i32)) return error.LengthLimit;
            break :blk std.math.add(usize, 12, ids.bytes.len) catch return error.LengthLimit;
        },
        .rpc_result => |rpc| blk: {
            if (rpc.result.len < 4 or rpc.result.len % 4 != 0) return error.InvalidBodyLength;
            break :blk std.math.add(usize, 12, rpc.result.len) catch return error.LengthLimit;
        },
        .msg_container => |c| blk: {
            if (c.count > @min(limits.max_container_messages, 1024)) return error.LengthLimit;
            var it = c.iterator();
            while (try it.next()) |entry| _ = try decodeObject(entry.body, limits, true, true);
            if (it.bytes.len != 0) return error.TrailingData;
            break :blk std.math.add(usize, 8, c.bytes.len) catch return error.LengthLimit;
        },
    };
    if (length > limits.max_body_bytes) return error.LengthLimit;
    if (output.len < length) return error.NoSpace;
    var w: tl.Writer = .{ .output = output[0..length] };
    try w.writeInt(u32, @backingInt(std.meta.activeTag(message)));
    switch (message) {
        .ping => |id| try w.writeInt(u64, id),
        .pong => |p| {
            try w.writeInt(u64, p.msg_id);
            try w.writeInt(u64, p.ping_id);
        },
        .msgs_ack => |ids| {
            try w.writeInt(u32, tl.vector_constructor);
            try w.writeInt(i32, @intCast(ids.count()));
            @memcpy(output[w.position..length], ids.bytes);
        },
        .new_session_created => |n| {
            try w.writeInt(u64, n.first_msg_id);
            try w.writeInt(u64, n.unique_id);
            try w.writeInt(u64, n.server_salt);
        },
        .bad_msg_notification => |b| {
            try w.writeInt(u64, b.bad_msg_id);
            try w.writeInt(i32, b.bad_msg_seqno);
            try w.writeInt(i32, b.error_code);
        },
        .bad_server_salt => |b| {
            try w.writeInt(u64, b.bad_msg_id);
            try w.writeInt(i32, b.bad_msg_seqno);
            try w.writeInt(i32, b.error_code);
            try w.writeInt(u64, b.new_server_salt);
        },
        .get_future_salts => |num| try w.writeInt(u32, num),
        .future_salts => |salts| {
            try w.writeInt(u64, salts.req_msg_id);
            try w.writeInt(u32, salts.now);
            try w.writeInt(u32, @intCast(salts.count()));
            @memcpy(output[w.position..length], salts.bytes);
        },
        .msg_container => |c| {
            try w.writeInt(u32, c.count);
            @memcpy(output[w.position..length], c.bytes);
        },
        .rpc_result => |rpc| {
            try w.writeInt(u64, rpc.request_message_id);
            @memcpy(output[w.position..length], rpc.result);
        },
    }
    return output[0..length];
}

pub fn encodeAck(ids: []const u64, output: []u8, limits: Limits) Error![]const u8 {
    const bytes = std.mem.sliceAsBytes(ids);
    if (overlaps(output, bytes)) return error.OverlappingBuffers;
    if (ids.len > limits.max_ack_ids or ids.len > std.math.maxInt(i32) or ids.len > (std.math.maxInt(usize) - 12) / 8) return error.LengthLimit;
    const length = 12 + ids.len * 8;
    if (length > limits.max_body_bytes) return error.LengthLimit;
    if (output.len < length) return error.NoSpace;
    var w: tl.Writer = .{ .output = output[0..length] };
    try w.writeInt(u32, @backingInt(Constructor.msgs_ack));
    try w.writeInt(u32, tl.vector_constructor);
    try w.writeInt(i32, @intCast(ids.len));
    for (ids) |id| try w.writeInt(u64, id);
    return output[0..length];
}

test {
    _ = @import("service_test.zig");
}
