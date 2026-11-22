//! Handwritten authentication-key exchange subset of Telegram's MTProto schema.
//! Source: https://core.telegram.org/mtproto/auth_key

const std = @import("std");
const tl = @import("../tl/root.zig");

pub const Error = tl.Error;
pub const Limits = struct {
    bytes: usize = 1024,
    fingerprints: u32 = 64,
};

pub const ReqPqMulti = struct { nonce: u128 };
pub const ResPq = struct { nonce: u128, server_nonce: u128, pq: []const u8, server_public_key_fingerprints: []const u64 };
pub const PqInnerDataDc = struct { pq: []const u8, p: []const u8, q: []const u8, nonce: u128, server_nonce: u128, new_nonce: u256, dc: i32 };
pub const PqInnerDataTempDc = struct { pq: []const u8, p: []const u8, q: []const u8, nonce: u128, server_nonce: u128, new_nonce: u256, dc: i32, expires_in: i32 };
pub const ReqDhParams = struct { nonce: u128, server_nonce: u128, p: []const u8, q: []const u8, public_key_fingerprint: u64, encrypted_data: []const u8 };
pub const ServerDhParamsOk = struct { nonce: u128, server_nonce: u128, encrypted_answer: []const u8 };
pub const ServerDhInnerData = struct { nonce: u128, server_nonce: u128, g: i32, dh_prime: []const u8, g_a: []const u8, server_time: i32 };
pub const ClientDhInnerData = struct { nonce: u128, server_nonce: u128, retry_id: u64, g_b: []const u8 };
pub const SetClientDhParams = struct { nonce: u128, server_nonce: u128, encrypted_data: []const u8 };
pub const DhGenOk = struct { nonce: u128, server_nonce: u128, new_nonce_hash1: u128 };
pub const DhGenRetry = struct { nonce: u128, server_nonce: u128, new_nonce_hash2: u128 };
pub const DhGenFail = struct { nonce: u128, server_nonce: u128, new_nonce_hash3: u128 };

pub const Tag = enum(u32) {
    req_pq_multi = 0xbe7e8ef1,
    res_pq = 0x05162463,
    pq_inner_data_dc = 0xa9f55f95,
    pq_inner_data_temp_dc = 0x56fddf88,
    req_dh_params = 0xd712e4be,
    server_dh_params_ok = 0xd0e8075c,
    server_dh_inner_data = 0xb5890dba,
    client_dh_inner_data = 0x6643b654,
    set_client_dh_params = 0xf5045f1f,
    dh_gen_ok = 0x3bcbf734,
    dh_gen_retry = 0x46dc1fb9,
    dh_gen_fail = 0xa69dae02,
};

pub const Object = union(Tag) {
    req_pq_multi: ReqPqMulti,
    res_pq: ResPq,
    pq_inner_data_dc: PqInnerDataDc,
    pq_inner_data_temp_dc: PqInnerDataTempDc,
    req_dh_params: ReqDhParams,
    server_dh_params_ok: ServerDhParamsOk,
    server_dh_inner_data: ServerDhInnerData,
    client_dh_inner_data: ClientDhInnerData,
    set_client_dh_params: SetClientDhParams,
    dh_gen_ok: DhGenOk,
    dh_gen_retry: DhGenRetry,
    dh_gen_fail: DhGenFail,
};

fn fieldsSize(value: anytype) Error!usize {
    var size: usize = 4;
    const info = @typeInfo(@TypeOf(value)).@"struct";
    inline for (info.fields) |field| {
        const field_name = field.name;
        const field_type = field.type;
        const v = @field(value, field_name);
        if (field_type == []const u8) {
            if (v.len > 0xffffff) return error.InvalidLength;
            const header: usize = if (v.len < 254) 1 else 4;
            size = std.math.add(usize, size, std.mem.alignForward(usize, header + v.len, 4)) catch return error.InvalidLength;
        } else if (field_type == []const u64) {
            if (v.len > std.math.maxInt(i32)) return error.InvalidLength;
            const extent = std.math.mul(usize, v.len, 8) catch return error.InvalidLength;
            size = std.math.add(usize, size, extent) catch return error.InvalidLength;
            size = std.math.add(usize, size, 8) catch return error.InvalidLength;
        } else {
            size = std.math.add(usize, size, @sizeOf(field_type)) catch return error.InvalidLength;
        }
    }
    return size;
}

/// Produces a boxed TL object. Output and all referenced input must be disjoint.
/// Checks total capacity before modifying output. Returned bytes borrow output.
pub fn encode(object: Object, output: []u8) Error![]const u8 {
    const size = switch (object) {
        inline else => |value| try fieldsSize(value),
    };
    if (output.len < size) return error.NoSpace;
    var writer: tl.Writer = .{ .output = output[0..size] };
    try writer.writeInt(u32, @intFromEnum(std.meta.activeTag(object)));
    switch (object) {
        inline else => |value| {
            const info = @typeInfo(@TypeOf(value)).@"struct";
            inline for (info.fields) |field| {
                const field_name = field.name;
                const field_type = field.type;
                const v = @field(value, field_name);
                if (field_type == []const u8) {
                    try writer.writeBytes(v);
                } else if (field_type == []const u64) {
                    try writer.writeIntVector(u64, v);
                } else {
                    try writer.writeInt(field_type, v);
                }
            }
        },
    }
    return writer.written();
}

fn readFields(comptime T: type, reader: *tl.Reader, fingerprints: []u64, limits: Limits) Error!T {
    var value: T = undefined;
    const info = @typeInfo(T).@"struct";
    inline for (info.fields) |field| {
        const field_name = field.name;
        const field_type = field.type;
        @field(value, field_name) = if (field_type == []const u8)
            try reader.readBytes(limits.bytes)
        else if (field_type == []const u64)
            try reader.readIntVector(u64, fingerprints[0..@min(fingerprints.len, limits.fingerprints)])
        else
            try reader.readInt(field_type);
    }
    return value;
}

pub const Decoded = struct { object: Object, consumed: usize };

/// Parses one boxed object. Byte fields borrow input; fingerprints borrow caller storage.
/// Fingerprint storage and input must be disjoint. On error, fingerprint storage is unspecified.
/// Use this for DH inner data followed by random AES padding; validate that padding separately.
pub fn decodePrefix(input: []const u8, fingerprints: []u64, limits: Limits) Error!Decoded {
    var reader: tl.Reader = .{ .input = input };
    const raw_tag = try reader.readInt(u32);
    const tag = std.meta.intToEnum(Tag, raw_tag) catch return error.UnexpectedConstructor;
    const object: Object = switch (tag) {
        inline else => |known_tag| blk: {
            const name = @tagName(known_tag);
            const payload = try readFields(@FieldType(Object, name), &reader, fingerprints, limits);
            break :blk @unionInit(Object, name, payload);
        },
    };
    return .{ .object = object, .consumed = reader.position };
}

pub fn decode(input: []const u8, fingerprints: []u64, limits: Limits) Error!Object {
    const parsed = try decodePrefix(input, fingerprints, limits);
    if (parsed.consumed != input.len) return error.TrailingData;
    return parsed.object;
}

test "req_pq_multi has the published constructor and little-endian nonce" {
    var storage: [20]u8 = undefined;
    const wire = try encode(.{ .req_pq_multi = .{ .nonce = 0x0f0e0d0c0b0a09080706050403020100 } }, &storage);
    try std.testing.expectEqualSlices(u8, &.{ 0xf1, 0x8e, 0x7e, 0xbe, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, wire);
    try std.testing.expectEqual(@as(u128, 0x0f0e0d0c0b0a09080706050403020100), (try decode(wire, &.{}, .{})).req_pq_multi.nonce);
}

test "authentication objects roundtrip with limits, truncation, and exact lengths" {
    const objects = [_]Object{
        .{ .res_pq = .{ .nonce = 1, .server_nonce = 2, .pq = &.{15}, .server_public_key_fingerprints = &.{ 0x8877665544332211, 42 } } },
        .{ .pq_inner_data_dc = .{ .pq = &.{15}, .p = &.{3}, .q = &.{5}, .nonce = 1, .server_nonce = 2, .new_nonce = 3, .dc = 2 } },
        .{ .pq_inner_data_temp_dc = .{ .pq = &.{15}, .p = &.{3}, .q = &.{5}, .nonce = 1, .server_nonce = 2, .new_nonce = 3, .dc = 2, .expires_in = 600 } },
        .{ .req_dh_params = .{ .nonce = 1, .server_nonce = 2, .p = &.{3}, .q = &.{5}, .public_key_fingerprint = 42, .encrypted_data = &.{ 1, 2, 3, 4 } } },
        .{ .server_dh_params_ok = .{ .nonce = 1, .server_nonce = 2, .encrypted_answer = &.{ 4, 3, 2, 1 } } },
        .{ .server_dh_inner_data = .{ .nonce = 1, .server_nonce = 2, .g = 3, .dh_prime = &.{23}, .g_a = &.{8}, .server_time = 1_700_000_000 } },
        .{ .client_dh_inner_data = .{ .nonce = 1, .server_nonce = 2, .retry_id = 0, .g_b = &.{4} } },
        .{ .set_client_dh_params = .{ .nonce = 1, .server_nonce = 2, .encrypted_data = &.{ 1, 2, 3, 4 } } },
        .{ .dh_gen_ok = .{ .nonce = 1, .server_nonce = 2, .new_nonce_hash1 = 3 } },
        .{ .dh_gen_retry = .{ .nonce = 1, .server_nonce = 2, .new_nonce_hash2 = 4 } },
        .{ .dh_gen_fail = .{ .nonce = 1, .server_nonce = 2, .new_nonce_hash3 = 5 } },
    };
    // Independent Python struct/int serialization, checked against the official schema.
    const expected_lengths = [_]usize{ 64, 84, 88, 60, 44, 52, 48, 44, 52, 52, 52 };
    const expected_hashes = [_][]const u8{
        "153387b7bc20b50215c50f30f0e535e05d1283a3ab84b9ac41bb6b2bb1abd865",
        "7d4fe172e4d1fd34939bb5b39ba29807fae6a0c67f0c3344c120bf528494aea4",
        "a7abe841a4ef30ca7fc3ffbcd198f15faf6caf5ad650b7fbd0dcbac6d935357f",
        "47a08bba4e291cc1f974857322c6d54a56fdf5e7e6ea63422667c2a351dcdcf8",
        "07f9571a6a20d4a1024f45df971105d7cdbcd7e569a0d80e647f0c3b7f51e23d",
        "a68fe4217aca1c61c20e9fd537ea15cc3b7adb197e2458afd2e2a4ebb944c929",
        "96dd8e42fbe60e5fa3cf3566ad373cdac86fcc1ecb0ce2c85fb422843b1418ad",
        "c217c2dfab69cd32901f350353a4d8f1c9cc5eed8583258c771f9260d3d4ccc0",
        "7ecaccd6315fa65f89c7c6b15fcb33006e0eb810f811b49b5b9057fef0c3ec5d",
        "84c7d1cbece6d7e79f47400fb3fdc0e4de6d4c36552a23a960adfb7afa666390",
        "307f8ec4b79d014ef996bae7289346ab79cab0aae2a956d81cc73b0088850536",
    };
    for (objects, 0..) |object, i| {
        var storage: [1024]u8 = undefined;
        const wire = try encode(object, &storage);
        try std.testing.expectEqual(expected_lengths[i], wire.len);
        var expected_hash: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_hash, expected_hashes[i]);
        const actual_hash = @import("../crypto/hash.zig").sha256(&.{wire});
        try std.testing.expectEqualSlices(u8, &expected_hash, &actual_hash);
        var fps: [8]u64 = undefined;
        const parsed = try decode(wire, &fps, .{});
        var second: [1024]u8 = undefined;
        try std.testing.expectEqualSlices(u8, wire, try encode(parsed, &second));
        for (0..wire.len) |n| {
            if (decode(wire[0..n], &fps, .{})) |_| return error.AcceptedTruncatedObject else |_| {}
        }
        var tiny: [3]u8 = @splat(0x55);
        try std.testing.expectError(error.NoSpace, encode(object, &tiny));
        try std.testing.expectEqualSlices(u8, &.{ 0x55, 0x55, 0x55 }, &tiny);
    }
    var storage: [128]u8 = undefined;
    const wire = try encode(objects[0], &storage);
    var fps: [2]u64 = undefined;
    try std.testing.expectError(error.LengthLimit, decode(wire, fps[0..1], .{}));
    try std.testing.expectError(error.LengthLimit, decode(wire, &fps, .{ .bytes = 0 }));
    try std.testing.expectError(error.LengthLimit, decode(wire, &fps, .{ .fingerprints = 1 }));
    storage[wire.len] = 0;
    try std.testing.expectError(error.TrailingData, decode(storage[0 .. wire.len + 1], &fps, .{}));
    try std.testing.expectEqual(wire.len, (try decodePrefix(storage[0 .. wire.len + 1], &fps, .{})).consumed);
    try std.testing.expectError(error.UnexpectedConstructor, decode(&.{ 0, 0, 0, 0 }, &fps, .{}));
}
