//! MTProto 2.0 authenticated encrypted envelopes.

const std = @import("std");
const crypto = @import("../crypto/root.zig");
const message_ids = @import("message_id.zig");
const MessageId = message_ids.MessageId;

pub const Error = message_ids.Error || crypto.ige.Error || error{
    NoSpace,
    Truncated,
    InvalidAuthKeyId,
    InvalidMessageKey,
    InvalidSalt,
    InvalidSession,
    InvalidMessageId,
    InvalidSequence,
    InvalidBodyLength,
    InvalidPadding,
    OverlappingBuffers,
};
pub const MinPadding = 12;
pub const MaxPadding = 1024;
pub const Header = struct { server_salt: u64, session_id: u64, message_id: MessageId, sequence_no: i32 };
pub const View = struct { auth_key_id: u64, header: Header, body: []const u8 };
pub const Validation = struct {
    expected_salt: ?u64 = null,
    expected_session: ?u64 = null,
    server_time: u32,
    max_past_time_delta: u32 = 300,
    max_future_time_delta: u32 = 30,
    direction: crypto.kdf.Direction,
};

fn validateMessageId(id: MessageId, direction: crypto.kdf.Direction) Error!void {
    message_ids.validateParity(id, if (direction == .client_to_server) .client else .server) catch return error.InvalidMessageId;
    // MTProto requires client IDs to carry a nonzero fractional timestamp.
    if (direction == .client_to_server and @as(u32, @truncate(id.value)) == 0) return error.InvalidMessageId;
}

fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

/// Offset of the TL body in a packet before encryption.
pub const body_offset = 24 + 32;

/// Only a body staged at this exact offset can skip the copy. Key and random
/// padding must still be disjoint from the entire packet.
pub fn encodeInPlace(id: u64, header: Header, body_len: usize, auth_key: *const [256]u8, direction: crypto.kdf.Direction, random_padding: []const u8, packet: []u8) Error![]const u8 {
    if (packet.len < body_offset or body_len > packet.len - body_offset) return error.NoSpace;
    const view: View = .{ .auth_key_id = id, .header = header, .body = packet[body_offset..][0..body_len] };
    return encodePacket(view, auth_key, direction, random_padding, packet, true);
}

/// Encodes an authenticated encrypted message. The body must be nonempty, 4-byte aligned,
/// and disjoint from output storage. Padding is random data from the caller's secure RNG.
pub fn encode(view: View, auth_key: *const [256]u8, direction: crypto.kdf.Direction, random_padding: []const u8, encrypted_output: []u8) Error![]const u8 {
    return encodePacket(view, auth_key, direction, random_padding, encrypted_output, false);
}

fn encodePacket(view: View, auth_key: *const [256]u8, direction: crypto.kdf.Direction, random_padding: []const u8, encrypted_output: []u8, comptime in_place: bool) Error![]const u8 {
    if (view.auth_key_id == 0 or view.auth_key_id != crypto.kdf.authKeyId(auth_key)) return error.InvalidAuthKeyId;
    if (view.body.len == 0 or view.body.len % 4 != 0 or view.body.len > std.math.maxInt(u32)) return error.InvalidBodyLength;
    if ((!in_place and overlaps(encrypted_output, view.body)) or overlaps(encrypted_output, random_padding) or overlaps(encrypted_output, auth_key)) return error.OverlappingBuffers;
    try validateMessageId(view.header.message_id, direction);
    if (view.header.session_id == 0) return error.InvalidSession;
    if (view.header.sequence_no < 0) return error.InvalidSequence;

    var padding_len = (16 - ((32 + view.body.len) % 16)) % 16;
    if (padding_len < MinPadding) padding_len += 16;
    if (padding_len < MinPadding or padding_len > MaxPadding or random_padding.len < padding_len) return error.InvalidPadding;
    const total_len = 24 + 32 + view.body.len + padding_len;
    if (encrypted_output.len < total_len) return error.NoSpace;

    std.mem.writeInt(u64, encrypted_output[0..8], view.auth_key_id, .little);
    const ciphertext = encrypted_output[24..total_len];
    std.mem.writeInt(u64, ciphertext[0..8], view.header.server_salt, .little);
    std.mem.writeInt(u64, ciphertext[8..16], view.header.session_id, .little);
    std.mem.writeInt(u64, ciphertext[16..24], view.header.message_id.value, .little);
    std.mem.writeInt(i32, ciphertext[24..28], view.header.sequence_no, .little);
    std.mem.writeInt(u32, ciphertext[28..32], @intCast(view.body.len), .little);
    if (!in_place) @memcpy(ciphertext[32 .. 32 + view.body.len], view.body);
    @memcpy(ciphertext[32 + view.body.len ..], random_padding[0..padding_len]);

    const msg_key = crypto.kdf.messageKey(auth_key, ciphertext, direction);
    @memcpy(encrypted_output[8..24], &msg_key);
    var material = crypto.kdf.message(auth_key, msg_key, direction);
    defer material.clear();
    try crypto.ige.encrypt(ciphertext, ciphertext, material.key, material.iv);
    return encrypted_output[0..total_len];
}

fn validPadding(ciphertext_len: usize, message_len: usize) bool {
    if (message_len > ciphertext_len) return false;
    const padding = ciphertext_len - message_len;
    return padding >= MinPadding and padding <= MaxPadding;
}

/// Authenticates before exposing the body. The returned body borrows `output`.
/// On failure, plaintext written to `output` is erased. Input, auth key and output
/// must not overlap; the caller supplies expected connection salt/session as available.
pub fn decode(input: []const u8, auth_key: *const [256]u8, expected_auth_key_id: u64, output: []u8, validation: Validation) Error!View {
    if (input.len < 24 + 32 + MinPadding or input.len % 16 != 8) return error.Truncated;
    const ciphertext_len = input.len - 24;
    if (ciphertext_len > output.len) return error.NoSpace;
    if (overlaps(input, output) or overlaps(output, auth_key)) return error.OverlappingBuffers;
    if (expected_auth_key_id == 0 or expected_auth_key_id != crypto.kdf.authKeyId(auth_key) or std.mem.readInt(u64, input[0..8], .little) != expected_auth_key_id) return error.InvalidAuthKeyId;

    const msg_key: [16]u8 = input[8..24].*;
    const ciphertext = input[24..];
    const plaintext = output[0..ciphertext_len];
    errdefer std.crypto.secureZero(u8, plaintext);
    var material = crypto.kdf.message(auth_key, msg_key, validation.direction);
    defer material.clear();
    try crypto.ige.decrypt(plaintext, ciphertext, material.key, material.iv);

    const calculated = crypto.kdf.messageKey(auth_key, plaintext, validation.direction);
    if (!std.crypto.timing_safe.eql([16]u8, msg_key, calculated)) return error.InvalidMessageKey;

    const server_salt = std.mem.readInt(u64, plaintext[0..8], .little);
    const session_id = std.mem.readInt(u64, plaintext[8..16], .little);
    const message_id = MessageId{ .value = std.mem.readInt(u64, plaintext[16..24], .little) };
    const sequence_no = std.mem.readInt(i32, plaintext[24..28], .little);
    const body_len = std.mem.readInt(u32, plaintext[28..32], .little);
    if (body_len == 0 or body_len % 4 != 0 or body_len > ciphertext_len - 32) return error.InvalidBodyLength;
    const message_len = 32 + @as(usize, body_len);
    if (!validPadding(ciphertext_len, message_len)) return error.InvalidPadding;

    if (validation.expected_salt) |salt| if (salt != server_salt) return error.InvalidSalt;
    if (validation.expected_session) |session| if (session != session_id) return error.InvalidSession;
    if (session_id == 0) return error.InvalidSession;
    try validateMessageId(message_id, validation.direction);
    const seconds: u32 = @truncate(message_id.value >> 32);
    if (seconds > validation.server_time +| validation.max_future_time_delta or seconds +| validation.max_past_time_delta < validation.server_time) return error.InvalidMessageId;
    if (sequence_no < 0) return error.InvalidSequence;

    return .{ .auth_key_id = expected_auth_key_id, .header = .{ .server_salt = server_salt, .session_id = session_id, .message_id = message_id, .sequence_no = sequence_no }, .body = plaintext[32..message_len] };
}
