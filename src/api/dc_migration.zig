//! Bounded multi-DC support: DC address book, authorization transfer and a
//! migration policy that distinguishes redirects from account moves.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const rpc = @import("../mtproto/rpc.zig");
pub const Error = response.Error || error{ InvalidDc, MigrationNotPermitted };
const Limits = response.Limits;

/// A DC option as reported by `help.getConfig`. `secret` is present only for
/// MTProxy endpoints, which this subset does not support.
pub const DcOption = struct {
    id: i32,
    ip_address: []const u8,
    port: i32,
    static: bool,
    media_only: bool,
    cdn: bool,
    ipv6: bool = false,
    tcpo_only: bool = false,
    this_port_only: bool = false,
    proxy_only: bool = false,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!DcOption {
        var r = reader.*;
        const decoded = try api.full.DcOption.decodePrefix(&r, limits);
        const value: DcOption = .{
            .id = decoded.id,
            .ip_address = decoded.ip_address,
            .port = decoded.port,
            .static = decoded.static,
            .media_only = decoded.media_only,
            .cdn = decoded.cdn,
            .ipv6 = decoded.ipv6,
            .tcpo_only = decoded.tcpo_only,
            .this_port_only = decoded.this_port_only,
            .proxy_only = decoded.secret != null,
        };
        if (value.id < 1) return error.InvalidDc;
        if (value.port <= 0 or value.port > 65535) return error.InvalidDc;
        if (value.ip_address.len == 0) return error.InvalidDc;
        reader.* = r;
        return value;
    }
};

/// A fixed pool of DC options parsed from one `Vector<DcOption>`. IPv6 and
/// media-only endpoints are retained but never selected for control traffic.
pub const AddressBook = struct {
    options: [64]DcOption = undefined,
    count: u8 = 0,

    pub fn decode(body: []const u8, limits: Limits) Error!AddressBook {
        var r: tl.Reader = .{ .input = body };
        const count = try r.readVectorHeader(limits.max_vector_items);
        if (count > 64) return error.LengthLimit;
        var book: AddressBook = .{};
        for (0..count) |_| {
            book.options[book.count] = try DcOption.decodePrefix(&r, limits);
            book.count += 1;
        }
        try r.finish();
        return book;
    }

    /// First option for `dc` that is suitable for control traffic.
    pub fn primary(self: AddressBook, dc: i32) ?DcOption {
        for (self.options[0..self.count]) |option| {
            if (option.id == dc and !option.cdn and !option.media_only and !option.proxy_only) return option;
        }
        return null;
    }
};
/// Owned CDN trust material, decoded only from an authenticated help.getCdnConfig
/// result. Each key is scoped to its DC; never fall back to main-DC RSA keys.
pub const CdnKeys = struct {
    entries: [16]struct { dc: i32, key: @import("../crypto/rsa.zig").PublicKey } = undefined,
    count: usize = 0,

    pub fn decode(body: []const u8) !CdnKeys {
        const config = try api.full.CdnConfig.decode(body, .{ .max_vector_items = 16 });
        var result: CdnKeys = .{};
        var iterator = config.public_keys.iterator();
        while (try iterator.next()) |entry| {
            if (entry.dc_id <= 0) return error.InvalidDc;
            result.entries[result.count] = .{ .dc = entry.dc_id, .key = try parseRsaPem(entry.public_key) };
            result.count += 1;
        }
        return result;
    }

    pub fn forDc(self: *const CdnKeys, dc: i32, output: []@import("../crypto/rsa.zig").PublicKey) ![]const @import("../crypto/rsa.zig").PublicKey {
        var count: usize = 0;
        for (self.entries[0..self.count]) |entry| {
            if (entry.dc != dc) continue;
            if (count == output.len) return error.LengthLimit;
            output[count] = entry.key;
            count += 1;
        }
        if (count == 0) return error.UntrustedServerKey;
        return output[0..count];
    }
};

/// Strict PKCS#1 RSA PUBLIC KEY parser. Bounded DER, positive canonical INTEGERs,
/// 2048-bit modulus and supported exponent are validated before returning.
pub fn parseRsaPem(pem: []const u8) !@import("../crypto/rsa.zig").PublicKey {
    const begin = "-----BEGIN RSA PUBLIC KEY-----";
    const end = "-----END RSA PUBLIC KEY-----";
    const trimmed = std.mem.trim(u8, pem, " \t\r\n");
    if (!std.mem.startsWith(u8, trimmed, begin) or !std.mem.endsWith(u8, trimmed, end)) return error.InvalidPublicKey;
    if (trimmed.len < begin.len + end.len) return error.InvalidPublicKey;
    var base64: [512]u8 = undefined;
    var count: usize = 0;
    for (trimmed[begin.len .. trimmed.len - end.len]) |byte| {
        if (std.ascii.isWhitespace(byte)) continue;
        if (count == base64.len) return error.LengthLimit;
        base64[count] = byte;
        count += 1;
    }
    const decoder = std.base64.standard.Decoder;
    const length = try decoder.calcSizeForSlice(base64[0..count]);
    var storage: [384]u8 = undefined;
    if (length > storage.len) return error.LengthLimit;
    try decoder.decode(storage[0..length], base64[0..count]);
    var outer = Der{ .bytes = storage[0..length] };
    var inner = Der{ .bytes = try outer.element(0x30) };
    if (outer.bytes.len != 0) return error.InvalidPublicKey;
    const modulus = try inner.element(0x02);
    const exponent = try inner.element(0x02);
    if (inner.bytes.len != 0 or modulus.len != 257 or modulus[0] != 0 or modulus[1] & 0x80 == 0) return error.InvalidPublicKey;
    if (exponent.len == 0 or exponent.len > 4 or exponent[0] == 0 or exponent[0] & 0x80 != 0) return error.InvalidPublicKey;
    var key: @import("../crypto/rsa.zig").PublicKey = .{ .modulus = undefined, .exponent = 0 };
    @memcpy(&key.modulus, modulus[1..]);
    for (exponent) |byte| key.exponent = (key.exponent << 8) | byte;
    try key.validate();
    return key;
}

const Der = struct {
    bytes: []const u8,
    fn element(self: *Der, tag: u8) ![]const u8 {
        if (self.bytes.len < 2 or self.bytes[0] != tag) return error.InvalidPublicKey;
        var offset: usize = 2;
        var length: usize = self.bytes[1];
        if (length & 0x80 != 0) {
            const octets = length & 0x7f;
            if (octets == 0 or octets > 2 or self.bytes.len < offset + octets or self.bytes[offset] == 0) return error.InvalidPublicKey;
            length = 0;
            for (self.bytes[offset..][0..octets]) |byte| length = (length << 8) | byte;
            if (length < 128) return error.InvalidPublicKey;
            offset += octets;
        }
        if (length > self.bytes.len - offset) return error.InvalidPublicKey;
        const value = self.bytes[offset..][0..length];
        self.bytes = self.bytes[offset + length ..];
        return value;
    }
};

/// `auth.exportedAuthorization#b434e2b8`: the opaque payload that lets another
/// DC adopt the current login without a fresh code.
pub const ExportedAuthorization = struct {
    id: i64,
    bytes: []const u8,

    pub fn decode(body: []const u8, limits: Limits) Error!ExportedAuthorization {
        const decoded = try api.full.AuthExportedAuthorization.decode(body, limits);
        const value: ExportedAuthorization = .{ .id = decoded.id, .bytes = decoded.bytes };
        if (value.id == 0 or value.bytes.len == 0) return error.InvalidDc;
        return value;
    }
};

/// `auth.exportAuthorization#e5bfffcd`.
pub const ExportAuthorization = struct {
    dc_id: i32,

    pub fn encode(self: ExportAuthorization, writer: *tl.Writer) Error!void {
        if (self.dc_id < 1 or self.dc_id > 5) return error.InvalidDc;
        try (api.full.AuthExportAuthorization{ .dc_id = self.dc_id }).encode(writer);
    }
};

/// `auth.importAuthorization#a57a7dad`.
pub const ImportAuthorization = struct {
    id: i64,
    bytes: []const u8,

    pub fn encode(self: ImportAuthorization, writer: *tl.Writer) Error!void {
        if (self.id == 0 or self.bytes.len == 0) return error.InvalidDc;
        if (self.bytes.len > 4096) return error.LengthLimit;
        try (api.full.AuthImportAuthorization{ .id = self.id, .bytes = self.bytes }).encode(writer);
    }
};

/// Why the server redirected a request to another DC. These differ in whether
/// the client may simply reconnect or must move the authorization.
pub const Redirect = enum {
    /// PHONE_MIGRATE_X / NETWORK_MIGRATE_X: only during login; reconnect to the
    /// target DC and repeat the request. No authorization exists yet to move.
    login,
    /// FILE_MIGRATE_X: query the file on its owning DC over a fresh encrypted
    /// connection and import account authorization from the control DC. The
    /// transport auth key stays private to its own DC.
    file,
    /// USER_MIGRATE_X: the account association moved; export from the current
    /// DC, import on the target, then repeat the request there.
    user,

    /// Whether this redirect requires `auth.exportAuthorization` on the source
    /// DC followed by `auth.importAuthorization` on the target.
    pub fn requiresTransfer(self: Redirect) bool {
        return self != .login;
    }
};

pub const Migration = struct {
    dc: i32,
    reason: Redirect,
};

/// Maps a 303 RPC error string to a redirect kind and target DC. Returns null
/// for any other error, so callers can treat this as the only migration source.
pub fn classify(failure: rpc.RpcError) ?Migration {
    if (failure.code != 303) return null;
    const pairs = [_]struct { prefix: []const u8, reason: Redirect }{
        .{ .prefix = "PHONE_MIGRATE_", .reason = .login },
        .{ .prefix = "NETWORK_MIGRATE_", .reason = .login },
        .{ .prefix = "FILE_MIGRATE_", .reason = .file },
        .{ .prefix = "USER_MIGRATE_", .reason = .user },
    };
    for (pairs) |pair| {
        if (!std.mem.startsWith(u8, failure.message, pair.prefix)) continue;
        const dc = std.fmt.parseInt(i32, failure.message[pair.prefix.len..], 10) catch return null;
        if (dc < 1 or dc > 5) return null;
        return .{ .dc = dc, .reason = pair.reason };
    }
    return null;
}

test "export and import authorization requests encode with DC bounds" {
    var storage: [64]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try (ExportAuthorization{ .dc_id = 2 }).encode(&w);
    const expected = [_]u8{ 0xcd, 0xff, 0xbf, 0xe5, 2, 0, 0, 0 };
    try std.testing.expectEqualSlices(u8, &expected, try w.written());
    w.position = 0;
    try std.testing.expectError(error.InvalidDc, (ExportAuthorization{ .dc_id = 9 }).encode(&w));
    try std.testing.expectError(error.InvalidDc, (ImportAuthorization{ .id = 0, .bytes = "x" }).encode(&w));
}

test "exported authorization decodes and rejects empty payloads" {
    var storage: [64]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, api.constructor_ids.@"auth.exportedAuthorization");
    try w.writeInt(i64, 42);
    try w.writeBytes("token");
    const value = try ExportedAuthorization.decode(try w.written(), .{});
    try std.testing.expectEqual(@as(i64, 42), value.id);
    try std.testing.expectEqualStrings("token", value.bytes);
    try std.testing.expectError(error.UnexpectedConstructor, ExportedAuthorization.decode(&.{ 1, 2, 3, 4 }, .{}));
}

test "303 redirect strings classify into login, file and user migrations" {
    const probe = struct {
        fn run(code: i32, message: []const u8) ?Migration {
            return classify(.{ .code = code, .message = message });
        }
    };
    try std.testing.expectEqual(Redirect.login, probe.run(303, "PHONE_MIGRATE_4").?.reason);
    try std.testing.expectEqual(@as(i32, 4), probe.run(303, "PHONE_MIGRATE_4").?.dc);
    try std.testing.expectEqual(Redirect.login, probe.run(303, "NETWORK_MIGRATE_1").?.reason);
    try std.testing.expectEqual(Redirect.file, probe.run(303, "FILE_MIGRATE_2").?.reason);
    try std.testing.expectEqual(Redirect.user, probe.run(303, "USER_MIGRATE_5").?.reason);
    // Authorized media queries and account migration both transfer account auth.
    try std.testing.expect(!probe.run(303, "PHONE_MIGRATE_4").?.reason.requiresTransfer());
    try std.testing.expect(probe.run(303, "FILE_MIGRATE_2").?.reason.requiresTransfer());
    try std.testing.expect(probe.run(303, "USER_MIGRATE_5").?.reason.requiresTransfer());
    // Out-of-range and non-303 errors stay unmigratable.
    try std.testing.expect(probe.run(303, "PHONE_MIGRATE_9") == null);
    try std.testing.expect(probe.run(400, "PHONE_MIGRATE_4") == null);
    try std.testing.expect(probe.run(303, "FLOOD_WAIT_4") == null);
}

test "address book selects a usable control endpoint per DC" {
    var storage: [256]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeVectorHeader(3);
    // DC 1 cdn endpoint must never be chosen for control traffic.
    for ([_]u32{ api.constructor_ids.dcOption, 1 << 3, 1 }) |word| try w.writeInt(u32, word);
    try w.writeString("149.154.175.50");
    try w.writeInt(i32, 443);
    // DC 1 plain endpoint.
    for ([_]u32{ api.constructor_ids.dcOption, 0, 1 }) |word| try w.writeInt(u32, word);
    try w.writeString("149.154.175.53");
    try w.writeInt(i32, 443);
    // DC 2 plain endpoint.
    for ([_]u32{ api.constructor_ids.dcOption, 0, 2 }) |word| try w.writeInt(u32, word);
    try w.writeString("149.154.167.51");
    try w.writeInt(i32, 443);
    const book = try AddressBook.decode(try w.written(), .{});
    try std.testing.expectEqual(@as(u8, 3), book.count);
    try std.testing.expectEqualStrings("149.154.175.53", book.primary(1).?.ip_address);
    try std.testing.expectEqual(@as(i32, 443), book.primary(2).?.port);
    try std.testing.expect(book.primary(3) == null);
}
