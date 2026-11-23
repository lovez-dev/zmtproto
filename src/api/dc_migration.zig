//! Bounded multi-DC support: DC address book, authorization transfer and a
//! migration policy that distinguishes redirects from account moves.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const rpc = @import("../mtproto/rpc.zig");
pub const Error = response.Error || error{ InvalidDc, MigrationNotPermitted };
const Limits = response.Limits;

fn has(flags: u32, comptime bit: u5) bool {
    return flags & (@as(u32, 1) << bit) != 0;
}

/// A DC option as reported by `help.getConfig`. `secret` is present only for
/// MTProxy endpoints, which this subset does not support.
pub const DcOption = struct {
    id: i32,
    ip_address: []const u8,
    port: i32,
    static: bool,
    media_only: bool,
    cdn: bool,

    pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!DcOption {
        var r = reader.*;
        if (try r.readInt(u32) != api.constructor_ids.dcOption) return error.UnexpectedConstructor;
        const flags = try r.readInt(u32);
        if (flags & ~@as(u32, 0x45f) != 0) return error.UnknownFlags;
        // MTProxy secrets, TCPO-only and this-port-only endpoints stay out of
        // this plain-TCP subset; refuse instead of silently ignoring them.
        if (has(flags, 2) or has(flags, 5) or has(flags, 10)) return error.UnknownFlags;
        const value: DcOption = .{
            .id = try r.readInt(i32),
            .ip_address = try r.readString(limits.max_string_bytes),
            .port = try r.readInt(i32),
            .static = has(flags, 4),
            .media_only = has(flags, 1),
            .cdn = has(flags, 3),
        };
        if (value.id < 1 or value.id > 5) return error.InvalidDc;
        if (value.port <= 0 or value.port > 65535) return error.InvalidDc;
        if (value.ip_address.len == 0) return error.InvalidDc;
        reader.* = r;
        return value;
    }
};

/// A fixed pool of DC options parsed from one `Vector<DcOption>`. IPv6 and
/// media-only endpoints are retained but never selected for control traffic.
pub const AddressBook = struct {
    options: [8]DcOption = undefined,
    count: u8 = 0,

    pub fn decode(body: []const u8, limits: Limits) Error!AddressBook {
        var r: tl.Reader = .{ .input = body };
        const count = try r.readVectorHeader(limits.max_vector_items);
        if (count > 5) return error.LengthLimit;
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
            if (option.id == dc and !option.cdn and !option.media_only) return option;
        }
        return null;
    }
};

/// `auth.exportedAuthorization#b434e2b8`: the opaque payload that lets another
/// DC adopt the current login without a fresh code.
pub const ExportedAuthorization = struct {
    id: i64,
    bytes: []const u8,

    pub fn decode(body: []const u8, limits: Limits) Error!ExportedAuthorization {
        var r: tl.Reader = .{ .input = body };
        if (try r.readInt(u32) != api.constructor_ids.@"auth.exportedAuthorization") return error.UnexpectedConstructor;
        const value: ExportedAuthorization = .{
            .id = try r.readInt(i64),
            .bytes = try r.readBytes(limits.max_blob_bytes),
        };
        try r.finish();
        if (value.id == 0 or value.bytes.len == 0) return error.InvalidDc;
        return value;
    }
};

/// `auth.exportAuthorization#e5bfffcd`.
pub const ExportAuthorization = struct {
    dc_id: i32,

    pub fn encode(self: ExportAuthorization, writer: *tl.Writer) Error!void {
        if (self.dc_id < 1 or self.dc_id > 5) return error.InvalidDc;
        try writer.writeInt(u32, api.constructor_ids.@"auth.exportAuthorization");
        try writer.writeInt(i32, self.dc_id);
    }
};

/// `auth.importAuthorization#a57a7dad`.
pub const ImportAuthorization = struct {
    id: i64,
    bytes: []const u8,

    pub fn encode(self: ImportAuthorization, writer: *tl.Writer) Error!void {
        if (self.id == 0 or self.bytes.len == 0) return error.InvalidDc;
        if (self.bytes.len > 4096) return error.LengthLimit;
        try writer.writeInt(u32, api.constructor_ids.@"auth.importAuthorization");
        try writer.writeInt(i64, self.id);
        try writer.writeBytes(self.bytes);
    }
};

/// Why the server redirected a request to another DC. These differ in whether
/// the client may simply reconnect or must move the authorization.
pub const Redirect = enum {
    /// PHONE_MIGRATE_X / NETWORK_MIGRATE_X: only during login; reconnect to the
    /// target DC and repeat the request. No authorization exists yet to move.
    login,
    /// FILE_MIGRATE_X: query the file on its owning DC over a fresh encrypted
    /// connection. File keys are never copied between DCs.
    file,
    /// USER_MIGRATE_X: the account association moved; export from the current
    /// DC, import on the target, then repeat the request there.
    user,

    /// Whether this redirect requires `auth.exportAuthorization` on the source
    /// DC followed by `auth.importAuthorization` on the target.
    pub fn requiresTransfer(self: Redirect) bool {
        return self == .user;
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
    // Only USER_MIGRATE requires moving the authorization.
    try std.testing.expect(!probe.run(303, "PHONE_MIGRATE_4").?.reason.requiresTransfer());
    try std.testing.expect(!probe.run(303, "FILE_MIGRATE_2").?.reason.requiresTransfer());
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
