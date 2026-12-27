//! Authenticated payload decoding with caller-provided decompression storage.

const std = @import("std");
const tl = @import("../tl/root.zig");
const service = @import("service.zig");
const api = @import("../api/generated.zig");

pub const Error = service.Error || api.ResponseError || error{ InvalidGzip, DecompressionLimit, CompressionDepth };
pub const gzip_constructor: u32 = 0x3072cfa1;
pub const Options = struct {
    response_limits: api.ResponseLimits = .{},
    max_decompressed_bytes: usize = 1024 * 1024,
    max_gzip_depth: u8 = 2,
};

pub const Message = union(enum) {
    ping: u64,
    pong: service.Pong,
    msgs_ack: service.Ids,
    new_session_created: service.NewSession,
    bad_msg_notification: service.BadMessage,
    bad_server_salt: service.BadSalt,
    get_future_salts: u32,
    future_salts: service.FutureSalts,
    msg_container: service.Container,
    rpc_result: service.RpcResult,
    updates: api.updates.Updates,
};

pub fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    return @intFromPtr(a.ptr) < @intFromPtr(b.ptr) + b.len and @intFromPtr(b.ptr) < @intFromPtr(a.ptr) + a.len;
}

/// One decoder per packet. Plaintext and storage must be disjoint. Returned views
/// retain either plaintext or storage; consume all events before reusing either.
/// used counts all expanded bytes, including intermediate nested gzip objects.
pub const Decoder = struct {
    storage: []u8,
    used: usize = 0,
    limits: service.Limits = .{},
    options: Options = .{},
    container_gzip_depth: u8 = 0,

    const Expanded = struct { body: []const u8, depth: u8 };

    fn unpack(self: *Decoder, input: []const u8, depth: u8) Error!Expanded {
        var body = input;
        var nesting = depth;
        while (true) {
            if (body.len < 4 or body.len % 4 != 0) return error.InvalidBodyLength;
            if (body.len > self.limits.max_body_bytes) return error.LengthLimit;
            if (std.mem.readInt(u32, body[0..4], .little) != gzip_constructor) return .{ .body = body, .depth = nesting };
            if (nesting >= self.options.max_gzip_depth) return error.CompressionDepth;
            nesting += 1;
            var reader: tl.Reader = .{ .input = body, .position = 4 };
            const compressed = try reader.readBytes(self.limits.max_body_bytes);
            try reader.finish();
            const end = @min(self.storage.len, self.options.max_decompressed_bytes);
            if (self.used >= end) return error.DecompressionLimit;
            var source = std.Io.Reader.fixed(compressed);
            var target = std.Io.Writer.fixed(self.storage[self.used..end]);
            // Direct mode keeps the history in the bounded output buffer.
            var inflater = std.compress.flate.Decompress.init(&source, .gzip, &.{});
            _ = inflater.reader.streamRemaining(&target) catch |err| switch (err) {
                error.WriteFailed => return error.DecompressionLimit,
                error.ReadFailed => return error.InvalidGzip,
            };
            // The inflater records the footer; checksum validation is the caller's responsibility.
            const expanded = target.buffered();
            const footer = inflater.container_metadata.gzip;
            if (footer.crc != std.hash.Crc32.hash(expanded) or footer.count != expanded.len) return error.InvalidGzip;
            // The fixed reader tracks consumed bytes without an external lookahead buffer.
            if (source.seek != compressed.len) return error.InvalidGzip;
            body = expanded;
            self.used += body.len;
        }
    }

    pub fn decode(self: *Decoder, input: []const u8, inner: bool) Error!Message {
        const expanded = try self.unpack(input, if (inner) self.container_gzip_depth else 0);
        const body = expanded.body;
        const tag = std.mem.readInt(u32, body[0..4], .little);
        if (api.updates.Updates.isConstructor(tag)) return .{ .updates = try api.updates.Updates.decode(body, self.options.response_limits) };
        if (inner and tag == 0x73f1f8dc) return error.NestedContainer;
        const decoded = try service.decodeEnvelope(body, self.limits);
        if (decoded == .msg_container) self.container_gzip_depth = expanded.depth;
        if (decoded == .rpc_result) {
            var result = decoded.rpc_result;
            result.result = (try self.unpack(result.result, expanded.depth)).body;
            return .{ .rpc_result = result };
        }
        return switch (decoded) {
            inline else => |value, kind| @unionInit(Message, @tagName(kind), value),
        };
    }
};
