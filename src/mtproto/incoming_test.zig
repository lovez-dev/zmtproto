const std = @import("std");
const incoming = @import("incoming.zig");
const service = @import("service.zig");
const tl = @import("../tl/root.zig");

fn gzip(body: []const u8, output: []u8) ![]const u8 {
    var target = std.Io.Writer.fixed(output);
    var buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var compressor = try std.compress.flate.Compress.Raw.init(&target, &buffer, .gzip);
    try compressor.writer.writeAll(body);
    try compressor.finish();
    return target.buffered();
}

fn wrap(compressed: []const u8, output: []u8) ![]const u8 {
    var writer: tl.Writer = .{ .output = output };
    try writer.writeInt(u32, incoming.gzip_constructor);
    try writer.writeBytes(compressed);
    return writer.written();
}

const updates_too_long = [_]u8{ 0x7e, 0xaf, 0x17, 0xe3 };

test "incoming decodes independent gzip bytes, validates checksum and rejects appended data" {
    // Python gzip.compress(bytes.fromhex('7eaf17e3'), mtime=0).
    const compressed = [_]u8{ 31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 91, 47, 254, 24, 0, 186, 37, 0, 68, 4, 0, 0, 0 };
    var packet: [128]u8 = undefined;
    var storage: [64]u8 = undefined;
    var decoder: incoming.Decoder = .{ .storage = &storage };
    try std.testing.expect((try decoder.decode(try wrap(&compressed, &packet), false)).updates == .too_long);
    try std.testing.expectEqual(@as(usize, 4), decoder.used);

    var corrupt = compressed;
    corrupt[16] ^= 1;
    decoder.used = 0;
    try std.testing.expectError(error.InvalidGzip, decoder.decode(try wrap(&corrupt, &packet), false));
    corrupt = compressed;
    corrupt[20] ^= 1;
    decoder.used = 0;
    try std.testing.expectError(error.InvalidGzip, decoder.decode(try wrap(&corrupt, &packet), false));
    for (0..compressed.len) |end| {
        decoder.used = 0;
        try std.testing.expectError(error.InvalidGzip, decoder.decode(try wrap(compressed[0..end], &packet), false));
    }
    var appended: [25]u8 = undefined;
    @memcpy(appended[0..24], &compressed);
    appended[24] = 0;
    decoder.used = 0;
    try std.testing.expectError(error.InvalidGzip, decoder.decode(try wrap(&appended, &packet), false));
    var doubled: [48]u8 = undefined;
    @memcpy(doubled[0..24], &compressed);
    @memcpy(doubled[24..], &compressed);
    decoder.used = 0;
    try std.testing.expectError(error.InvalidGzip, decoder.decode(try wrap(&doubled, &packet), false));
}

test "incoming limits expansion and nested compression including compressed RPC payloads" {
    var zip_storage: [256]u8 = undefined;
    var first_storage: [256]u8 = undefined;
    const first = try wrap(try gzip(&updates_too_long, &zip_storage), &first_storage);
    var second_storage: [512]u8 = undefined;
    const second = try wrap(try gzip(first, &zip_storage), &second_storage);
    var storage: [1024]u8 = undefined;
    var decoder: incoming.Decoder = .{ .storage = &storage };
    try std.testing.expect((try decoder.decode(second, false)).updates == .too_long);
    decoder = .{ .storage = &storage, .options = .{ .max_gzip_depth = 1 } };
    try std.testing.expectError(error.CompressionDepth, decoder.decode(second, false));
    decoder = .{ .storage = storage[0..3] };
    try std.testing.expectError(error.DecompressionLimit, decoder.decode(first, false));
    decoder = .{ .storage = &storage, .options = .{ .max_decompressed_bytes = 3 } };
    try std.testing.expectError(error.DecompressionLimit, decoder.decode(first, false));
    decoder = .{ .storage = &.{} };
    try std.testing.expectError(error.DecompressionLimit, decoder.decode(first, false));
    decoder = .{ .storage = storage[0..4] };
    try std.testing.expect((try decoder.decode(first, false)).updates == .too_long);

    var result_storage: [512]u8 = undefined;
    const result = try service.encode(.{ .rpc_result = .{ .request_message_id = 4, .result = second } }, &result_storage, .{});
    var third_storage: [768]u8 = undefined;
    var zip_large: [768]u8 = undefined;
    const third = try wrap(try gzip(result, &zip_large), &third_storage);
    decoder = .{ .storage = &storage };
    try std.testing.expectError(error.CompressionDepth, decoder.decode(third, false));
    decoder = .{ .storage = &storage, .options = .{ .max_gzip_depth = 3 } };
    const decoded = (try decoder.decode(third, false)).rpc_result;
    try std.testing.expectEqual(@as(u64, 4), decoded.request_message_id);
    try std.testing.expectEqualSlices(u8, &updates_too_long, decoded.result);
}

test "incoming bounds CPU expansion and refuses unsupported decoded objects" {
    var expansion: [65536]u8 = @splat(0);
    var compressed: [66000]u8 = undefined;
    var target = std.Io.Writer.fixed(&compressed);
    var buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var compressor = try std.compress.flate.Compress.init(&target, &buffer, .gzip, .default);
    try compressor.writer.writeAll(&expansion);
    try compressor.finish();
    var packet: [66008]u8 = undefined;
    var storage: [1024]u8 = undefined;
    var decoder: incoming.Decoder = .{ .storage = &storage };
    try std.testing.expectError(error.DecompressionLimit, decoder.decode(try wrap(target.buffered(), &packet), false));
    decoder = .{ .storage = &storage };
    try std.testing.expectError(error.UnsupportedConstructor, decoder.decode(&.{ 0, 0, 0, 0 }, false));
    try std.testing.expectError(error.InvalidBodyLength, decoder.decode(&.{ 1, 2, 3 }, false));
}

test "malformed gzip streams remain bounded and return errors for deterministic random input" {
    var rng = std.Random.DefaultPrng.init(0x73f1f8dc3072cfa1);
    var bytes: [128]u8 = undefined;
    var packet: [144]u8 = undefined;
    var storage: [1024]u8 = undefined;
    for (0..512) |index| {
        rng.random().bytes(&bytes);
        var decoder: incoming.Decoder = .{ .storage = &storage, .options = .{ .max_gzip_depth = 2 } };
        const body = try wrap(bytes[0 .. index % bytes.len], &packet);
        if (decoder.decode(body, false)) |_| return error.AcceptedRandomGzip else |_| {}
        try std.testing.expect(decoder.used <= storage.len);
    }
}
