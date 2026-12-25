//! Synthetic inputs for the opt-in media probe. Each send requires its own empty
//! private directory; the caller owns cleanup of both the sample and checkpoints.
const std = @import("std");
const Session = @import("zmtproto_mox").Session;
const InputPeer = @import("zmtproto").api.messages.InputPeer;
const Sha256 = std.crypto.hash.sha2.Sha256;

const document_name = "zmtproto-sample.txt";
const photo_name = "zmtproto-gradient.png";
const Block = [16][64]u8;
const block_count = 270;
pub const document_size = block_count * @sizeOf(Block);

// Number the blocks so a reordered or duplicated upload part changes the digest.
fn documentBlock(index: usize) Block {
    var line: [64]u8 = undefined;
    const text = std.fmt.bufPrint(
        &line,
        "zmtproto / document transfer sample / testing block {d:0>3} of 270.\n",
        .{index + 1},
    ) catch unreachable;
    std.debug.assert(text.len == line.len);
    return @splat(line);
}

pub fn documentDigest() [32]u8 {
    var hash = Sha256.init(.{});
    for (0..block_count) |i| hash.update(std.mem.asBytes(&documentBlock(i)));
    return hash.finalResult();
}

fn createDocument(io: std.Io, dir: std.Io.Dir) !std.Io.File {
    const file = try dir.createFile(io, document_name, .{ .exclusive = true, .read = true });
    errdefer file.close(io);
    for (0..block_count) |i| try file.writeStreamingAll(io, std.mem.asBytes(&documentBlock(i)));
    try file.sync(io);
    return file;
}

pub fn sendDocument(
    session: *Session,
    io: std.Io,
    dir: std.Io.Dir,
    peer: InputPeer,
    until: u64,
) !i32 {
    const file = try createDocument(io, dir);
    defer file.close(io);
    return session.sendDocument(.{
        .state_dir = dir,
        .peer = peer,
        .part_size = 256 * 1024,
    }, .{
        .file = file,
        .name = document_name,
        .caption = "zmtproto document test",
        .kind = .{ .document = .{ .mime_type = "text/plain" } },
    }, until);
}

fn chunk(writer: *std.Io.Writer, tag: *const [4]u8, data: []const u8) !void {
    try writer.writeInt(u32, @intCast(data.len), .big);
    const start = writer.end;
    try writer.writeAll(tag);
    try writer.writeAll(data);
    try writer.writeInt(u32, std.hash.Crc32.hash(writer.buffered()[start..]), .big);
}

const Gradient = enum {
    original,
    inverted,

    fn name(self: Gradient) []const u8 {
        return switch (self) {
            .original => photo_name,
            .inverted => "zmtproto-inverted.png",
        };
    }
};

fn createPhoto(io: std.Io, dir: std.Io.Dir, gradient: Gradient) !std.Io.File {
    // RGB8 with one filter byte per scanline. The entire image fits in one
    // stored DEFLATE block, so no compression workspace or image library is needed.
    const side = 128;
    var scanlines: [side * (1 + side * 3)]u8 = undefined;
    var compressed: [50 * 1024]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&compressed);
    var zlib = try std.compress.flate.Compress.Raw.init(&stream, &scanlines, .zlib);
    const mask: u8 = if (gradient == .inverted) 0xff else 0;
    for (0..side) |y| {
        try zlib.writer.writeByte(0);
        for (0..side) |x| {
            try zlib.writer.writeAll(&.{
                @as(u8, @intCast(2 * x)) ^ mask,
                @as(u8, @intCast(2 * y)) ^ mask,
                @as(u8, @intCast(255 - x - y)) ^ mask,
            });
        }
    }
    try zlib.finish();

    var png: [50 * 1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&png);
    try writer.writeAll("\x89PNG\r\n\x1a\n");
    try chunk(&writer, "IHDR", &.{ 0, 0, 0, side, 0, 0, 0, side, 8, 2, 0, 0, 0 });
    try chunk(&writer, "IDAT", stream.buffered());
    try chunk(&writer, "IEND", &.{});

    const file = try dir.createFile(io, gradient.name(), .{ .exclusive = true, .read = true });
    errdefer file.close(io);
    try file.writeStreamingAll(io, writer.buffered());
    try file.sync(io);
    return file;
}

pub fn sendPhoto(
    session: *Session,
    io: std.Io,
    dir: std.Io.Dir,
    peer: InputPeer,
    until: u64,
) !i32 {
    const file = try createPhoto(io, dir, .original);
    defer file.close(io);
    return session.sendPhoto(.{ .state_dir = dir, .peer = peer }, .{
        .file = file,
        .name = photo_name,
        .caption = "zmtproto gradient test",
        .kind = .{ .photo = .{} },
    }, until);
}

/// Send both gradients together and return the confirmed IDs in input order.
pub fn sendAlbum(
    session: *Session,
    io: std.Io,
    dir: std.Io.Dir,
    peer: InputPeer,
    until: u64,
) ![2]i32 {
    const first = try createPhoto(io, dir, .original);
    defer first.close(io);
    const second = try createPhoto(io, dir, .inverted);
    defer second.close(io);

    const receipt = try session.sendAlbum(.{ .state_dir = dir, .peer = peer }, &.{
        .{
            .file = first,
            .name = Gradient.original.name(),
            .caption = "zmtproto album test",
            .kind = .{ .photo = .{} },
        },
        .{
            .file = second,
            .name = Gradient.inverted.name(),
            .kind = .{ .photo = .{} },
        },
    }, until);
    return albumIds(receipt.ids());
}

fn albumIds(ids: []const i32) ![2]i32 {
    if (ids.len != 2 or ids[0] <= 0 or ids[1] <= 0 or ids[0] == ids[1])
        return error.InvalidAlbumReceipt;
    return ids[0..2].*;
}

const testing = std.testing;

test "sample document matches the independent download digest and cannot overwrite a file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try createDocument(testing.io, tmp.dir);
    file.close(testing.io);
    try testing.expectError(error.PathAlreadyExists, createDocument(testing.io, tmp.dir));

    const bytes = try tmp.dir.readFileAlloc(
        testing.io,
        document_name,
        testing.allocator,
        .limited(document_size + 1),
    );
    defer testing.allocator.free(bytes);
    try testing.expectEqual(270 * 1024, bytes.len);
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    try testing.expectEqualSlices(u8, &documentDigest(), &digest);
    try testing.expectEqualStrings(
        "2fa5a9a899e90437a369939d5bd2730ac46db49692c1cf92b2df125d7cacc38b",
        &std.fmt.bytesToHex(digest, .lower),
    );
}

test "sample photo matches the independently decoded 128x128 RGB PNG" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try createPhoto(testing.io, tmp.dir, .original);
    file.close(testing.io);
    try testing.expectError(error.PathAlreadyExists, createPhoto(testing.io, tmp.dir, .original));

    const bytes = try tmp.dir.readFileAlloc(
        testing.io,
        photo_name,
        testing.allocator,
        .limited(50 * 1024),
    );
    defer testing.allocator.free(bytes);
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    try testing.expectEqualStrings(
        "fb82479bc05f9f5fc4ab46c16218704a6d948ae8780dc527a62f0b6b4911cd9c",
        &std.fmt.bytesToHex(digest, .lower),
    );
}

test "album gradients produce two distinct PNGs in one directory" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var hashes: [2][32]u8 = undefined;
    for ([_]Gradient{ .original, .inverted }, &hashes) |gradient, *hash| {
        const file = try createPhoto(testing.io, tmp.dir, gradient);
        file.close(testing.io);
        const bytes = try tmp.dir.readFileAlloc(
            testing.io,
            gradient.name(),
            testing.allocator,
            .limited(50 * 1024),
        );
        defer testing.allocator.free(bytes);
        try testing.expect(std.mem.startsWith(u8, bytes, "\x89PNG\r\n\x1a\n"));
        Sha256.hash(bytes, hash, .{});
    }
    try testing.expect(!std.mem.eql(u8, &hashes[0], &hashes[1]));
}

test "album receipts require exactly two distinct positive IDs and preserve order" {
    try testing.expectEqual([2]i32{ 72, 71 }, try albumIds(&.{ 72, 71 }));
    try testing.expectError(error.InvalidAlbumReceipt, albumIds(&.{71}));
    try testing.expectError(error.InvalidAlbumReceipt, albumIds(&.{ 71, 72, 73 }));
    try testing.expectError(error.InvalidAlbumReceipt, albumIds(&.{ 71, 71 }));
    try testing.expectError(error.InvalidAlbumReceipt, albumIds(&.{ 0, 71 }));
    try testing.expectError(error.InvalidAlbumReceipt, albumIds(&.{ 71, -1 }));
}
