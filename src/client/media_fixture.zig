//! One-part uploads and media sends on the encrypted session loopback connection.
const std = @import("std");
const zmt = @import("zmtproto");
const integration = @import("zmtproto_mox");
const full = zmt.api.full;
const tags = zmt.api.constructor_ids;
const Writer = zmt.tl.Writer;
const testing = std.testing;

const Sample = struct {
    name: []const u8,
    bytes: []const u8,
    caption: []const u8,
    document: bool = false,

    fn open(self: Sample, dir: std.Io.Dir) !integration.media.Item {
        const file = try dir.createFile(testing.io, self.name, .{ .read = true });
        errdefer file.close(testing.io);
        try file.writeStreamingAll(testing.io, self.bytes);
        try file.sync(testing.io);
        return .{
            .file = file,
            .name = self.name,
            .caption = self.caption,
            .kind = if (self.document) .{ .document = .{} } else .{ .photo = .{} },
        };
    }

    fn checkUpload(self: Sample, media: full.InputMedia) !void {
        const input = if (self.document) blk: {
            try testing.expect(media == .inputMediaUploadedDocument);
            const doc = media.inputMediaUploadedDocument;
            try testing.expect(doc.force_file and doc.thumb == null);
            try testing.expectEqualStrings("application/octet-stream", doc.mime_type);
            var attributes = doc.attributes.iterator();
            const attribute = try attributes.next() orelse return error.MissingFileName;
            try testing.expect(attribute == .documentAttributeFilename);
            const name = attribute.documentAttributeFilename.file_name;
            try testing.expectEqualStrings(self.name, name);
            try testing.expect(try attributes.next() == null);
            break :blk doc.file;
        } else blk: {
            try testing.expect(media == .inputMediaUploadedPhoto);
            break :blk media.inputMediaUploadedPhoto.file;
        };
        try testing.expect(input == .inputFile);
        const file = input.inputFile;
        try testing.expect(file.id != 0 and file.parts == 1);
        try testing.expectEqualStrings(self.name, file.name);
        var digest: [16]u8 = undefined;
        std.crypto.hash.Md5.hash(self.bytes, &digest, .{});
        try testing.expectEqualStrings(&std.fmt.bytesToHex(digest, .lower), file.md5_checksum);
    }
};

const photo: Sample = .{ .name = "test.jpg", .bytes = "image", .caption = "photo" };
const document: Sample = .{
    .name = "test.bin",
    .bytes = "file\x00data",
    .caption = "document",
    .document = true,
};
const album = [_]Sample{
    .{ .name = "first.jpg", .bytes = "first", .caption = "one" },
    .{ .name = "second.jpg", .bytes = "second", .caption = "two" },
};
const photo_ids = [_]i64{ 901, 902 };
const Step = union(enum) { part: Sample, single: Sample, resolve: usize, multi };
const steps = [_]Step{
    .{ .part = photo },
    .{ .single = photo },
    .{ .part = document },
    .{ .single = document },
    .{ .part = album[0] },
    .{ .part = album[1] },
    .{ .resolve = 0 },
    .{ .resolve = 1 },
    .multi,
};
pub const count: usize = steps.len;

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    if (index >= count) return error.UnexpectedMediaRequest;
    switch (steps[index]) {
        .part => |sample| {
            const query = try full.UploadSaveFilePart.decode(body, .{});
            try testing.expect(query.file_id != 0 and query.file_part == 0);
            try testing.expectEqualSlices(u8, sample.bytes, query.bytes);
            try writer.writeInt(u32, 0x997275b5); // boolTrue
        },
        .single => |sample| {
            const query = try full.MessagesSendMedia.decode(body, .{});
            try testing.expect(query.peer == .inputPeerSelf and !query.silent);
            try testing.expect(query.random_id != 0);
            try testing.expectEqualStrings(sample.caption, query.message);
            try sample.checkUpload(query.media);
            const id: i32 = if (sample.document) 57 else 56;
            const pts: i32 = if (sample.document) 18 else 17;
            try writer.writeInt(u32, tags.updateShortSentMessage);
            for ([_]i32{ 2, id, pts, 1, 1005 }) |value| try writer.writeInt(i32, value);
        },
        .resolve => |i| {
            const query = try full.MessagesUploadMedia.decode(body, .{});
            try testing.expect(query.peer == .inputPeerSelf);
            try album[i].checkUpload(query.media);
            const result: full.MessageMedia = .{ .messageMediaPhoto = .{
                .flags = 1,
                .photo = .{ .photo = .{
                    .flags = 0,
                    .id = photo_ids[i],
                    .access_hash = 42,
                    .file_reference = album[i].name,
                    .date = 1005,
                    .sizes = try full.Vector(full.PhotoSize).fromSlice(&.{}, .{}),
                    .dc_id = 2,
                } },
            } };
            try result.encode(writer);
        },
        .multi => try answerAlbum(body, writer),
    }
}

fn answerAlbum(body: []const u8, writer: *Writer) !void {
    const query = try full.MessagesSendMultiMedia.decode(body, .{});
    try testing.expect(query.peer == .inputPeerSelf and !query.silent);
    var singles = query.multi_media.iterator();
    var random_ids: [album.len]i64 = undefined;
    for (album, photo_ids, &random_ids) |sample, id, *random_id| {
        const item = try singles.next() orelse return error.MissingAlbumItem;
        try testing.expectEqualStrings(sample.caption, item.message);
        try testing.expect(item.media == .inputMediaPhoto);
        try testing.expect(item.media.inputMediaPhoto.id == .inputPhoto);
        const reference = item.media.inputMediaPhoto.id.inputPhoto;
        try testing.expect(reference.id == id and reference.access_hash == 42);
        try testing.expectEqualStrings(sample.name, reference.file_reference);
        try testing.expect(item.random_id != 0);
        random_id.* = item.random_id;
    }
    try testing.expect(try singles.next() == null);
    try testing.expect(random_ids[0] != random_ids[1]);

    // Wire order is deliberately opposite to the requested album order.
    try writer.writeInt(u32, tags.updates);
    try writer.writeVectorHeader(2);
    for ([_]i32{ 59, 58 }, [_]i64{ random_ids[1], random_ids[0] }) |id, random_id| {
        try writer.writeInt(u32, tags.updateMessageID);
        try writer.writeInt(i32, id);
        try writer.writeInt(i64, random_id);
    }
    try writer.writeVectorHeader(0);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, 1005);
    try writer.writeInt(i32, 4);
}

pub fn exercise(session: anytype, deadline: u64) !void {
    var sources = testing.tmpDir(.{});
    defer sources.cleanup();
    var photo_state = testing.tmpDir(.{ .iterate = true });
    defer photo_state.cleanup();
    var document_state = testing.tmpDir(.{ .iterate = true });
    defer document_state.cleanup();
    var album_state = testing.tmpDir(.{ .iterate = true });
    defer album_state.cleanup();

    const image = try photo.open(sources.dir);
    defer image.file.close(testing.io);
    const doc = try document.open(sources.dir);
    defer doc.file.close(testing.io);
    const options: integration.media.Options = .{ .peer = .self, .state_dir = photo_state.dir };
    try testing.expectError(error.InvalidMedia, session.sendPhoto(options, doc, deadline));
    try testing.expectError(error.InvalidMedia, session.sendDocument(options, image, deadline));
    try testing.expectError(
        error.InvalidAlbumSize,
        session.sendAlbum(options, &.{image}, deadline),
    );

    try testing.expectEqual(@as(i32, 56), try session.sendPhoto(options, image, deadline));
    // The cached receipt must not generate a second upload, send or notification.
    try testing.expectEqual(@as(i32, 56), try session.sendPhoto(options, image, deadline));

    const sent = try session.sendDocument(.{
        .peer = .self,
        .state_dir = document_state.dir,
    }, doc, deadline);
    try testing.expectEqual(@as(i32, 57), sent);

    const first = try album[0].open(sources.dir);
    defer first.file.close(testing.io);
    const second = try album[1].open(sources.dir);
    defer second.file.close(testing.io);
    const items = [_]integration.media.Item{ first, second };
    const receipt = try session.sendAlbum(.{
        .peer = .self,
        .state_dir = album_state.dir,
    }, &items, deadline);
    try testing.expectEqualSlices(i32, &.{ 58, 59 }, receipt.ids());
}
