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
    kind: @FieldType(integration.media.Item, "kind") = .{ .photo = .{} },

    fn open(self: Sample, dir: std.Io.Dir) !integration.media.Item {
        const file = try dir.createFile(testing.io, self.name, .{ .read = true });
        errdefer file.close(testing.io);
        try file.writeStreamingAll(testing.io, self.bytes);
        try file.sync(testing.io);
        return .{
            .file = file,
            .name = self.name,
            .caption = self.caption,
            .kind = self.kind,
        };
    }

    fn checkUpload(self: Sample, media: full.InputMedia) !void {
        const input = if (self.kind != .photo) blk: {
            try testing.expect(media == .inputMediaUploadedDocument);
            const doc = media.inputMediaUploadedDocument;
            try testing.expect(doc.thumb == null);
            try testing.expectEqual(self.kind == .document, doc.force_file);
            var attributes = doc.attributes.iterator();
            const attribute = try attributes.next() orelse return error.MissingFileName;
            try testing.expect(attribute == .documentAttributeFilename);
            const name = attribute.documentAttributeFilename.file_name;
            try testing.expectEqualStrings(self.name, name);
            switch (self.kind) {
                .photo => unreachable,
                .document => {
                    try testing.expectEqualStrings("application/octet-stream", doc.mime_type);
                },
                .voice => {
                    try testing.expectEqualStrings("audio/ogg", doc.mime_type);
                    try testing.expectEqual(0, doc.flags);
                    const audio = (try attributes.next()).?.documentAttributeAudio;
                    try testing.expect(audio.voice and audio.duration == 7);
                    try testing.expectEqual(1028, audio.flags);
                    try testing.expectEqualSlices(u8, &.{ 0x1f, 0x03 }, audio.waveform.?);
                },
                .video => {
                    try testing.expectEqualStrings("video/mp4", doc.mime_type);
                    try testing.expectEqual(40, doc.flags);
                    try testing.expect(doc.spoiler and doc.nosound_video);
                    const clip = (try attributes.next()).?.documentAttributeVideo;
                    try testing.expectEqual(10, clip.flags);
                    try testing.expect(clip.supports_streaming and clip.nosound);
                    try testing.expect(clip.duration == 2.75 and clip.w == 640 and clip.h == 360);
                },
            }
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
    .kind = .{ .document = .{} },
};
const voice: Sample = .{
    .name = "voice.ogg",
    .bytes = "ogg bytes",
    .caption = "voice",
    .kind = .{ .voice = .{ .duration = 7, .waveform = &.{ 0x1f, 0x03 } } },
};
const video: Sample = .{
    .name = "video.mp4",
    .bytes = "mp4 bytes",
    .caption = "video",
    .kind = .{ .video = .{
        .duration = 2.75,
        .width = 640,
        .height = 360,
        .supports_streaming = true,
        .no_sound = true,
        .spoiler = true,
    } },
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
    .{ .part = voice },
    .{ .single = voice },
    .{ .part = video },
    .{ .single = video },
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
            const id: i32 = switch (sample.kind) {
                .photo => 56,
                .document => 57,
                .voice => 60,
                .video => 61,
            };
            const pts = id - 39;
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

const PlaybackCapture = struct {
    count: usize = 0,

    fn update(raw: ?*anyopaque, value: zmt.api.updates.Updates) !void {
        const self: *PlaybackCapture = @ptrCast(@alignCast(raw.?));
        try testing.expect(value == .short_sent_message and value.short_sent_message.out);
        try testing.expectEqual(@as(i32, @intCast(60 + self.count)), value.short_sent_message.id);
        self.count += 1;
    }
};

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

    var capture: PlaybackCapture = .{};
    const handlers = session.handlers;
    defer session.handlers = handlers;
    session.handlers = .{ .context = &capture, .on_updates = PlaybackCapture.update };
    var voice_state = testing.tmpDir(.{ .iterate = true });
    defer voice_state.cleanup();
    var video_state = testing.tmpDir(.{ .iterate = true });
    defer video_state.cleanup();
    const note = try voice.open(sources.dir);
    defer note.file.close(testing.io);
    const clip = try video.open(sources.dir);
    defer clip.file.close(testing.io);
    const note_options: integration.media.Options = .{
        .peer = .self,
        .state_dir = voice_state.dir,
    };
    const clip_options: integration.media.Options = .{
        .peer = .self,
        .state_dir = video_state.dir,
    };
    try testing.expectError(error.InvalidMedia, session.sendVoice(note_options, clip, deadline));
    try testing.expectError(error.InvalidMedia, session.sendVideo(clip_options, note, deadline));
    try testing.expectEqual(60, try session.sendVoice(note_options, note, deadline));
    try testing.expectEqual(61, try session.sendVideo(clip_options, clip, deadline));
    try testing.expectEqual(61, try session.sendVideo(clip_options, clip, deadline));
    var changed = clip;
    changed.kind.video.duration = 3;
    try testing.expectError(
        error.ResumeMismatch,
        session.sendVideo(clip_options, changed, deadline),
    );
    try testing.expectEqual(2, capture.count);
}
