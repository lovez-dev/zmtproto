//! Exact download metadata for ordinary Telegram photos and documents.
const std = @import("std");
const api = @import("zmtproto").api;
const full = api.full;

/// The file reference and photo size code borrow the input's storage. Keep it
/// unchanged until the download has consumed the location.
pub const Source = struct {
    dc: i32,
    size: u64,
    location: full.InputFileLocation,

    /// Prefer this over fromMedia for messages so content protection is checked.
    pub fn fromMessage(message: full.Message) !Source {
        if (message != .message) return error.UnsupportedMedia;
        const item = message.message;
        if (item.noforwards or item.ttl_period != null or item.restriction_reason != null)
            return error.ProtectedMedia;
        return fromMedia(item.media orelse return error.UnsupportedMedia);
    }

    /// For standalone media whose enclosing context permits saving. This cannot
    /// check message- or chat-level restrictions or server-side reference expiry.
    pub fn fromMedia(media: full.MessageMedia) !Source {
        const source: Source = switch (media) {
            .messageMediaDocument => |value| blk: {
                if (value.ttl_seconds != null) return error.ProtectedMedia;
                const doc = value.document orelse return error.MediaUnavailable;
                if (doc != .document) return error.MediaUnavailable;
                const file = doc.document;
                if (file.size <= 0) return error.InvalidMedia;
                break :blk .{
                    .dc = file.dc_id,
                    .size = @intCast(file.size),
                    .location = .{ .inputDocumentFileLocation = .{
                        .id = file.id,
                        .access_hash = file.access_hash,
                        .file_reference = file.file_reference,
                        .thumb_size = "",
                    } },
                };
            },
            .messageMediaPhoto => |value| blk: {
                if (value.ttl_seconds != null) return error.ProtectedMedia;
                const item = value.photo orelse return error.MediaUnavailable;
                if (item != .photo) return error.MediaUnavailable;
                const photo = item.photo;
                const best = try largestPhoto(photo.sizes);
                break :blk .{
                    .dc = photo.dc_id,
                    .size = @intCast(best.bytes),
                    .location = .{ .inputPhotoFileLocation = .{
                        .id = photo.id,
                        .access_hash = photo.access_hash,
                        .file_reference = photo.file_reference,
                        .thumb_size = best.code,
                    } },
                };
            },
            else => return error.UnsupportedMedia,
        };
        try source.validate();
        return source;
    }

    /// Recheck caller-supplied metadata before opening a download or checkpoint.
    pub fn validate(self: Source) !void {
        if (self.dc <= 0 or self.size == 0 or self.size > api.upload.cdn.max_file_bytes)
            return error.InvalidMedia;
        switch (self.location) {
            inline .inputDocumentFileLocation, .inputPhotoFileLocation => |file, tag| {
                if (file.id == 0 or file.access_hash == 0) return error.InvalidMedia;
                if (file.file_reference.len == 0 or file.file_reference.len > 4096)
                    return error.InvalidMedia;
                if (tag == .inputPhotoFileLocation) {
                    if (!photoCode(file.thumb_size) or self.size > std.math.maxInt(i32))
                        return error.InvalidMedia;
                } else if (file.thumb_size.len != 0) return error.InvalidMedia;
            },
            else => return error.UnsupportedMedia,
        }
    }
};

// Telegram's still-image box and crop codes exclude inline and video sizes.
fn photoCode(code: []const u8) bool {
    return code.len == 1 and switch (code[0]) {
        's', 'm', 'x', 'y', 'w', 'a'...'d' => true,
        else => false,
    };
}

const Variant = struct { code: []const u8, bytes: i32 };

/// Progressive lengths describe successive prefixes of one JPEG, not chunks.
fn largestPhoto(sizes: full.Vector(full.PhotoSize)) !Variant {
    var best: Variant = .{ .code = "", .bytes = 0 };
    var it = sizes.iterator();
    variants: while (try it.next()) |size| {
        const candidate: Variant = switch (size) {
            .photoSize => |item| blk: {
                if (item.w <= 0 or item.h <= 0) continue;
                break :blk .{ .code = item.type, .bytes = item.size };
            },
            .photoSizeProgressive => |item| blk: {
                if (item.w <= 0 or item.h <= 0) continue;
                var prefixes = item.sizes.iterator();
                var last: i32 = 0;
                while (try prefixes.next()) |bytes| {
                    if (bytes <= last) continue :variants;
                    last = bytes;
                }
                break :blk .{ .code = item.type, .bytes = last };
            },
            else => continue,
        };
        if (candidate.bytes > best.bytes and photoCode(candidate.code)) best = candidate;
    }
    if (best.bytes == 0) return error.MediaUnavailable;
    return best;
}

fn documentMessage() !full.Message {
    const file: full.Document = .{ .document = .{
        .flags = 1,
        .id = -17,
        .access_hash = -23,
        .file_reference = "ref",
        .date = 1,
        .mime_type = "application/octet-stream",
        .size = 3_000_000_000,
        .thumbs = try full.Vector(full.PhotoSize).fromSlice(&.{
            .{ .photoSize = .{ .type = "s", .w = 10, .h = 10, .size = 50 } },
        }, .{}),
        .dc_id = 3,
        .attributes = try full.Vector(full.DocumentAttribute).fromSlice(&.{}, .{}),
    } };
    return .{ .message = .{
        .flags = 1 << 9,
        .flags2 = 0,
        .id = 1,
        .peer_id = .{ .peerUser = .{ .user_id = 2 } },
        .date = 1,
        .message = "",
        .media = .{ .messageMediaDocument = .{ .flags = 1, .document = file } },
    } };
}

fn photoMedia(sizes: []const full.PhotoSize) !full.MessageMedia {
    return .{ .messageMediaPhoto = .{
        .flags = 1,
        .photo = .{ .photo = .{
            .flags = 2,
            .id = -9,
            .access_hash = -3,
            .file_reference = "photo",
            .date = 1,
            .sizes = try full.Vector(full.PhotoSize).fromSlice(sizes, .{}),
            .video_sizes = try full.Vector(full.VideoSize).fromSlice(&.{
                .{ .videoSize = .{ .flags = 0, .type = "u", .w = 50, .h = 50, .size = 9000 } },
            }, .{}),
            .dc_id = 4,
        } },
    } };
}

test "a document source borrows the full file reference and preserves signed identifiers" {
    const message = try documentMessage();
    const source = try Source.fromMessage(message);
    try std.testing.expectEqual(3, source.dc);
    try std.testing.expectEqual(3_000_000_000, source.size);
    const file = source.location.inputDocumentFileLocation;
    try std.testing.expectEqual(-17, file.id);
    try std.testing.expectEqual(-23, file.access_hash);
    try std.testing.expectEqualStrings("", file.thumb_size);
    const original = message.message.media.?.messageMediaDocument.document.?.document;
    try std.testing.expectEqual(original.file_reference.ptr, file.file_reference.ptr);
}

test "decoded photos choose the largest exact byte length, not a sum or the last entry" {
    const media = try photoMedia(&.{
        .{ .photoSizeProgressive = .{
            .type = "y",
            .w = 500,
            .h = 500,
            .sizes = try full.Vector(i32).fromSlice(&.{ 100, 250, 750 }, .{}),
        } },
        .{ .photoSize = .{ .type = "x", .w = 100, .h = 100, .size = 300 } },
    });
    var storage: [512]u8 = undefined;
    var writer: @import("zmtproto").tl.Writer = .{ .output = &storage };
    try media.encode(&writer);
    const decoded = try full.MessageMedia.decode(try writer.written(), .{});
    const source = try Source.fromMedia(decoded);
    try std.testing.expectEqual(4, source.dc);
    try std.testing.expectEqual(750, source.size);
    const file = source.location.inputPhotoFileLocation;
    try std.testing.expectEqualStrings("y", file.thumb_size);
    try std.testing.expectEqualStrings("photo", file.file_reference);
}

test "inline previews, video and malformed variants cannot supply a download size" {
    const sizes = [_]full.PhotoSize{
        .{ .photoSize = .{ .type = "m", .w = 80, .h = 80, .size = 20 } },
        .{ .photoSize = .{ .type = "u", .w = 90, .h = 90, .size = 900 } },
        .{ .photoSize = .{ .type = "s", .w = 0, .h = 1, .size = 100 } },
        .{ .photoSize = .{ .type = "x", .w = 1, .h = 1, .size = -1 } },
        .{ .photoCachedSize = .{ .type = "s", .w = 50, .h = 50, .bytes = "cached" } },
        .{ .photoStrippedSize = .{ .type = "i", .bytes = "stripped" } },
        .{ .photoSizeProgressive = .{
            .type = "w",
            .w = 100,
            .h = 100,
            .sizes = try full.Vector(i32).fromSlice(&.{ 900, 800 }, .{}),
        } },
    };
    const source = try Source.fromMedia(try photoMedia(&sizes));
    try std.testing.expectEqual(20, source.size);
    try std.testing.expectEqualStrings("m", source.location.inputPhotoFileLocation.thumb_size);
    const previews = try photoMedia(sizes[1..]);
    try std.testing.expectError(error.MediaUnavailable, Source.fromMedia(previews));
}

test "unavailable and protected media fail before a location is returned" {
    const missing: full.MessageMedia = .{ .messageMediaPhoto = .{ .flags = 0 } };
    const empty: full.MessageMedia = .{ .messageMediaDocument = .{
        .flags = 1,
        .document = .{ .documentEmpty = .{ .id = 9 } },
    } };
    try std.testing.expectError(error.MediaUnavailable, Source.fromMedia(missing));
    try std.testing.expectError(error.MediaUnavailable, Source.fromMedia(empty));
    const unsupported: full.MessageMedia = .{ .messageMediaEmpty = .{} };
    try std.testing.expectError(error.UnsupportedMedia, Source.fromMedia(unsupported));

    var message = try documentMessage();
    message.message.noforwards = true;
    try std.testing.expectError(error.ProtectedMedia, Source.fromMessage(message));
    message.message.noforwards = false;
    message.message.ttl_period = 60;
    try std.testing.expectError(error.ProtectedMedia, Source.fromMessage(message));
    var media = message.message.media.?;
    media.messageMediaDocument.ttl_seconds = 5;
    try std.testing.expectError(error.ProtectedMedia, Source.fromMedia(media));
    var photo = try photoMedia(&.{});
    photo.messageMediaPhoto.ttl_seconds = std.math.maxInt(i32);
    try std.testing.expectError(error.ProtectedMedia, Source.fromMedia(photo));
}

test "manual source validation bounds metadata and rejects incompatible locations" {
    var source = try Source.fromMessage(try documentMessage());
    source.dc = 0;
    try std.testing.expectError(error.InvalidMedia, source.validate());
    source.dc = 1;
    for ([_]u64{ 0, api.upload.cdn.max_file_bytes + 1 }) |size| {
        source.size = size;
        try std.testing.expectError(error.InvalidMedia, source.validate());
    }
    source.size = 100;
    const file = &source.location.inputDocumentFileLocation;
    file.file_reference = "";
    try std.testing.expectError(error.InvalidMedia, source.validate());
    const long_reference: [4097]u8 = @splat('x');
    file.file_reference = &long_reference;
    try std.testing.expectError(error.InvalidMedia, source.validate());
    file.file_reference = "ref";
    file.thumb_size = "s";
    try std.testing.expectError(error.InvalidMedia, source.validate());

    source.location = .{ .inputPhotoFileLocation = .{
        .id = 1,
        .access_hash = 2,
        .file_reference = "ref",
        .thumb_size = "",
    } };
    try std.testing.expectError(error.InvalidMedia, source.validate());
    source.location = .{ .inputTakeoutFileLocation = .{} };
    try std.testing.expectError(error.UnsupportedMedia, source.validate());
}
