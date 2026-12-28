//! Exact download metadata for ordinary Telegram photos and documents.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const full = api.full;

/// The file reference and photo size code borrow the input's storage. Keep it
/// unchanged until the download has consumed the location.
pub const Source = struct {
    dc: i32,
    size: u64,
    location: full.InputFileLocation,

    const max_reference_bytes = 4096;
    /// Maximum storage needed by copy, including a one-byte photo size code.
    pub const max_copy_bytes = max_reference_bytes + 1;

    /// Prefer this over fromMedia for messages so content protection is checked.
    pub fn fromMessage(message: full.Message) !Source {
        if (message != .message) return error.UnsupportedMedia;
        const item = message.message;
        if (messageProtected(item)) return error.ProtectedMedia;
        return fromMedia(item.media orelse return error.UnsupportedMedia);
    }

    /// Borrows the received update. Call copy before returning from the callback
    /// to keep the source for a later download.
    pub fn fromUpdate(message: api.updates.TextMessage) !Source {
        if (isProtected(message)) return error.ProtectedMedia;
        const media = message.media orelse return error.UnsupportedMedia;
        return fromMedia(try media.value());
    }

    /// Checks message-level restrictions only. fromUpdate also rejects expiring media.
    pub fn isProtected(message: api.updates.TextMessage) bool {
        return messageProtected(message);
    }

    fn messageProtected(message: anytype) bool {
        return message.noforwards or
            message.ttl_period != null or
            message.restriction_reason != null;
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

    /// Retain the reference and size code in caller-owned storage. The written
    /// prefix must be disjoint from both inputs. Errors leave storage untouched.
    pub fn copy(self: Source, storage: []u8) !Source {
        try self.validate();
        var result = self;
        switch (result.location) {
            inline .inputDocumentFileLocation, .inputPhotoFileLocation => |*file| {
                const split = file.file_reference.len;
                const len = split + file.thumb_size.len;
                if (storage.len < len) return error.BufferTooSmall;
                const output = storage[0..len];
                const overlaps = zmt.mtproto.incoming.overlaps;
                if (overlaps(output, file.file_reference) or overlaps(output, file.thumb_size))
                    return error.AliasedBuffers;
                @memcpy(output[0..split], file.file_reference);
                @memcpy(output[split..], file.thumb_size);
                file.file_reference = output[0..split];
                file.thumb_size = output[split..];
            },
            else => unreachable,
        }
        return result;
    }

    /// Recheck caller-supplied metadata before opening a download or checkpoint.
    pub fn validate(self: Source) !void {
        if (self.dc <= 0 or self.size == 0 or self.size > api.upload.cdn.max_file_bytes)
            return error.InvalidMedia;
        switch (self.location) {
            inline .inputDocumentFileLocation, .inputPhotoFileLocation => |file, tag| {
                if (file.id == 0 or file.access_hash == 0) return error.InvalidMedia;
                if (file.file_reference.len == 0 or file.file_reference.len > max_reference_bytes)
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

fn decodeUpdate(message: full.Message, storage: []u8) !api.updates.TextMessage {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try message.encode(&writer);
    var reader: zmt.tl.Reader = .{ .input = try writer.written() };
    const decoded = try api.updates.Message.decodePrefix(&reader, .{});
    try reader.finish();
    return decoded.media;
}

test "update sources check message protection before accessing media" {
    var input: [512]u8 = undefined;
    var update = try decodeUpdate(try documentMessage(), &input);
    try std.testing.expect(!Source.isProtected(update));
    const borrowed = try Source.fromUpdate(update);
    const reference = borrowed.location.inputDocumentFileLocation.file_reference;
    try std.testing.expect(zmt.mtproto.incoming.overlaps(reference, &input));
    var storage: [3]u8 = undefined;
    const retained = try borrowed.copy(&storage);

    update.noforwards = true;
    try std.testing.expect(Source.isProtected(update));
    try std.testing.expectError(error.ProtectedMedia, Source.fromUpdate(update));
    update.noforwards = false;
    update.ttl_period = 60;
    try std.testing.expect(Source.isProtected(update));
    try std.testing.expectError(error.ProtectedMedia, Source.fromUpdate(update));
    update.ttl_period = null;
    update.restriction_reason = try full.Vector(full.RestrictionReason).fromSlice(&.{}, .{});
    try std.testing.expect(Source.isProtected(update));
    try std.testing.expectError(error.ProtectedMedia, Source.fromUpdate(update));
    update.restriction_reason = null;
    update.media = null;
    try std.testing.expectError(error.UnsupportedMedia, Source.fromUpdate(update));

    @memset(&input, 0);
    try retained.validate();
    const file = retained.location.inputDocumentFileLocation;
    try std.testing.expectEqualStrings("ref", file.file_reference);

    var expiring = try documentMessage();
    const media = &expiring.message.media.?.messageMediaDocument;
    media.flags |= 1 << 2;
    media.ttl_seconds = 5;
    const timed = try decodeUpdate(expiring, &input);
    try std.testing.expect(!Source.isProtected(timed));
    try std.testing.expectError(error.ProtectedMedia, Source.fromUpdate(timed));
}

test "a copied photo update survives reuse of the entire callback buffer" {
    var message = try documentMessage();
    message.message.media = try photoMedia(&.{
        .{ .photoSize = .{ .type = "x", .w = 100, .h = 100, .size = 300 } },
    });
    var input: [512]u8 = undefined;
    const update = try decodeUpdate(message, &input);
    const source = try Source.fromUpdate(update);
    var storage: [6]u8 = undefined;
    const retained = try source.copy(&storage);
    @memset(&input, 0);
    try retained.validate();
    try std.testing.expectEqual(4, retained.dc);
    try std.testing.expectEqual(300, retained.size);
    const file = retained.location.inputPhotoFileLocation;
    try std.testing.expectEqual(-9, file.id);
    try std.testing.expectEqual(-3, file.access_hash);
    try std.testing.expectEqualStrings("photo", file.file_reference);
    try std.testing.expectEqualStrings("x", file.thumb_size);
}

test "source copy checks capacity and both aliases before writing" {
    var source = try Source.fromMedia(try photoMedia(&.{
        .{ .photoSize = .{ .type = "x", .w = 100, .h = 100, .size = 300 } },
    }));
    var storage = "xxxyyyzz".*;
    const before = storage;
    try std.testing.expectError(error.BufferTooSmall, source.copy(storage[0..5]));
    try std.testing.expectEqualSlices(u8, &before, &storage);

    const file = &source.location.inputPhotoFileLocation;
    file.thumb_size = storage[1..2];
    try std.testing.expectError(error.AliasedBuffers, source.copy(&storage));
    try std.testing.expectEqualSlices(u8, &before, &storage);
    file.thumb_size = "s";
    file.file_reference = storage[4..8];
    try std.testing.expectError(error.AliasedBuffers, source.copy(&storage));
    try std.testing.expectEqualSlices(u8, &before, &storage);

    const longest: [4096]u8 = @splat('r');
    file.file_reference = &longest;
    var full_storage: [Source.max_copy_bytes]u8 = undefined;
    const retained = try source.copy(&full_storage);
    try std.testing.expectEqualDeep(source, retained);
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
    var writer: zmt.tl.Writer = .{ .output = &storage };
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
