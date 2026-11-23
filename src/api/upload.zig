//! Bounded layer-232 file part uploads and media sends. Every request carries
//! the exact part-size rules the server enforces; the caller owns the bytes.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const messages = @import("messages.zig");
pub const Error = response.Error;
const Limits = response.Limits;
const Vector = response.Vector;

/// The server rejects any part larger than 512 KiB and requires each non-final
/// part to be a multiple of 1 KiB that evenly divides 512 KiB.
pub const max_part_bytes: usize = 512 * 1024;
pub const big_file_threshold: u64 = 10 * 1024 * 1024;
/// 512 KiB / 512 bytes = 1024 parts fits `upload_max_fileparts_default`.
pub const max_parts: u32 = 4096;

/// Client-chosen file identifier. `saveBigFilePart` requires the ID to be at or
/// below -10^15 so it cannot collide with server-assigned positive IDs.
pub const FileId = struct {
    value: i64,

    pub fn random() FileId {
        var bytes: [8]u8 = undefined;
        std.crypto.random.bytes(&bytes);
        // Negative IDs below 10^15 keep the client range disjoint from server IDs.
        const magnitude = std.mem.readInt(u64, &bytes, .little) % 9_000_000_000_000_000;
        return .{ .value = -1 - @as(i64, @intCast(magnitude)) };
    }
};

/// Validates a part against the documented size rules. The final part may be
/// smaller than `part_size` but never empty.
pub fn checkPart(bytes: []const u8, part_size: usize, is_final: bool) Error!void {
    if (part_size == 0 or part_size > max_part_bytes or part_size % 1024 != 0) return error.InvalidLength;
    if (max_part_bytes % part_size != 0) return error.InvalidLength;
    if (bytes.len == 0) return error.InvalidLength;
    if (bytes.len > max_part_bytes) return error.LengthLimit;
    if (!is_final and bytes.len != part_size) return error.InvalidLength;
    if (is_final and bytes.len > part_size) return error.InvalidLength;
}

/// Number of parts needed for `total` bytes at the given `part_size`.
pub fn partCount(total: u64, part_size: usize) Error!u32 {
    if (part_size == 0 or part_size > max_part_bytes) return error.InvalidLength;
    if (total == 0) return error.InvalidLength;
    const size: u64 = part_size;
    const count = (total + size - 1) / size;
    if (count > max_parts) return error.LengthLimit;
    return @intCast(count);
}

/// `upload.saveFilePart` for files up to 10 MiB.
pub const SaveFilePart = struct {
    file_id: i64,
    file_part: i32,
    bytes: []const u8,

    pub fn encode(self: SaveFilePart, writer: *tl.Writer) Error!void {
        if (self.file_id == 0 or self.file_part < 0) return error.InvalidLength;
        if (self.bytes.len == 0 or self.bytes.len > max_part_bytes) return error.LengthLimit;
        try (api.full.UploadSaveFilePart{ .file_id = self.file_id, .file_part = self.file_part, .bytes = self.bytes }).encode(writer);
    }
};

/// `upload.saveBigFilePart` for files over 10 MiB. Requires a negative file ID.
pub const SaveBigFilePart = struct {
    file_id: i64,
    file_part: i32,
    file_total_parts: i32,
    bytes: []const u8,

    pub fn encode(self: SaveBigFilePart, writer: *tl.Writer) Error!void {
        if (self.file_id >= 0) return error.InvalidLength;
        if (self.file_part < 0 or self.file_total_parts <= 0) return error.InvalidLength;
        if (self.file_part >= self.file_total_parts) return error.InvalidLength;
        if (self.file_total_parts > max_parts) return error.LengthLimit;
        if (self.bytes.len == 0 or self.bytes.len > max_part_bytes) return error.LengthLimit;
        try (api.full.UploadSaveBigFilePart{ .file_id = self.file_id, .file_part = self.file_part, .file_total_parts = self.file_total_parts, .bytes = self.bytes }).encode(writer);
    }
};

/// `upload.getFile` chunk request. Offsets and limits must be 1 KiB aligned and
/// never cross a 1 MiB window.
pub const GetFile = struct {
    location: Location,
    offset: i64,
    limit: i32,
    precise: bool = true,

    pub const max_chunk: i32 = 1024 * 1024;

    pub fn encode(self: GetFile, writer: *tl.Writer) Error!void {
        if (self.offset < 0 or @rem(self.offset, 1024) != 0) return error.InvalidLength;
        if (self.limit <= 0 or self.limit > max_chunk or @rem(self.limit, 1024) != 0) return error.LengthLimit;
        if (@divTrunc(self.offset, max_chunk) != @divTrunc(self.offset + self.limit - 1, max_chunk)) return error.InvalidLength;
        try (api.full.UploadGetFile{
            .flags = if (self.precise) 1 else 0,
            .precise = self.precise,
            .location = self.location.toTl(),
            .offset = self.offset,
            .limit = self.limit,
        }).encode(writer);
    }
};

pub const Location = union(enum) {
    /// For media created by this client before the server assigns IDs.
    file: struct { volume_id: i64, local_id: i32, secret: i64, file_reference: []const u8 },
    /// For documents already stored on a DC.
    document: struct { id: i64, access_hash: i64, file_reference: []const u8, thumb_size: []const u8 },

    pub fn toTl(self: Location) api.full.InputFileLocation {
        return switch (self) {
            .file => |value| .{ .inputFileLocation = .{ .volume_id = value.volume_id, .local_id = value.local_id, .secret = value.secret, .file_reference = value.file_reference } },
            .document => |value| .{ .inputDocumentFileLocation = .{ .id = value.id, .access_hash = value.access_hash, .file_reference = value.file_reference, .thumb_size = value.thumb_size } },
        };
    }

    pub fn encode(self: Location, writer: *tl.Writer) Error!void {
        try self.toTl().encode(writer);
    }
};

pub const InputFile = union(enum) {
    small: struct { id: i64, parts: i32, name: []const u8, md5_checksum: []const u8 },
    big: struct { id: i64, parts: i32, name: []const u8 },

    pub fn toTl(self: InputFile) Error!api.full.InputFile {
        return switch (self) {
            .small => |value| blk: {
                if (value.id == 0 or value.parts <= 0) return error.InvalidLength;
                break :blk .{ .inputFile = .{ .id = value.id, .parts = value.parts, .name = value.name, .md5_checksum = value.md5_checksum } };
            },
            .big => |value| blk: {
                if (value.id >= 0 or value.parts <= 0 or value.parts > max_parts) return error.InvalidLength;
                break :blk .{ .inputFileBig = .{ .id = value.id, .parts = value.parts, .name = value.name } };
            },
        };
    }

    pub fn encode(self: InputFile, writer: *tl.Writer) Error!void {
        try (try self.toTl()).encode(writer);
    }
};

/// `inputMediaUploadedDocument` restricted to the attributes this subset emits.
pub const UploadedDocument = struct {
    file: InputFile,
    mime_type: []const u8,
    file_name: []const u8,
    width: ?i32 = null,
    height: ?i32 = null,
    force_file: bool = false,

    /// Borrows the supplied attribute storage until the returned value is encoded.
    pub fn toTl(self: UploadedDocument, storage: *[2]api.full.DocumentAttribute) Error!api.full.InputMedia {
        if (self.mime_type.len == 0 or self.file_name.len == 0) return error.InvalidLength;
        if ((self.width == null) != (self.height == null)) return error.InvalidLength;
        var count: usize = 0;
        if (self.width) |width| {
            storage[count] = .{ .documentAttributeImageSize = .{ .w = width, .h = self.height.? } };
            count += 1;
        }
        storage[count] = .{ .documentAttributeFilename = .{ .file_name = self.file_name } };
        count += 1;
        return .{ .inputMediaUploadedDocument = .{
            .flags = if (self.force_file) 16 else 0,
            .force_file = self.force_file,
            .file = try self.file.toTl(),
            .mime_type = self.mime_type,
            .attributes = try Vector(api.full.DocumentAttribute).fromSlice(storage[0..count], .{}),
        } };
    }

    pub fn encode(self: UploadedDocument, writer: *tl.Writer) Error!void {
        var attributes: [2]api.full.DocumentAttribute = undefined;
        try (try self.toTl(&attributes)).encode(writer);
    }
};

/// `messages.uploadMedia`: resolve an uploaded part set into server media.
pub const UploadMedia = struct {
    peer: messages.InputPeer,
    media: UploadedDocument,

    pub fn encode(self: UploadMedia, writer: *tl.Writer) Error!void {
        var attributes: [2]api.full.DocumentAttribute = undefined;
        try (api.full.MessagesUploadMedia{ .flags = 0, .peer = self.peer.toTl(), .media = try self.media.toTl(&attributes) }).encode(writer);
    }
};

/// `messages.sendMedia` restricted to a silent text caption and one media item.
pub const SendMedia = struct {
    peer: messages.InputPeer,
    media: UploadedDocument,
    message: []const u8 = "",
    random_id: i64,
    silent: bool = false,

    /// Reply markup, scheduling, effects and paid fields are omitted.
    pub fn encode(self: SendMedia, writer: *tl.Writer) Error!void {
        if (self.random_id == 0) return error.InvalidLength;
        if (self.message.len > 16384) return error.LengthLimit;
        var attributes: [2]api.full.DocumentAttribute = undefined;
        try (api.full.MessagesSendMedia{
            .flags = if (self.silent) 32 else 0,
            .silent = self.silent,
            .peer = self.peer.toTl(),
            .media = try self.media.toTl(&attributes),
            .message = self.message,
            .random_id = self.random_id,
        }).encode(writer);
    }
};

/// `upload.File` response. CDN redirects are surfaced rather than followed.
pub const UploadFile = union(enum) {
    file: struct { mtime: i32, bytes: []const u8 },
    cdn_redirect: struct { dc_id: i32 },

    pub fn decode(body: []const u8, limits: Limits) Error!UploadFile {
        return switch (try api.full.UploadFile.decode(body, limits)) {
            .file => |file| .{ .file = .{ .mtime = file.mtime, .bytes = file.bytes } },
            .fileCdnRedirect => |redirect| .{ .cdn_redirect = .{ .dc_id = redirect.dc_id } },
        };
    }
};

test "part size rules match the documented 1KiB alignment and 512KiB ceiling" {
    var storage: [max_part_bytes + 32]u8 = @splat(0xab);
    try checkPart(storage[0 .. 256 * 1024], 256 * 1024, false);
    try checkPart(storage[0 .. 256 * 1024 - 1], 256 * 1024, true);
    try std.testing.expectError(error.InvalidLength, checkPart(storage[0..1000], 1024, false));
    try std.testing.expectError(error.InvalidLength, checkPart(storage[0..(256 * 1024 - 1)], 256 * 1024, false));
    try std.testing.expectError(error.InvalidLength, checkPart(storage[0..], 1024 + 512, false));
    try std.testing.expectError(error.InvalidLength, checkPart(storage[0..0], 1024, true));
    try std.testing.expectEqual(@as(u32, 1), try partCount(1, 512 * 1024));
    try std.testing.expectEqual(@as(u32, 2), try partCount(512 * 1024 + 1, 512 * 1024));
    try std.testing.expectError(error.InvalidLength, partCount(0, 512));
}

test "save part requests encode exactly and reject malformed ids" {
    var storage: [64]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try (SaveFilePart{ .file_id = 7, .file_part = 2, .bytes = "abc" }).encode(&w);
    // 3-byte string plus its 1-byte length prefix is already 4-byte aligned.
    const expected = [_]u8{ 0x21, 0xa6, 0x04, 0xb3, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 3, 'a', 'b', 'c' };
    try std.testing.expectEqualSlices(u8, &expected, try w.written());

    w.position = 0;
    try std.testing.expectError(error.InvalidLength, (SaveFilePart{ .file_id = 0, .file_part = 0, .bytes = "a" }).encode(&w));
    // Big files require a negative client ID and an in-range part index.
    try std.testing.expectError(error.InvalidLength, (SaveBigFilePart{ .file_id = 7, .file_part = 0, .file_total_parts = 1, .bytes = "a" }).encode(&w));
    try std.testing.expectError(error.InvalidLength, (SaveBigFilePart{ .file_id = -7, .file_part = 1, .file_total_parts = 1, .bytes = "a" }).encode(&w));
}

test "random client file ids stay negative and inside the big-file range" {
    for (0..32) |_| {
        const id = FileId.random();
        try std.testing.expect(id.value < 0);
        try std.testing.expect(id.value >= -9_000_000_000_000_001);
    }
}

test "getFile rejects unaligned offsets and chunks crossing a window" {
    var storage: [64]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    const location: Location = .{ .file = .{ .volume_id = 1, .local_id = 2, .secret = 3, .file_reference = "" } };
    try (GetFile{ .location = location, .offset = 0, .limit = 1024 * 1024 }).encode(&w);
    w.position = 0;
    try std.testing.expectError(error.InvalidLength, (GetFile{ .location = location, .offset = 100, .limit = 1024 }).encode(&w));
    try std.testing.expectError(error.LengthLimit, (GetFile{ .location = location, .offset = 0, .limit = 1024 * 1024 + 1024 }).encode(&w));
    // offset 512KiB with a 1MiB limit crosses the first 1MiB window.
    try std.testing.expectError(error.InvalidLength, (GetFile{ .location = location, .offset = 512 * 1024, .limit = 1024 * 1024 }).encode(&w));
}

test "upload.file decodes inline bytes and refuses unknown constructors" {
    var storage: [64]u8 = undefined;
    var w: tl.Writer = .{ .output = &storage };
    try w.writeInt(u32, 0x96a18d5);
    try w.writeInt(u32, api.constructor_ids.@"storage.fileUnknown");
    try w.writeInt(i32, 1000);
    try w.writeBytes("hi");
    const value = try UploadFile.decode(try w.written(), .{});
    try std.testing.expectEqual(@as(i32, 1000), value.file.mtime);
    try std.testing.expectEqualStrings("hi", value.file.bytes);
    try std.testing.expectError(error.UnexpectedConstructor, UploadFile.decode(&.{ 1, 2, 3, 4 }, .{}));
}

test "media sends use generated document attributes and retain silent captions" {
    const request: SendMedia = .{
        .peer = .self,
        .media = .{
            .file = .{ .small = .{ .id = 7, .parts = 1, .name = "sample.txt", .md5_checksum = "" } },
            .mime_type = "text/plain",
            .file_name = "sample.txt",
            .width = 32,
            .height = 16,
            .force_file = true,
        },
        .message = "sample caption",
        .random_id = 11,
        .silent = true,
    };
    var bytes: [512]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try request.encode(&writer);
    const decoded = try api.full.MessagesSendMedia.decode(try writer.written(), .{});
    try std.testing.expect(decoded.silent);
    try std.testing.expectEqualStrings(request.message, decoded.message);
    const document = decoded.media.inputMediaUploadedDocument;
    try std.testing.expect(document.force_file);
    var iterator = document.attributes.iterator();
    const size = (try iterator.next()).?.documentAttributeImageSize;
    try std.testing.expectEqual(@as(i32, 32), size.w);
    try std.testing.expectEqual(@as(i32, 16), size.h);
    try std.testing.expectEqualStrings("sample.txt", (try iterator.next()).?.documentAttributeFilename.file_name);
    try std.testing.expect((try iterator.next()) == null);
}

test "file-part encoding permits binary payloads above the default response limit" {
    const part: [8192]u8 = @splat(0xab);
    var bytes: [8224]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    const request: SaveFilePart = .{ .file_id = 7, .file_part = 0, .bytes = &part };
    try request.encode(&writer);
    const decoded = try api.full.UploadSaveFilePart.decode(try writer.written(), .{ .max_blob_bytes = part.len });
    try std.testing.expectEqualSlices(u8, &part, decoded.bytes);
    var short: [16]u8 = undefined;
    var limited: tl.Writer = .{ .output = &short };
    try std.testing.expectError(error.NoSpace, request.encode(&limited));
    try std.testing.expectEqual(@as(usize, 0), limited.position);
}

test "CDN redirect responses validate the mandatory file-hash vector" {
    const hashes = try Vector(api.full.FileHash).fromSlice(&.{}, .{});
    const file: api.full.UploadFile = .{ .fileCdnRedirect = .{
        .dc_id = 2,
        .file_token = "sample",
        .encryption_key = "",
        .encryption_iv = "",
        .file_hashes = hashes,
    } };
    var bytes: [128]u8 = undefined;
    var writer: tl.Writer = .{ .output = &bytes };
    try file.encode(&writer);
    const body = try writer.written();
    try std.testing.expectEqual(@as(i32, 2), (try UploadFile.decode(body, .{})).cdn_redirect.dc_id);
    try std.testing.expectError(error.EndOfInput, UploadFile.decode(body[0 .. body.len - 4], .{}));
}
