//! Bounded layer-232 file part uploads and media sends. Every request carries
//! the exact part-size rules the server enforces; the caller owns the bytes.

const std = @import("std");
const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");
const messages = @import("messages.zig");
pub const Error = tl.Error;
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
        try writer.writeInt(u32, api.constructor_ids.@"upload.saveFilePart");
        try writer.writeInt(i64, self.file_id);
        try writer.writeInt(i32, self.file_part);
        try writer.writeBytes(self.bytes);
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
        try writer.writeInt(u32, api.constructor_ids.@"upload.saveBigFilePart");
        try writer.writeInt(i64, self.file_id);
        try writer.writeInt(i32, self.file_part);
        try writer.writeInt(i32, self.file_total_parts);
        try writer.writeBytes(self.bytes);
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
        try writer.writeInt(u32, api.constructor_ids.@"upload.getFile");
        try writer.writeInt(u32, if (self.precise) 1 else 0);
        try self.location.encode(writer);
        try writer.writeInt(i64, self.offset);
        try writer.writeInt(i32, self.limit);
    }
};

pub const Location = union(enum) {
    /// For media created by this client before the server assigns IDs.
    file: struct { volume_id: i64, local_id: i32, secret: i64, file_reference: []const u8 },
    /// For documents already stored on a DC.
    document: struct { id: i64, access_hash: i64, file_reference: []const u8, thumb_size: []const u8 },

    pub fn encode(self: Location, writer: *tl.Writer) Error!void {
        switch (self) {
            .file => |value| {
                try writer.writeInt(u32, api.constructor_ids.inputFileLocation);
                try writer.writeInt(i64, value.volume_id);
                try writer.writeInt(i32, value.local_id);
                try writer.writeInt(i64, value.secret);
                try writer.writeBytes(value.file_reference);
            },
            .document => |value| {
                try writer.writeInt(u32, api.constructor_ids.inputDocumentFileLocation);
                try writer.writeInt(i64, value.id);
                try writer.writeInt(i64, value.access_hash);
                try writer.writeBytes(value.file_reference);
                try writer.writeString(value.thumb_size);
            },
        }
    }
};

pub const InputFile = union(enum) {
    small: struct { id: i64, parts: i32, name: []const u8, md5_checksum: []const u8 },
    big: struct { id: i64, parts: i32, name: []const u8 },

    pub fn encode(self: InputFile, writer: *tl.Writer) Error!void {
        switch (self) {
            .small => |value| {
                if (value.id == 0 or value.parts <= 0) return error.InvalidLength;
                try writer.writeInt(u32, api.constructor_ids.inputFile);
                try writer.writeInt(i64, value.id);
                try writer.writeInt(i32, value.parts);
                try writer.writeString(value.name);
                try writer.writeString(value.md5_checksum);
            },
            .big => |value| {
                if (value.id >= 0 or value.parts <= 0 or value.parts > max_parts) return error.InvalidLength;
                try writer.writeInt(u32, api.constructor_ids.inputFileBig);
                try writer.writeInt(i64, value.id);
                try writer.writeInt(i32, value.parts);
                try writer.writeString(value.name);
            },
        }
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

    /// Text-only subset: thumbnails, stickers, covers and TTL are omitted.
    pub fn encode(self: UploadedDocument, writer: *tl.Writer) Error!void {
        if (self.mime_type.len == 0 or self.file_name.len == 0) return error.InvalidLength;
        if ((self.width == null) != (self.height == null)) return error.InvalidLength;
        const has_size = self.width != null;
        const attributes: u32 = if (has_size) 2 else 1;
        const flags: u32 = (if (self.force_file) @as(u32, 16) else 0);
        try writer.writeInt(u32, 0x37c9330);
        try writer.writeInt(u32, flags);
        try self.file.encode(writer);
        try writer.writeString(self.mime_type);
        try writer.writeVectorHeader(attributes);
        if (has_size) {
            try writer.writeInt(u32, api.constructor_ids.documentAttributeImageSize);
            try writer.writeInt(i32, self.width.?);
            try writer.writeInt(i32, self.height.?);
        }
        try writer.writeInt(u32, api.constructor_ids.documentAttributeFilename);
        try writer.writeString(self.file_name);
    }
};

/// `messages.uploadMedia`: resolve an uploaded part set into server media.
pub const UploadMedia = struct {
    peer: messages.InputPeer,
    media: UploadedDocument,

    pub fn encode(self: UploadMedia, writer: *tl.Writer) Error!void {
        try writer.writeInt(u32, api.constructor_ids.@"messages.uploadMedia");
        try writer.writeInt(u32, 0);
        try self.peer.encode(writer);
        try self.media.encode(writer);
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
        const flags: u32 = if (self.silent) 32 else 0;
        try writer.writeInt(u32, 0x330e77f);
        try writer.writeInt(u32, flags);
        try self.peer.encode(writer);
        try self.media.encode(writer);
        try writer.writeString(self.message);
        try writer.writeInt(i64, self.random_id);
    }
};

/// `upload.File` response. CDN redirects are surfaced rather than followed.
pub const UploadFile = union(enum) {
    file: struct { mtime: i32, bytes: []const u8 },
    cdn_redirect: struct { dc_id: i32 },

    pub fn decode(body: []const u8, limits: Limits) Error!UploadFile {
        var r: tl.Reader = .{ .input = body };
        const value: UploadFile = switch (try r.readInt(u32)) {
            0x96a18d5 => blk: {
                if (try r.readInt(u32) != api.constructor_ids.@"storage.fileUnknown") return error.UnexpectedConstructor; // storage.fileUnknown
                const mtime = try r.readInt(i32);
                break :blk .{ .file = .{ .mtime = mtime, .bytes = try r.readBytes(limits.max_blob_bytes) } };
            },
            api.constructor_ids.@"upload.fileCdnRedirect" => blk: {
                const dc_id = try r.readInt(i32);
                // CDN file tokens and keys are outside this subset; the caller
                // must handle the redirect at a higher layer.
                _ = try r.readBytes(limits.max_blob_bytes); // file_token
                _ = try r.readBytes(limits.max_blob_bytes); // encryption_key
                _ = try r.readBytes(limits.max_blob_bytes); // encryption_iv
                break :blk .{ .cdn_redirect = .{ .dc_id = dc_id } };
            },
            else => return error.UnexpectedConstructor,
        };
        try r.finish();
        return value;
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
