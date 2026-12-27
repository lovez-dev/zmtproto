//! Bounded layer-238 file part uploads and media sends. Every request carries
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

    pub fn random(io: std.Io) std.Io.RandomSecureError!FileId {
        var bytes: [8]u8 = undefined;
        try io.randomSecure(&bytes);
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
    if (part_size == 0 or part_size > max_part_bytes or part_size % 1024 != 0 or
        max_part_bytes % part_size != 0) return error.InvalidLength;
    if (total == 0) return error.InvalidLength;
    const size: u64 = part_size;
    const count = 1 + (total - 1) / size;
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

/// Metadata for newly uploaded WebP, TGS or WebM stickers using layer-238 attributes.
/// The caller prepares compliant payload bytes. No image, animation or video is parsed.
/// See https://core.telegram.org/api/stickers for codec, looping and frame-rate rules.
pub const Sticker = struct {
    pub const Format = enum { static_webp, animated_tgs, video_webm };

    format: Format = .static_webp,
    /// Seconds, required only for video_webm. Must be finite, positive and at most 3.
    /// Caller duties include TGS <=3s/60 FPS/looping and WebM VP9/no-audio/<=30 FPS.
    duration: ?f64 = null,
    alt: []const u8,
    stickerset: api.full.InputStickerSet = .{ .inputStickerSetEmpty = .{} },

    fn validate(self: Sticker) Error!void {
        if (self.alt.len == 0 or !std.unicode.utf8ValidateSlice(self.alt)) {
            return error.InvalidLength;
        }
        if (self.alt.len > (Limits{}).max_string_bytes) return error.LengthLimit;
        switch (self.format) {
            .static_webp, .animated_tgs => {
                if (self.duration != null) return error.InvalidLength;
            },
            .video_webm => {
                const duration = self.duration orelse return error.InvalidLength;
                // These comparisons also reject NaN and both infinities.
                if (!(duration > 0 and duration <= 3)) return error.InvalidLength;
            },
        }
        switch (self.stickerset) {
            .inputStickerSetEmpty => {},
            .inputStickerSetID => |set| {
                if (set.id <= 0 or set.access_hash == 0) return error.InvalidLength;
            },
            .inputStickerSetShortName => |set| {
                if (set.short_name.len == 0 or set.short_name.len > 64) {
                    return error.InvalidLength;
                }
                for (set.short_name) |byte| {
                    if (!std.ascii.isAlphanumeric(byte) and byte != '_') {
                        return error.InvalidLength;
                    }
                }
            },
            else => return error.InvalidLength,
        }
    }
};

/// Ogg Opus voice note. Duration is in whole seconds. The caller packs up to
/// 100 five-bit amplitude samples into the optional Telegram waveform.
pub const Voice = struct {
    pub const mime_type = "audio/ogg";
    pub const max_waveform_bytes = (100 * 5 + 7) / 8;

    duration: i32,
    waveform: ?[]const u8 = null,

    pub fn validate(self: Voice) Error!void {
        if (self.duration <= 0) return error.InvalidLength;
        if (self.waveform) |bytes| {
            if (bytes.len == 0) return error.InvalidLength;
            if (bytes.len > max_waveform_bytes) return error.LengthLimit;
        }
    }
};

/// Caller-prepared MP4. The SDK neither parses the stream nor moves its index.
pub const Video = struct {
    pub const mime_type = "video/mp4";

    duration: f64,
    width: i32,
    height: i32,
    supports_streaming: bool = false,
    no_sound: bool = false,
    spoiler: bool = false,

    pub fn validate(self: Video) Error!void {
        if (!(self.duration > 0 and self.duration <= std.math.maxInt(i32)))
            return error.InvalidLength;
        if (self.width <= 0 or self.height <= 0) return error.InvalidLength;
        // MP4 visual sample entries use unsigned 16-bit pixel dimensions.
        if (self.width > std.math.maxInt(u16) or self.height > std.math.maxInt(u16))
            return error.LengthLimit;
    }
};

pub const Playback = union(enum) {
    voice: Voice,
    video: Video,

    fn attribute(self: Playback, mime: []const u8) Error!api.full.DocumentAttribute {
        switch (self) {
            .voice => |voice| {
                if (!std.mem.eql(u8, mime, Voice.mime_type)) return error.InvalidLength;
                try voice.validate();
                return .{ .documentAttributeAudio = .{
                    .flags = 1024 | @as(u32, if (voice.waveform != null) 4 else 0),
                    .voice = true,
                    .duration = voice.duration,
                    .waveform = voice.waveform,
                } };
            },
            .video => |video| {
                if (!std.mem.eql(u8, mime, Video.mime_type)) return error.InvalidLength;
                try video.validate();
                return .{ .documentAttributeVideo = .{
                    .flags = @as(u32, if (video.supports_streaming) 2 else 0) |
                        @as(u32, if (video.no_sound) 8 else 0),
                    .supports_streaming = video.supports_streaming,
                    .nosound = video.no_sound,
                    .duration = video.duration,
                    .w = video.width,
                    .h = video.height,
                } };
            },
        }
    }
};

pub const max_document_attributes: usize = 4;

/// `inputMediaUploadedDocument` restricted to the attributes this subset emits.
pub const UploadedDocument = struct {
    file: InputFile,
    mime_type: []const u8,
    file_name: []const u8,
    width: ?i32 = null,
    height: ?i32 = null,
    force_file: bool = false,
    thumb: ?InputFile = null,
    /// Adds typed sticker attributes. Dimensions are required: TGS needs 512x512;
    /// WebP/WebM need positive sides up to 512, with at least one equal to 512.
    sticker: ?Sticker = null,
    /// A voice note or video carries its own metadata instead of image dimensions.
    playback: ?Playback = null,

    /// Borrows the supplied attribute storage until the returned value is encoded.
    /// Ordinary documents need at most two slots, static stickers three, motion four.
    /// Insufficient storage returns NoSpace before any attribute slot is written.
    pub fn toTl(
        self: UploadedDocument,
        storage: []api.full.DocumentAttribute,
    ) Error!api.full.InputMedia {
        if (self.mime_type.len == 0 or self.file_name.len == 0) return error.InvalidLength;
        if ((self.width == null) != (self.height == null)) return error.InvalidLength;
        if (self.width) |width| {
            if (width <= 0 or self.height.? <= 0) return error.InvalidLength;
        }
        if (self.sticker) |sticker| {
            try sticker.validate();
            const mime = switch (sticker.format) {
                .static_webp => "image/webp",
                .animated_tgs => "application/x-tgsticker",
                .video_webm => "video/webm",
            };
            if (!std.mem.eql(u8, self.mime_type, mime) or self.force_file or
                self.width == null) return error.InvalidLength;
            const width = self.width.?;
            const height = self.height.?;
            if (sticker.format == .animated_tgs) {
                if (width != 512 or height != 512) return error.InvalidLength;
            } else if (width > 512 or height > 512 or (width != 512 and height != 512)) {
                return error.InvalidLength;
            }
        }
        var no_sound = false;
        var spoiler = false;
        const playback_attribute = if (self.playback) |playback| blk: {
            if (self.force_file or self.sticker != null or self.width != null)
                return error.InvalidLength;
            if (playback == .video) {
                no_sound = playback.video.no_sound;
                spoiler = playback.video.spoiler;
            }
            break :blk try playback.attribute(self.mime_type);
        } else null;
        const motion = if (self.sticker) |sticker| sticker.format != .static_webp else false;
        const needed: usize = 1 + @as(usize, @intFromBool(self.width != null)) +
            @as(usize, @intFromBool(self.sticker != null)) + @as(usize, @intFromBool(motion)) +
            @as(usize, @intFromBool(playback_attribute != null));
        if (storage.len < needed) return error.NoSpace;
        var count: usize = 0;
        if (self.width) |width| {
            storage[count] = .{ .documentAttributeImageSize = .{ .w = width, .h = self.height.? } };
            count += 1;
        }
        storage[count] = .{ .documentAttributeFilename = .{ .file_name = self.file_name } };
        count += 1;
        if (self.sticker) |sticker| {
            storage[count] = .{ .documentAttributeSticker = .{
                .flags = 0,
                .alt = sticker.alt,
                .stickerset = sticker.stickerset,
            } };
            count += 1;
            switch (sticker.format) {
                .static_webp => {},
                .animated_tgs => {
                    storage[count] = .{ .documentAttributeAnimated = .{} };
                    count += 1;
                },
                .video_webm => {
                    storage[count] = .{ .documentAttributeVideo = .{
                        .flags = 8,
                        .nosound = true,
                        .duration = sticker.duration.?,
                        .w = self.width.?,
                        .h = self.height.?,
                    } };
                    count += 1;
                },
            }
        }
        if (playback_attribute) |attribute| {
            storage[count] = attribute;
            count += 1;
        }
        return .{ .inputMediaUploadedDocument = .{
            .flags = @as(u32, if (self.force_file) 16 else 0) |
                @as(u32, if (self.thumb != null) 4 else 0) |
                @as(u32, if (no_sound) 8 else 0) |
                @as(u32, if (spoiler) 32 else 0),
            .nosound_video = no_sound,
            .spoiler = spoiler,
            .force_file = self.force_file,
            .file = try self.file.toTl(),
            .thumb = if (self.thumb) |thumb| try thumb.toTl() else null,
            .mime_type = self.mime_type,
            .attributes = try Vector(api.full.DocumentAttribute).fromSlice(storage[0..count], .{}),
        } };
    }

    pub fn encode(self: UploadedDocument, writer: *tl.Writer) Error!void {
        var attributes: [max_document_attributes]api.full.DocumentAttribute = undefined;
        try (try self.toTl(&attributes)).encode(writer);
    }
};

/// `messages.uploadMedia`: resolve an uploaded part set into server media.
pub const UploadMedia = struct {
    peer: messages.InputPeer,
    media: UploadedDocument,

    pub fn encode(self: UploadMedia, writer: *tl.Writer) Error!void {
        var attributes: [max_document_attributes]api.full.DocumentAttribute = undefined;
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
        var attributes: [max_document_attributes]api.full.DocumentAttribute = undefined;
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
    cdn_redirect: struct {
        dc_id: i32,
        file_token: []const u8,
        encryption_key: []const u8,
        encryption_iv: []const u8,
        file_hashes: Vector(api.full.FileHash),
    },

    pub fn decode(body: []const u8, limits: Limits) Error!UploadFile {
        return switch (try api.full.UploadFile.decode(body, limits)) {
            .file => |file| .{ .file = .{ .mtime = file.mtime, .bytes = file.bytes } },
            .fileCdnRedirect => |redirect| .{ .cdn_redirect = .{
                .dc_id = redirect.dc_id,
                .file_token = redirect.file_token,
                .encryption_key = redirect.encryption_key,
                .encryption_iv = redirect.encryption_iv,
                .file_hashes = redirect.file_hashes,
            } },
        };
    }
};

/// CDN helpers use only the pinned generated layer-238 field definitions.
pub const cdn = @import("file_cdn.zig");
pub const state = @import("file_state.zig");

pub const UploadedPhoto = struct {
    file: InputFile,
    spoiler: bool = false,

    pub fn toTl(self: UploadedPhoto) Error!api.full.InputMedia {
        return .{ .inputMediaUploadedPhoto = .{
            .flags = if (self.spoiler) 4 else 0,
            .spoiler = self.spoiler,
            .file = try self.file.toTl(),
        } };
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
        const id = try FileId.random(std.testing.io);
        try std.testing.expect(id.value < 0);
        try std.testing.expect(id.value >= -9_000_000_000_000_001);
    }
}

test "random client file ids propagate unavailable entropy" {
    try std.testing.expectError(error.EntropyUnavailable, FileId.random(std.Io.failing));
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

test "voice and video metadata validate before touching document attribute storage" {
    var document: UploadedDocument = .{
        .file = .{ .small = .{ .id = 7, .parts = 1, .name = "voice.ogg", .md5_checksum = "" } },
        .mime_type = Voice.mime_type,
        .file_name = "voice.ogg",
        .playback = .{ .voice = .{ .duration = 1 } },
    };
    var attrs: [2]api.full.DocumentAttribute = @splat(.{
        .documentAttributeFilename = .{ .file_name = "untouched" },
    });
    try std.testing.expectError(error.NoSpace, document.toTl(attrs[0..1]));
    document.force_file = true;
    try std.testing.expectError(error.InvalidLength, document.toTl(&attrs));
    document.force_file = false;
    document.width = 1;
    document.height = 1;
    try std.testing.expectError(error.InvalidLength, document.toTl(&attrs));
    document.width = null;
    document.height = null;
    document.playback.?.voice.waveform = "";
    try std.testing.expectError(error.InvalidLength, document.toTl(&attrs));
    document.playback.?.voice.waveform = &@as([Voice.max_waveform_bytes + 1]u8, @splat(0));
    try std.testing.expectError(error.LengthLimit, document.toTl(&attrs));
    for (attrs) |attr| {
        try std.testing.expectEqualStrings("untouched", attr.documentAttributeFilename.file_name);
    }
    document.playback.?.voice.waveform = null;
    _ = try document.toTl(&attrs);
    try std.testing.expectEqual(1024, attrs[1].documentAttributeAudio.flags);
    try std.testing.expect(attrs[1].documentAttributeAudio.waveform == null);
    document.playback.?.voice.waveform = &@as([Voice.max_waveform_bytes]u8, @splat(0));
    _ = try document.toTl(&attrs);
    try std.testing.expectEqual(1028, attrs[1].documentAttributeAudio.flags);

    document.playback = .{ .video = .{ .duration = 0.5, .width = 320, .height = 240 } };
    try std.testing.expectError(error.InvalidLength, document.toTl(&attrs));
    document.mime_type = Video.mime_type;
    const media = (try document.toTl(&attrs)).inputMediaUploadedDocument;
    try std.testing.expectEqual(0, media.flags);
    try std.testing.expectEqual(0, attrs[1].documentAttributeVideo.flags);
    for ([_]f64{ -1, 0, std.math.inf(f64), std.math.nan(f64), 2147483648 }) |duration| {
        document.playback.?.video.duration = duration;
        try std.testing.expectError(error.InvalidLength, document.toTl(&attrs));
    }
    document.playback.?.video.duration = 1;
    document.playback.?.video.height = 65536;
    try std.testing.expectError(error.LengthLimit, document.toTl(&attrs));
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

test {
    _ = cdn;
    _ = state;
}

fn testStickerDocument() UploadedDocument {
    return .{
        .file = .{ .small = .{
            .id = -7,
            .parts = 1,
            .name = "sticker.webp",
            .md5_checksum = "",
        } },
        .mime_type = "image/webp",
        .file_name = "sticker.webp",
        .width = 512,
        .height = 256,
        .sticker = .{ .alt = "wave" },
    };
}

test "static WebP sticker encodes image size filename and typed sticker attributes" {
    const document = testStickerDocument();
    var storage: [2048]u8 = undefined;
    var writer: tl.Writer = .{ .output = &storage };
    try document.encode(&writer);
    const decoded = (try api.full.InputMedia.decode(try writer.written(), .{}))
        .inputMediaUploadedDocument;
    try std.testing.expectEqualStrings("image/webp", decoded.mime_type);
    try std.testing.expect(decoded.file == .inputFile);
    try std.testing.expectEqual(@as(u32, 3), decoded.attributes.count);
    var iterator = decoded.attributes.iterator();
    const dimensions = (try iterator.next()).?.documentAttributeImageSize;
    try std.testing.expectEqual(@as(i32, 512), dimensions.w);
    try std.testing.expectEqual(@as(i32, 256), dimensions.h);
    try std.testing.expectEqualStrings(
        "sticker.webp",
        (try iterator.next()).?.documentAttributeFilename.file_name,
    );
    const sticker = (try iterator.next()).?.documentAttributeSticker;
    try std.testing.expectEqual(@as(u32, 0), sticker.flags);
    try std.testing.expect(!sticker.mask and sticker.mask_coords == null);
    try std.testing.expectEqualStrings("wave", sticker.alt);
    try std.testing.expect(sticker.stickerset == .inputStickerSetEmpty);
    try std.testing.expect((try iterator.next()) == null);

    writer.position = 0;
    try (UploadMedia{ .peer = .self, .media = document }).encode(&writer);
    const resolve = try api.full.MessagesUploadMedia.decode(try writer.written(), .{});
    try std.testing.expectEqual(
        @as(u32, 3),
        resolve.media.inputMediaUploadedDocument.attributes.count,
    );
    writer.position = 0;
    try (SendMedia{ .peer = .self, .media = document, .random_id = 12 }).encode(&writer);
    const sent = try api.full.MessagesSendMedia.decode(try writer.written(), .{});
    try std.testing.expectEqual(
        @as(u32, 3),
        sent.media.inputMediaUploadedDocument.attributes.count,
    );
}

test "document attribute slices preserve legacy capacity and reject short storage" {
    var document = testStickerDocument();
    var legacy: [2]api.full.DocumentAttribute = @splat(.{
        .documentAttributeFilename = .{ .file_name = "untouched" },
    });
    try std.testing.expectError(error.NoSpace, document.toTl(&legacy));
    for (legacy) |attribute| {
        try std.testing.expectEqualStrings(
            "untouched",
            attribute.documentAttributeFilename.file_name,
        );
    }
    document.sticker = null;
    const ordinary = try document.toTl(&legacy);
    try std.testing.expectEqual(@as(u32, 2), ordinary.inputMediaUploadedDocument.attributes.count);
    document.width = null;
    document.height = null;
    var single: [1]api.full.DocumentAttribute = undefined;
    try std.testing.expectEqual(
        @as(u32, 1),
        (try document.toTl(&single)).inputMediaUploadedDocument.attributes.count,
    );
    var none: [0]api.full.DocumentAttribute = .{};
    try std.testing.expectError(error.NoSpace, document.toTl(&none));
}

test "sticker metadata validates dimensions MIME rendering mode and sticker set identity" {
    const dimensions = [_][2]?i32{
        .{ 0, 512 },    .{ 512, 0 },    .{ -1, 512 },    .{ 512, -1 },
        .{ null, 512 }, .{ 512, null }, .{ null, null }, .{ 513, 512 },
        .{ 512, 513 },  .{ 256, 256 },
    };
    var attributes: [max_document_attributes]api.full.DocumentAttribute = undefined;
    for (dimensions) |size| {
        var document = testStickerDocument();
        document.width = size[0];
        document.height = size[1];
        try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
    }
    const invalid = [_]Sticker{
        .{ .alt = "" },
        .{ .alt = "\xff" },
        .{ .alt = "wave", .stickerset = .{ .inputStickerSetID = .{ .id = 0, .access_hash = 1 } } },
        .{ .alt = "wave", .stickerset = .{ .inputStickerSetID = .{ .id = 1, .access_hash = 0 } } },
        .{ .alt = "wave", .stickerset = .{ .inputStickerSetShortName = .{
            .short_name = "bad/name",
        } } },
        .{ .alt = "wave", .stickerset = .{ .inputStickerSetAnimatedEmoji = .{} } },
    };
    for (invalid) |sticker| {
        var document = testStickerDocument();
        document.sticker = sticker;
        try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
    }
    var document = testStickerDocument();
    document.mime_type = "image/png";
    try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
    document.mime_type = "image/webp";
    document.force_file = true;
    try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
    document.force_file = false;
    document.sticker.?.stickerset = .{ .inputStickerSetID = .{ .id = 7, .access_hash = -8 } };
    _ = try document.toTl(&attributes);
    try std.testing.expectEqual(
        @as(i64, 7),
        attributes[2].documentAttributeSticker.stickerset.inputStickerSetID.id,
    );
    document.sticker.?.stickerset = .{ .inputStickerSetShortName = .{ .short_name = "my_set" } };
    _ = try document.toTl(&attributes);
    try std.testing.expectEqualStrings(
        "my_set",
        attributes[2].documentAttributeSticker.stickerset.inputStickerSetShortName.short_name,
    );
    document.sticker = null;
    document.width = -1;
    try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
}

fn testMotionSticker(format: Sticker.Format) UploadedDocument {
    var document = testStickerDocument();
    document.sticker.?.format = format;
    if (format == .animated_tgs) {
        document.mime_type = "application/x-tgsticker";
        document.file_name = "sticker.tgs";
        document.height = 512;
    } else {
        document.mime_type = "video/webm";
        document.file_name = "sticker.webm";
        document.sticker.?.duration = 3;
    }
    return document;
}

fn expectMotionAttributes(media: api.full.InputMedia, document: UploadedDocument) !void {
    const uploaded = media.inputMediaUploadedDocument;
    try std.testing.expectEqualStrings(document.mime_type, uploaded.mime_type);
    try std.testing.expectEqual(@as(u32, 4), uploaded.attributes.count);
    var attributes = uploaded.attributes.iterator();
    const image = (try attributes.next()).?.documentAttributeImageSize;
    try std.testing.expectEqual(document.width.?, image.w);
    try std.testing.expectEqual(document.height.?, image.h);
    try std.testing.expectEqualStrings(
        document.file_name,
        (try attributes.next()).?.documentAttributeFilename.file_name,
    );
    try std.testing.expectEqualStrings(
        "wave",
        (try attributes.next()).?.documentAttributeSticker.alt,
    );
    const motion = (try attributes.next()).?;
    if (document.sticker.?.format == .animated_tgs) {
        try std.testing.expect(motion == .documentAttributeAnimated);
    } else {
        const video = motion.documentAttributeVideo;
        try std.testing.expectEqual(@as(u32, 8), video.flags);
        try std.testing.expect(
            video.nosound and !video.round_message and !video.supports_streaming,
        );
        try std.testing.expectEqual(document.sticker.?.duration.?, video.duration);
        try std.testing.expectEqual(document.width.?, video.w);
        try std.testing.expectEqual(document.height.?, video.h);
        try std.testing.expect(video.video_codec == null and video.video_start_ts == null);
        try std.testing.expect(video.preload_prefix_size == null);
    }
    try std.testing.expect((try attributes.next()) == null);
}

test "TGS and WebM sticker wire attributes survive document upload and send encoders" {
    for ([_]Sticker.Format{ .animated_tgs, .video_webm }) |format| {
        const document = testMotionSticker(format);
        var bytes: [4096]u8 = undefined;
        var writer: tl.Writer = .{ .output = &bytes };
        try document.encode(&writer);
        try expectMotionAttributes(
            try api.full.InputMedia.decode(try writer.written(), .{}),
            document,
        );
        writer.position = 0;
        try (UploadMedia{ .peer = .self, .media = document }).encode(&writer);
        const uploaded = try api.full.MessagesUploadMedia.decode(try writer.written(), .{});
        try expectMotionAttributes(uploaded.media, document);
        writer.position = 0;
        try (SendMedia{ .peer = .self, .media = document, .random_id = 19 }).encode(&writer);
        const sent = try api.full.MessagesSendMedia.decode(try writer.written(), .{});
        try expectMotionAttributes(sent.media, document);
    }
}

fn expectInvalidStickerUnchanged(document: UploadedDocument) !void {
    var attributes: [max_document_attributes]api.full.DocumentAttribute = @splat(.{
        .documentAttributeFilename = .{ .file_name = "untouched" },
    });
    try std.testing.expectError(error.InvalidLength, document.toTl(&attributes));
    for (attributes) |attribute| {
        try std.testing.expectEqualStrings(
            "untouched",
            attribute.documentAttributeFilename.file_name,
        );
    }
}

test "motion stickers reject invalid metadata and short slices before writing attributes" {
    for ([_]Sticker.Format{ .static_webp, .animated_tgs, .video_webm }) |format| {
        const base = if (format == .static_webp)
            testStickerDocument()
        else
            testMotionSticker(format);
        for ([_][]const u8{ "image/webp", "application/x-tgsticker", "video/webm" }) |mime| {
            if (std.mem.eql(u8, mime, base.mime_type)) continue;
            var document = base;
            document.mime_type = mime;
            try expectInvalidStickerUnchanged(document);
        }
        var forced = base;
        forced.force_file = true;
        try expectInvalidStickerUnchanged(forced);
        for ([_][2]?i32{
            .{ null, 512 }, .{ 512, null }, .{ 0, 512 },   .{ 512, -1 },
            .{ 513, 512 },  .{ 512, 513 },  .{ 256, 256 },
        }) |size| {
            var document = base;
            document.width = size[0];
            document.height = size[1];
            try expectInvalidStickerUnchanged(document);
        }
        if (format != .video_webm) {
            var document = base;
            document.sticker.?.duration = 1;
            try expectInvalidStickerUnchanged(document);
        } else {
            const invalid = [_]?f64{
                null,              0,                  -1, 3.001, std.math.nan(f64),
                std.math.inf(f64), -std.math.inf(f64),
            };
            for (invalid) |duration| {
                var document = base;
                document.sticker.?.duration = duration;
                try expectInvalidStickerUnchanged(document);
            }
            var document = base;
            document.sticker.?.duration = 0.001;
            var attributes: [max_document_attributes]api.full.DocumentAttribute = undefined;
            _ = try document.toTl(&attributes);
        }
        if (format == .animated_tgs) {
            var document = base;
            document.height = 256;
            try expectInvalidStickerUnchanged(document);
        }
        if (format != .static_webp) {
            var short: [3]api.full.DocumentAttribute = @splat(.{
                .documentAttributeFilename = .{ .file_name = "untouched" },
            });
            try std.testing.expectError(error.NoSpace, base.toTl(&short));
            for (short) |attribute| {
                try std.testing.expectEqualStrings(
                    "untouched",
                    attribute.documentAttributeFilename.file_name,
                );
            }
        }
    }
}
