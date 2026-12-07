//! Deterministic transport boundary fixture; never opens a network connection.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api.full;
const upload = zmt.api.upload;
const tl = zmt.tl;

pub const Router = struct {
    io: std.Io = std.testing.io,
    mutex: std.Io.Mutex = .init,
    content: []const u8 = "",
    clock: u64 = 1,
    dc: i32 = 2,
    migrate_from: ?i32 = null,
    production_errors: bool = false,
    migration: ?zmt.api.dc_migration.Migration = null,
    send_dc: ?i32 = null,
    last_send_existing: bool = false,
    expected_sticker: ?struct {
        width: i32,
        height: i32,
        alt: []const u8,
        thumb: bool = false,
        format: upload.Sticker.Format = .static_webp,
        duration: ?f64 = null,
    } = null,
    expected_document: ?struct { id: i64, access_hash: i64, reference: []const u8 } = null,
    sticker_queries: u32 = 0,
    use_cdn: bool = false,
    cdn_hashes_missing: bool = false,
    bad_hash: bool = false,
    bad_key: bool = false,
    missing_hash_reply: bool = false,
    expired_token: bool = false,
    expire_after: u64 = 0,
    expire_hash: bool = false,
    expire_reupload: bool = false,
    token_message: []const u8 = "FILE_TOKEN_INVALID",
    diagnostic: [64]u8 = @splat(0),
    diagnostic_len: usize = 0,

    hash_size: u32 = 4096,
    reupload_needed: bool = false,
    reuploaded: bool = false,
    fail_part: ?i32 = null,
    fail_resolve: ?u32 = null,
    fail_send: bool = false,
    part_counts: [4096]u32 = @splat(0),
    file_id: ?i64 = null,
    part_calls: u32 = 0,
    get_calls: u32 = 0,
    hash_calls: u32 = 0,
    reupload_calls: u32 = 0,
    resolve_calls: u32 = 0,
    send_calls: u32 = 0,
    album_calls: u32 = 0,
    last_random_ids: [10]i64 = @splat(0),
    last_offsets: [16]u64 = @splat(0),
    offset_count: usize = 0,

    pub fn rpcFailure(self: *const Router) ?struct { code: i32, message: []const u8 } {
        if (self.diagnostic_len == 0) return null;
        return .{ .code = 400, .message = self.diagnostic[0..self.diagnostic_len] };
    }

    fn tokenFailure(self: *Router, output: []u8) ![]const u8 {
        if (self.production_errors) {
            self.diagnostic_len = self.token_message.len;
            @memcpy(self.diagnostic[0..self.diagnostic_len], self.token_message);
            @memset(output, 0);
            return error.RpcError;
        }
        var writer: tl.Writer = .{ .output = output };
        try writer.writeInt(u32, zmt.mtproto.rpc.rpc_error_constructor);
        try writer.writeInt(i32, 400);
        try writer.writeString(self.token_message);
        return writer.written();
    }
    fn checkMedia(self: *Router, media: api.InputMedia, sending: bool) !void {
        if (self.expected_sticker) |expected| {
            if (media == .inputMediaUploadedDocument) {
                const document = media.inputMediaUploadedDocument;
                const mime = switch (expected.format) {
                    .static_webp => "image/webp",
                    .animated_tgs => "application/x-tgsticker",
                    .video_webm => "video/webm",
                };
                try std.testing.expectEqualStrings(mime, document.mime_type);
                try std.testing.expect(!document.force_file);
                try std.testing.expectEqual(expected.thumb, document.thumb != null);
                const count: u32 = if (expected.format == .static_webp) 3 else 4;
                try std.testing.expectEqual(count, document.attributes.count);
                var attributes = document.attributes.iterator();
                const image = (try attributes.next()).?.documentAttributeImageSize;
                try std.testing.expectEqual(expected.width, image.w);
                try std.testing.expectEqual(expected.height, image.h);
                try std.testing.expectEqualStrings(
                    switch (expected.format) {
                        .static_webp => "sticker.webp",
                        .animated_tgs => "sticker.tgs",
                        .video_webm => "sticker.webm",
                    },
                    (try attributes.next()).?.documentAttributeFilename.file_name,
                );
                const sticker = (try attributes.next()).?.documentAttributeSticker;
                try std.testing.expectEqual(@as(u32, 0), sticker.flags);
                try std.testing.expect(!sticker.mask and sticker.mask_coords == null);
                try std.testing.expectEqualStrings(expected.alt, sticker.alt);
                try std.testing.expect(sticker.stickerset == .inputStickerSetEmpty);
                switch (expected.format) {
                    .static_webp => {},
                    .animated_tgs => {
                        try std.testing.expect(
                            (try attributes.next()).? == .documentAttributeAnimated,
                        );
                    },
                    .video_webm => {
                        const video = (try attributes.next()).?.documentAttributeVideo;
                        try std.testing.expectEqual(@as(u32, 8), video.flags);
                        try std.testing.expect(video.nosound);
                        try std.testing.expect(!video.round_message and !video.supports_streaming);
                        try std.testing.expectEqual(expected.duration.?, video.duration);
                        try std.testing.expectEqual(expected.width, video.w);
                        try std.testing.expectEqual(expected.height, video.h);
                        try std.testing.expect(video.preload_prefix_size == null);
                        try std.testing.expect(
                            video.video_start_ts == null and video.video_codec == null,
                        );
                    },
                }
                try std.testing.expect((try attributes.next()) == null);
                self.sticker_queries += 1;
            } else try std.testing.expect(media == .inputMediaDocument);
        }
        if (if (sending) self.expected_document else null) |expected| {
            try std.testing.expect(media == .inputMediaDocument);
            const document = media.inputMediaDocument.id.inputDocument;
            try std.testing.expectEqual(expected.id, document.id);
            try std.testing.expectEqual(expected.access_hash, document.access_hash);
            try std.testing.expectEqualStrings(expected.reference, document.file_reference);
        }
    }

    pub fn now(self: *Router) u64 {
        return self.clock;
    }

    fn encoded(value: anytype, output: []u8) ![]const u8 {
        var writer: tl.Writer = .{ .output = output };
        try value.encode(&writer);
        return writer.written();
    }

    fn migrationBody(output: []u8) ![]const u8 {
        var writer: tl.Writer = .{ .output = output };
        try writer.writeInt(u32, zmt.mtproto.rpc.rpc_error_constructor);
        try writer.writeInt(i32, 303);
        try writer.writeString("FILE_MIGRATE_2");
        return writer.written();
    }

    fn hash(self: *Router, offset: u64) !api.FileHash {
        if (offset >= self.content.len) return error.InvalidOffset;
        const start = offset / self.hash_size * self.hash_size;
        const length = @min(self.hash_size, self.content.len - start);
        // The returned digest is filled by hashResponse or redirect in their scope.
        return .{ .offset = @intCast(start), .limit = @intCast(length), .hash = "" };
    }

    fn hashResponse(self: *Router, offset: u64, output: []u8) ![]const u8 {
        var digest: [32]u8 = undefined;
        var item = try self.hash(offset);
        std.crypto.hash.sha2.Sha256.hash(
            self.content[@intCast(item.offset)..][0..@intCast(item.limit)],
            &digest,
            .{},
        );
        if (self.bad_hash) digest[0] ^= 1;
        item.hash = &digest;
        const Result = api.UploadGetCdnFileHashes.Result;
        const vector = try Result.fromSlice(if (self.missing_hash_reply) &.{} else &.{item}, .{});
        return encoded(vector, output);
    }

    pub fn call(self: *Router, dc: i32, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        if (deadline <= self.clock) return error.DeadlineExceeded;
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        self.diagnostic_len = 0;
        const T = @TypeOf(query);
        if (T == upload.SaveFilePart or T == upload.SaveBigFilePart) {
            if (self.migrate_from == dc) {
                self.migration = .{ .reason = .file, .dc = 2 };
                if (self.production_errors) return error.DcMigration;
                return migrationBody(output);
            }
            try std.testing.expectEqual(self.dc, dc);
            if (self.file_id) |id| {
                try std.testing.expectEqual(id, query.file_id);
            } else self.file_id = query.file_id;
            self.part_calls += 1;
            if (self.fail_part == query.file_part) return error.Disconnected;
            const offset: usize = @as(usize, @intCast(query.file_part)) *
                (if (T == upload.SaveBigFilePart) @as(usize, 524288) else 1024);
            if (self.content.len != 0) {
                try std.testing.expectEqualSlices(
                    u8,
                    self.content[offset..][0..query.bytes.len],
                    query.bytes,
                );
            }
            self.part_counts[@intCast(query.file_part)] += 1;
            std.mem.writeInt(u32, output[0..4], 0x997275b5, .little);
            return output[0..4];
        } else if (T == api.UploadGetFile) {
            self.get_calls += 1;
            if (self.migrate_from == dc) {
                self.migration = .{ .reason = .file, .dc = 2 };
                if (self.production_errors) return error.DcMigration;
                return migrationBody(output);
            }
            try std.testing.expectEqual(self.dc, dc);
            try std.testing.expect(query.precise);
            const offset: usize = @intCast(query.offset);
            if (self.offset_count < self.last_offsets.len) {
                self.last_offsets[self.offset_count] = @intCast(offset);
                self.offset_count += 1;
            }
            try std.testing.expectEqual(@as(i64, 0), @mod(query.offset, 4096));
            try std.testing.expectEqual(@as(i32, 0), @mod(query.limit, 4096));
            if (self.use_cdn and query.cdn_supported) {
                var digest: [32]u8 = undefined;
                var item = try self.hash(offset);
                std.crypto.hash.sha2.Sha256.hash(
                    self.content[@intCast(item.offset)..][0..@intCast(item.limit)],
                    &digest,
                    .{},
                );
                if (self.bad_hash) digest[0] ^= 1;
                item.hash = &digest;
                const HashVector = api.UploadGetCdnFileHashes.Result;
                const value: api.UploadFile = .{ .fileCdnRedirect = .{
                    .dc_id = 9,
                    .file_token = "cdn-file-token",
                    .encryption_key = if (self.bad_key) "bad" else &@as([32]u8, @splat(7)),
                    .encryption_iv = &@as([16]u8, @splat(3)),
                    .file_hashes = try HashVector.fromSlice(
                        if (self.cdn_hashes_missing) &.{} else &.{item},
                        .{},
                    ),
                } };
                return encoded(value, output);
            }
            const length = @min(@as(usize, @intCast(query.limit)), self.content.len - offset);
            return encoded(@as(api.UploadFile, .{ .file = .{
                .type = .{ .fileUnknown = .{} },
                .mtime = 0,
                .bytes = self.content[offset..][0..length],
            } }), output);
        } else if (T == api.UploadGetCdnFileHashes) {
            try std.testing.expectEqual(self.dc, dc);
            try std.testing.expectEqualStrings("cdn-file-token", query.file_token);
            self.hash_calls += 1;
            if (self.expire_hash) return self.tokenFailure(output);
            return self.hashResponse(@intCast(query.offset), output);
        } else if (T == api.UploadReuploadCdnFile) {
            try std.testing.expectEqual(self.dc, dc);
            try std.testing.expectEqualStrings("cdn-file-token", query.file_token);
            try std.testing.expectEqualStrings("reupload-token", query.request_token);
            self.reupload_calls += 1;
            if (self.expire_reupload) return self.tokenFailure(output);
            self.reuploaded = true;
            return self.hashResponse(0, output);
        } else if (T == api.UploadGetCdnFile) {
            try std.testing.expectEqual(@as(i32, 9), dc);
            try std.testing.expectEqualStrings("cdn-file-token", query.file_token);
            if (self.expired_token and @as(u64, @intCast(query.offset)) >= self.expire_after) {
                return self.tokenFailure(output);
            }
            if (self.reupload_needed and !self.reuploaded) {
                return encoded(@as(api.UploadCdnFile, .{ .cdnFileReuploadNeeded = .{
                    .request_token = "reupload-token",
                } }), output);
            }
            const offset: usize = @intCast(query.offset);
            const length = @min(@as(usize, @intCast(query.limit)), self.content.len - offset);
            const bytes = try std.testing.allocator.dupe(u8, self.content[offset..][0..length]);
            defer std.testing.allocator.free(bytes);
            try upload.cdn.crypt(bytes, @splat(7), @splat(3), offset);
            return encoded(@as(api.UploadCdnFile, .{ .cdnFile = .{ .bytes = bytes } }), output);
        } else if (T == api.MessagesUploadMedia) {
            try std.testing.expectEqual(self.dc, dc);
            self.resolve_calls += 1;
            if (self.expected_sticker != null) {
                const request = try api.MessagesUploadMedia.decode(try encoded(query, output), .{});
                try self.checkMedia(request.media, false);
            }
            if (self.fail_resolve == self.resolve_calls) return error.ResolveFailed;
            const reference = [_]u8{@intCast(self.resolve_calls)};
            const photo = query.media == .inputMediaUploadedPhoto;
            const media: api.MessageMedia = if (photo) .{ .messageMediaPhoto = .{
                .flags = 1,
                .photo = .{ .photo = .{
                    .flags = 0,
                    .id = self.resolve_calls,
                    .access_hash = 42,
                    .file_reference = &reference,
                    .date = 0,
                    .sizes = try @FieldType(@FieldType(api.Photo, "photo"), "sizes").fromSlice(
                        &.{},
                        .{},
                    ),
                    .dc_id = 2,
                } },
            } } else .{ .messageMediaDocument = .{
                .flags = 1,
                .document = .{ .document = .{
                    .flags = 0,
                    .id = self.resolve_calls,
                    .access_hash = 42,
                    .file_reference = &reference,
                    .date = 0,
                    .mime_type = "application/octet-stream",
                    .size = 1024,
                    .dc_id = 2,
                    .attributes = try @FieldType(
                        @FieldType(api.Document, "document"),
                        "attributes",
                    ).fromSlice(&.{}, .{}),
                } },
            } };
            return encoded(media, output);
        } else if (T == api.MessagesSendMedia) {
            try std.testing.expectEqual(self.send_dc orelse self.dc, dc);
            self.last_send_existing = query.media == .inputMediaPhoto or
                query.media == .inputMediaDocument;
            const request = try api.MessagesSendMedia.decode(try encoded(query, output), .{});
            try self.checkMedia(request.media, true);
            self.send_calls += 1;
            self.last_random_ids[0] = query.random_id;
            if (self.fail_send) return error.Disconnected;
            return encoded(@as(api.Updates, .{ .updatesTooLong = .{} }), output);
        } else if (T == api.MessagesSendMultiMedia) {
            try std.testing.expectEqual(self.send_dc orelse self.dc, dc);
            // Encode first to validate pinned flags and all nested references.
            _ = try encoded(query, output);
            self.album_calls += 1;
            var iterator = query.multi_media.iterator();
            var index: usize = 0;
            while (try iterator.next()) |item| : (index += 1) {
                self.last_random_ids[index] = item.random_id;
                const reference = switch (item.media) {
                    .inputMediaPhoto => |value| value.id.inputPhoto.file_reference,
                    .inputMediaDocument => |value| value.id.inputDocument.file_reference,
                    else => return error.InvalidMedia,
                };
                const id = switch (item.media) {
                    .inputMediaPhoto => |value| value.id.inputPhoto.id,
                    .inputMediaDocument => |value| value.id.inputDocument.id,
                    else => unreachable,
                };
                try std.testing.expectEqual(@as(usize, 1), reference.len);
                try std.testing.expectEqual(@as(u8, @intCast(id)), reference[0]);
            }
            if (self.fail_send) return error.Disconnected;
            return encoded(@as(api.Updates, .{ .updatesTooLong = .{} }), output);
        } else @compileError("unhandled fake file RPC type: " ++ @typeName(T));
    }
};
