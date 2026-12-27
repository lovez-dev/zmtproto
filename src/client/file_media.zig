//! Photo/document resolution and durable at-most-one automatic media send attempt.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api.full;
const upload = zmt.api.upload;
const Control = @import("files.zig").Control;
const tl = zmt.tl;
/// Apply the same bounds to pre-ACK delivery, journal replay and ID confirmation.
pub const limits: zmt.api.ResponseLimits = .{
    .max_string_bytes = zmt.api.messages.response_limits.max_string_bytes,
    .max_blob_bytes = 1024 * 1024,
    .max_vector_items = 4096,
};

pub const Media = union(enum) {
    photo: upload.UploadedPhoto,
    document: upload.UploadedDocument,
    existing: api.InputMedia,

    fn toTl(self: Media, attributes: []api.DocumentAttribute) !api.InputMedia {
        return switch (self) {
            .photo => |photo| try photo.toTl(),
            .document => |document| try document.toTl(attributes),
            .existing => |media| switch (media) {
                .inputMediaPhoto, .inputMediaDocument => media,
                else => error.InvalidMedia,
            },
        };
    }
};

pub const MediaItem = struct {
    media: Media,
    caption: []const u8 = "",
    /// Persist this ID with the upload or choose it once before preparing a send.
    random_id: i64,
    /// Resolve uploaded parts in this DC before sending references on options.dc.
    /// Null keeps the existing same-DC behavior. Existing references need no upload DC.
    upload_dc: ?i32 = null,
};

pub const SendOptions = struct {
    dc: i32,
    peer: api.InputPeer,
    session: [32]u8,
    /// Enables exact v1 journal migration only for the verified current key/account.
    legacy_session: ?[32]u8 = null,
    silent: bool = false,
    control: Control,
    /// Dedicated locked Store, distinct from every upload/download checkpoint.
    /// An in-flight record blocks further automatic sends until external reconciliation.
    journal: *upload.state.Store,
};

pub const ResolvedMedia = struct {
    kind: enum { photo, document },
    id: i64,
    access_hash: i64,
    reference: [4096]u8 = undefined,
    reference_len: usize,
    spoiler: bool = false,

    pub fn clear(self: *ResolvedMedia) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Borrows self.reference until encoded. Reusing the RPC buffer is safe.
    pub fn inputMedia(self: *const ResolvedMedia) api.InputMedia {
        const reference = self.reference[0..self.reference_len];
        return switch (self.kind) {
            .photo => .{ .inputMediaPhoto = .{
                .flags = if (self.spoiler) 2 else 0,
                .spoiler = self.spoiler,
                .id = .{ .inputPhoto = .{
                    .id = self.id,
                    .access_hash = self.access_hash,
                    .file_reference = reference,
                } },
            } },
            .document => .{ .inputMediaDocument = .{
                .flags = if (self.spoiler) 4 else 0,
                .spoiler = self.spoiler,
                .id = .{ .inputDocument = .{
                    .id = self.id,
                    .access_hash = self.access_hash,
                    .file_reference = reference,
                } },
            } },
        };
    }
};

/// Uses generated messages.uploadMedia. Owns the returned reference, permitting
/// the caller to overwrite output immediately. Does not send a chat message.
pub fn resolveMedia(
    router: anytype,
    media: Media,
    output: []u8,
    options: SendOptions,
) !ResolvedMedia {
    try options.control.check(router);
    var attributes: [upload.max_document_attributes]api.DocumentAttribute = undefined;
    defer std.crypto.secureZero(u8, output);
    const input = try media.toTl(&attributes);
    // uploadMedia may omit the caller's spoiler flag in its resolved reference.
    const spoiler = switch (input) {
        .inputMediaUploadedPhoto => |photo| photo.spoiler,
        .inputMediaUploadedDocument => |document| document.spoiler,
        .inputMediaPhoto => |photo| photo.spoiler,
        .inputMediaDocument => |document| document.spoiler,
        else => false,
    };
    const body = try router.call(options.dc, api.MessagesUploadMedia{
        .flags = 0,
        .peer = options.peer,
        .media = input,
    }, output, options.control.deadline);
    const result = try api.MessageMedia.decode(body, limits);
    var owned: ResolvedMedia = undefined;
    const reference = switch (result) {
        .messageMediaPhoto => |value| blk: {
            const photo = value.photo orelse return error.InvalidMedia;
            if (photo != .photo) return error.InvalidMedia;
            owned = .{
                .kind = .photo,
                .id = photo.photo.id,
                .access_hash = photo.photo.access_hash,
                .reference_len = photo.photo.file_reference.len,
                .spoiler = spoiler or value.spoiler,
            };
            break :blk photo.photo.file_reference;
        },
        .messageMediaDocument => |value| blk: {
            const document = value.document orelse return error.InvalidMedia;
            if (document != .document) return error.InvalidMedia;
            owned = .{
                .kind = .document,
                .id = document.document.id,
                .access_hash = document.document.access_hash,
                .reference_len = document.document.file_reference.len,
                .spoiler = spoiler or value.spoiler,
            };
            break :blk document.document.file_reference;
        },
        else => return error.InvalidMedia,
    };
    if (owned.id == 0 or reference.len > owned.reference.len) return error.InvalidMedia;
    @memcpy(owned.reference[0..reference.len], reference);
    return owned;
}

const Phase = enum(u32) { prepared = 0, in_flight = 1, sent = 2 };
const journal_capacity = limits.max_blob_bytes + 8192;
const Journal = struct {
    phase: Phase,
    binding: [32]u8,
    submission: [32]u8,
    ids: [10]i64 = @splat(0),
    count: u32,
    result: []const u8 = "",
    legacy: bool = false,

    fn encode(self: Journal, output: []u8) ![]const u8 {
        var writer: tl.Writer = .{ .output = output };
        try writer.writeInt(u32, 0x4d534a32);
        try writer.writeInt(u32, @backingInt(self.phase));
        try writer.writeBytes(&self.binding);
        try writer.writeBytes(&self.submission);
        try writer.writeInt(u32, self.count);
        for (self.ids) |id| try writer.writeInt(i64, id);
        try writer.writeBytes(self.result);
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(try writer.written(), &hash, .{});
        try writer.writeBytes(&hash);
        return writer.written();
    }

    fn decode(bytes: []const u8) !Journal {
        if (bytes.len < 164 or bytes.len > journal_capacity) return error.InvalidCheckpoint;
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 36], &hash, .{});
        var reader: tl.Reader = .{ .input = bytes };
        const magic = try reader.readInt(u32);
        if (magic != 0x4d534a31 and magic != 0x4d534a32) return error.InvalidCheckpoint;
        const phase = std.enums.fromInt(Phase, try reader.readInt(u32)) orelse
            return error.InvalidCheckpoint;
        const binding = try reader.readBytes(32);
        if (binding.len != 32) return error.InvalidCheckpoint;
        const submission = if (magic == 0x4d534a32) try reader.readBytes(32) else binding;
        if (submission.len != 32) return error.InvalidCheckpoint;
        var result: Journal = .{
            .phase = phase,
            .binding = binding[0..32].*,
            .submission = submission[0..32].*,
            .count = try reader.readInt(u32),
            .legacy = magic == 0x4d534a31,
        };
        if (result.count == 0 or result.count > 10) return error.InvalidCheckpoint;
        for (&result.ids) |*id| id.* = try reader.readInt(i64);
        if (!result.legacy) {
            result.result = try reader.readBytes(limits.max_blob_bytes);
            if ((phase == .sent) != (result.result.len != 0)) return error.InvalidCheckpoint;
        }
        if (!std.mem.eql(u8, &hash, try reader.readBytes(32))) return error.InvalidCheckpoint;
        try reader.finish();
        return result;
    }

    fn save(self: Journal, store: *upload.state.Store) !void {
        const bytes = try std.heap.page_allocator.alloc(u8, 256 + self.result.len);
        defer {
            std.crypto.secureZero(u8, bytes);
            std.heap.page_allocator.free(bytes);
        }
        try store.writeBytes(try self.encode(bytes));
    }
};

fn stableMedia(input: api.InputMedia) api.InputMedia {
    var result = input;
    switch (result) {
        .inputMediaPhoto => |*photo| switch (photo.id) {
            .inputPhoto => |*id| id.file_reference = "",
            else => {},
        },
        .inputMediaDocument => |*document| switch (document.id) {
            .inputDocument => |*id| id.file_reference = "",
            else => {},
        },
        else => {},
    }
    return result;
}

fn prepare(items: []const MediaItem, output: []u8, options: SendOptions) !Journal {
    if (options.dc <= 0 or std.mem.allEqual(u8, &options.session, 0)) return error.InvalidOptions;
    var journal: Journal = .{
        .phase = .prepared,
        .binding = undefined,
        .submission = undefined,
        .count = @intCast(items.len),
    };
    var stable = std.crypto.hash.sha2.Sha256.init(.{});
    stable.update("zmtproto media intent v2");
    stable.update(&options.session);
    var exact = std.crypto.hash.sha2.Sha256.init(.{});
    exact.update("zmtproto media journal v1");
    exact.update(&options.session);
    var legacy = std.crypto.hash.sha2.Sha256.init(.{});
    legacy.update("zmtproto media journal v1");
    legacy.update(&(options.legacy_session orelse options.session));
    var route: [4]u8 = undefined;
    std.mem.writeInt(i32, &route, options.dc, .little);
    exact.update(&route);
    legacy.update(&route);
    for (items, 0..) |item, index| {
        if (item.random_id == 0 or item.caption.len > 16384) return error.InvalidMedia;
        const upload_dc = item.upload_dc orelse options.dc;
        if (upload_dc <= 0) return error.InvalidOptions;
        std.mem.writeInt(i32, &route, upload_dc, .little);
        exact.update(&route);
        legacy.update(&route);
        for (items[0..index]) |prior| {
            if (prior.random_id == item.random_id) return error.DuplicateRandomId;
        }
        var attributes: [upload.max_document_attributes]api.DocumentAttribute = undefined;
        var query: api.MessagesSendMedia = .{
            .flags = if (options.silent) 32 else 0,
            .silent = options.silent,
            .peer = options.peer,
            .media = try item.media.toTl(&attributes),
            .message = item.caption,
            .random_id = item.random_id,
        };
        var writer: tl.Writer = .{ .output = output };
        try query.encode(&writer);
        exact.update(try writer.written());
        legacy.update(try writer.written());
        query.media = stableMedia(query.media);
        writer = .{ .output = output };
        try query.encode(&writer);
        stable.update(try writer.written());
        journal.ids[index] = item.random_id;
    }
    stable.final(&journal.binding);
    exact.final(&journal.submission);
    var legacy_submission: [32]u8 = undefined;
    legacy.final(&legacy_submission);
    const storage = try std.heap.page_allocator.alloc(u8, journal_capacity);
    defer {
        std.crypto.secureZero(u8, storage);
        std.heap.page_allocator.free(storage);
    }
    if (try options.journal.readBytes(storage)) |bytes| {
        const saved = try Journal.decode(bytes);
        const expected = if (saved.legacy) legacy_submission else journal.binding;
        if (!std.mem.eql(u8, &saved.binding, &expected) or
            !std.mem.eql(i64, &saved.ids, &journal.ids) or saved.count != journal.count)
        {
            return error.ResumeMismatch;
        }
        const submission = if (saved.legacy) legacy_submission else journal.submission;
        if (saved.phase != .prepared and
            !std.mem.eql(u8, &saved.submission, &submission)) return error.ResumeMismatch;
        switch (saved.phase) {
            .sent => {
                if (saved.legacy) return error.AlreadySent;
                _ = try api.Updates.decode(saved.result, limits);
                if (saved.result.len > output.len) return error.BufferTooSmall;
                @memcpy(output[0..saved.result.len], saved.result);
                journal.phase = .sent;
                journal.result = output[0..saved.result.len];
                return journal;
            },
            .in_flight => return error.SendUncertain,
            .prepared => {},
        }
    }
    try journal.save(options.journal);
    return journal;
}

/// Returns a validated Updates body borrowing output. Any error after the durable
/// in-flight marker requires caller reconciliation; a subsequent call will refuse
/// to resend. Random IDs are retained even across process crashes.
pub fn sendMedia(router: anytype, item: MediaItem, output: []u8, options: SendOptions) ![]const u8 {
    try options.control.check(router);
    var journal = try prepare(&.{item}, output, options);
    if (journal.phase == .sent) return journal.result;
    var attributes: [upload.max_document_attributes]api.DocumentAttribute = undefined;
    var resolved: ?ResolvedMedia = null;
    defer if (resolved) |*reference| reference.clear();
    var input = try item.media.toTl(&attributes);
    if (item.upload_dc) |dc| {
        if (dc != options.dc and item.media != .existing) {
            var resolve_options = options;
            resolve_options.dc = dc;
            resolved = try resolveMedia(router, item.media, output, resolve_options);
            input = resolved.?.inputMedia();
        }
    }
    const query: api.MessagesSendMedia = .{
        .flags = if (options.silent) 32 else 0,
        .silent = options.silent,
        .peer = options.peer,
        .media = input,
        .message = item.caption,
        .random_id = item.random_id,
    };
    var writer: tl.Writer = .{ .output = output };
    try query.encode(&writer);
    try options.control.check(router);
    journal.phase = .in_flight;
    try journal.save(options.journal);
    const body = router.call(options.dc, query, output, options.control.deadline) catch
        return error.SendUncertain;
    if (body.len > limits.max_blob_bytes) return error.SendUncertain;
    _ = api.Updates.decode(body, limits) catch return error.SendUncertain;
    journal.phase = .sent;
    journal.result = body;
    try journal.save(options.journal);
    return body;
}

/// Resolves every uploaded photo/document using messages.uploadMedia before the
/// single generated messages.sendMultiMedia call. Resolution failures send nothing;
/// a failed send leaves a durable uncertain marker and is never automatically retried.
/// Telegram albums contain 2..10 items; captions and random IDs are per item.
pub fn sendAlbum(
    router: anytype,
    items: []const MediaItem,
    output: []u8,
    options: SendOptions,
) ![]const u8 {
    if (items.len < 2 or items.len > 10) return error.InvalidAlbumSize;
    try options.control.check(router);
    var journal = try prepare(items, output, options);
    if (journal.phase == .sent) return journal.result;
    var references: [10]ResolvedMedia = undefined;
    var reference_count: usize = 0;
    defer for (references[0..reference_count]) |*reference| reference.clear();
    var singles: [10]api.InputSingleMedia = undefined;
    for (items, 0..) |item, index| {
        const media = switch (item.media) {
            .existing => |existing| existing,
            else => blk: {
                var resolve_options = options;
                resolve_options.dc = item.upload_dc orelse options.dc;
                references[reference_count] = try resolveMedia(
                    router,
                    item.media,
                    output,
                    resolve_options,
                );
                const value = references[reference_count].inputMedia();
                reference_count += 1;
                break :blk value;
            },
        };
        singles[index] = .{
            .flags = 0,
            .media = media,
            .random_id = item.random_id,
            .message = item.caption,
        };
    }
    const query: api.MessagesSendMultiMedia = .{
        .flags = if (options.silent) 32 else 0,
        .silent = options.silent,
        .peer = options.peer,
        .multi_media = try @FieldType(api.MessagesSendMultiMedia, "multi_media").fromSlice(
            singles[0..items.len],
            .{},
        ),
    };
    // Validate the entire album before making the send durable and irreversible.
    var writer: tl.Writer = .{ .output = output };
    try query.encode(&writer);
    try options.control.check(router);
    journal.phase = .in_flight;
    try journal.save(options.journal);
    const body = router.call(options.dc, query, output, options.control.deadline) catch
        return error.SendUncertain;
    if (body.len > limits.max_blob_bytes) return error.SendUncertain;
    _ = api.Updates.decode(body, limits) catch return error.SendUncertain;
    journal.phase = .sent;
    journal.result = body;
    try journal.save(options.journal);
    return body;
}
