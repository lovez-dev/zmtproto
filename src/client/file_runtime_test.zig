const std = @import("std");
const zmt = @import("zmtproto");
const files = @import("files.zig");
const Fake = @import("file_fake.zig").Router;
const io = std.testing.io;
const allocator = std.testing.allocator;
const session: [32]u8 = @splat(1);
const location: zmt.api.full.InputFileLocation = .{ .inputDocumentFileLocation = .{
    .id = 8,
    .access_hash = 9,
    .file_reference = "reference",
    .thumb_size = "",
} };

const Buffers = struct {
    data: []u8,
    response: []u8,

    fn init() !Buffers {
        const data = try allocator.alloc(u8, files.max_download_chunk + 8192);
        errdefer allocator.free(data);
        return .{
            .data = data,
            .response = try allocator.alloc(u8, files.max_download_chunk + 8192),
        };
    }

    fn deinit(self: Buffers) void {
        allocator.free(self.data);
        allocator.free(self.response);
    }

    fn download(self: Buffers) files.DownloadBuffers {
        return .{ .bytes = self.data, .response = self.response };
    }
};

fn source(dir: std.Io.Dir, bytes: []const u8) !std.Io.File {
    const file = try dir.createFile(io, "source", .{ .read = true });
    errdefer file.close(io);
    try file.writeStreamingAll(io, bytes);
    try file.sync(io);
    return file;
}

fn expectFile(dir: std.Io.Dir, name: []const u8, expected: []const u8) !void {
    const file = try dir.openFile(io, name, .{});
    defer file.close(io);
    try std.testing.expectEqual(expected.len, (try file.stat(io)).size);
    const actual = try allocator.alloc(u8, expected.len);
    defer allocator.free(actual);
    try std.testing.expectEqual(expected.len, try file.readPositionalAll(io, actual, 0));
    try std.testing.expectEqualSlices(u8, expected, actual);
}

fn downloadOptions(size: u64) files.DownloadOptions {
    return .{
        .dc = 2,
        .session = session,
        .location = location,
        .size = size,
        .chunk_size = 4096,
        .control = .{ .deadline = 100 },
    };
}

test "parallel multipart upload resumes only unacknowledged parts with persistent IDs" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [3073]u8 = @splat(0x5a);
    const file = try source(tmp.dir, &content);
    defer file.close(io);
    var store = try files.Store.init(io, tmp.dir, "upload.state", "upload.lock");
    defer store.deinit();
    var router: Fake = .{ .content = &content, .fail_part = 1 };
    var part0: [1024]u8 = undefined;
    var part1: [1024]u8 = undefined;
    var reply0: [256]u8 = undefined;
    var reply1: [256]u8 = undefined;
    var lanes = [_]files.Lane{
        .{ .part = &part0, .response = &reply0 },
        .{ .part = &part1, .response = &reply1 },
    };
    const options: files.UploadOptions = .{
        .dc = 2,
        .session = session,
        .part_size = 1024,
        .control = .{ .deadline = 100 },
        .store = &store,
    };
    try std.testing.expectError(
        error.Disconnected,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    const saved = (try store.load()).?;
    try std.testing.expectEqual(@as(u64, 1024), saved.done);
    try std.testing.expect(saved.has(0));
    try std.testing.expect(!saved.has(1));
    router.fail_part = null;
    const result = try files.uploadFile(&router, io, file, &lanes, options);
    try std.testing.expectEqual(@as(u64, content.len), result.state.done);
    try std.testing.expectEqual(saved.file_id, result.state.file_id);
    try std.testing.expectEqual(saved.random_id, result.state.random_id);
    try std.testing.expectEqual(@as(u32, 1), router.part_counts[0]);
    try std.testing.expectEqual(@as(u32, 1), router.part_counts[1]);
    try std.testing.expectEqual(@as(u32, 1), router.part_counts[3]);
    var expected_md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(&content, &expected_md5, .{});
    try std.testing.expectEqualSlices(u8, &std.fmt.bytesToHex(expected_md5, .lower), &result.md5);
    try std.testing.expectEqualSlices(u8, &@as([1024]u8, @splat(0)), &part0);
}

test "upload resume rejects changed content account and partition before RPC" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [1025]u8 = @splat(9);
    const file = try source(tmp.dir, &content);
    defer file.close(io);
    var store = try files.Store.init(io, tmp.dir, "upload.state", "upload.lock");
    defer store.deinit();
    var router: Fake = .{ .content = &content, .fail_part = 1 };
    var part: [2048]u8 = undefined;
    var reply: [256]u8 = undefined;
    var lanes = [_]files.Lane{.{ .part = &part, .response = &reply }};
    var options: files.UploadOptions = .{
        .dc = 2,
        .session = session,
        .part_size = 1024,
        .control = .{ .deadline = 100 },
        .store = &store,
    };
    try std.testing.expectError(
        error.Disconnected,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    const calls = router.part_calls;
    options.session = @splat(2);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    options.session = session;
    options.part_size = 2048;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    options.part_size = 1024;
    try file.writePositionalAll(io, "x", 0);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    try std.testing.expectEqual(calls, router.part_calls);
}

test "big upload uses 512KiB partitions and a short final part" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const file = try source(tmp.dir, "");
    defer file.close(io);
    const size = zmt.api.upload.big_file_threshold + 1;
    try file.setLength(io, size);
    const part = try allocator.alloc(u8, 524288);
    defer allocator.free(part);
    var reply: [256]u8 = undefined;
    var lanes = [_]files.Lane{.{ .part = part, .response = &reply }};
    var router: Fake = .{};
    const result = try files.uploadFile(&router, io, file, &lanes, .{
        .dc = 2,
        .session = session,
        .control = .{ .deadline = 100 },
    });
    try std.testing.expectEqual(@as(u32, 21), result.state.parts);
    try std.testing.expectEqual(@as(u32, 1), router.part_counts[20]);
    try std.testing.expect(result.inputFile("big.bin") == .big);
    try std.testing.expectError(
        error.LengthLimit,
        zmt.api.upload.partCount(std.math.maxInt(u64), 1024),
    );
    try std.testing.expectError(error.InvalidLength, zmt.api.upload.partCount(8, 3072));
}

test "download publishes exact streamed content and follows FILE_MIGRATE" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [8193]u8 = @splat(0xa7);
    var router: Fake = .{ .content = &content, .migrate_from = 1 };
    var options = downloadOptions(content.len);
    options.dc = 1;
    const buffers = try Buffers.init();
    defer buffers.deinit();
    const state = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        options,
    );
    try std.testing.expectEqual(@as(i32, 2), state.dc);
    try expectFile(tmp.dir, "download", &content);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "partial", .{}));
    try std.testing.expectEqualSlices(u64, &.{ 0, 4096, 8192 }, router.last_offsets[0..3]);
}

const CancelProgress = struct {
    cancel: std.atomic.Value(bool) = .init(false),
    store: *files.Store,
    last: u64 = 0,
    durable: bool = true,

    fn report(context: ?*anyopaque, progress: files.Progress) void {
        const self: *CancelProgress = @ptrCast(@alignCast(context.?));
        self.last = progress.completed;
        const state = self.store.load() catch {
            self.durable = false;
            return;
        };
        if (state == null or state.?.done != progress.completed) self.durable = false;
        if (progress.completed != 0) self.cancel.store(true, .release);
    }
};

test "cancel retains a synced prefix and resumes with a refreshed file reference" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [8193]u8 = @splat(4);
    var router: Fake = .{ .content = &content };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var store = try files.Store.init(io, tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var progress: CancelProgress = .{ .store = &store };
    var options = downloadOptions(content.len);
    options.store = &store;
    options.control.cancel = &progress.cancel;
    options.control.context = &progress;
    options.control.progress = CancelProgress.report;
    try std.testing.expectError(
        error.Canceled,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ),
    );
    try std.testing.expect(progress.durable);
    try std.testing.expectEqual(@as(u64, 4096), progress.last);
    try expectFile(tmp.dir, "partial", content[0..4096]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "download", .{}));
    options.control = .{ .deadline = 100 };
    options.location.inputDocumentFileLocation.file_reference = "fresh-reference";
    _ = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        options,
    );
    try expectFile(tmp.dir, "download", &content);
    try std.testing.expectEqual(@as(u64, 4096), router.last_offsets[1]);
    try std.testing.expect((try store.load()) == null);
}

test "resume rejects corrupt prefix target identity and session without network calls" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [8192]u8 = @splat(4);
    var router: Fake = .{ .content = &content };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var store = try files.Store.init(io, tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var progress: CancelProgress = .{ .store = &store };
    var options = downloadOptions(content.len);
    options.store = &store;
    options.control = .{
        .deadline = 100,
        .cancel = &progress.cancel,
        .context = &progress,
        .progress = CancelProgress.report,
    };
    try std.testing.expectError(
        error.Canceled,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ),
    );
    const calls = router.get_calls;
    options.control = .{ .deadline = 100 };
    options.session = @splat(2);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ),
    );
    options.session = session;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "other-target",
            "partial",
            buffers.download(),
            options,
        ),
    );
    const file = try tmp.dir.openFile(io, "partial", .{ .mode = .read_write });
    try file.writePositionalAll(io, "x", 0);
    file.close(io);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ),
    );
    try std.testing.expectEqual(calls, router.get_calls);
}

test "CDN missing hashes nonzero counter and reupload flow publish verified plaintext" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content = try allocator.alloc(u8, 8193);
    defer allocator.free(content);
    for (content, 0..) |*byte, index| byte.* = @truncate(index *% 17);
    var router: Fake = .{
        .content = content,
        .use_cdn = true,
        .cdn_hashes_missing = true,
        .reupload_needed = true,
    };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    _ = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        downloadOptions(content.len),
    );
    try expectFile(tmp.dir, "download", content);
    try std.testing.expectEqual(@as(u32, 1), router.reupload_calls);
    try std.testing.expectEqual(@as(u32, 3), router.hash_calls);
    try std.testing.expectEqual(@as(u32, 1), router.get_calls);
}

test "CDN corrupt or missing hashes and malformed key never publish plaintext" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [4096]u8 = @splat(7);
    var router: Fake = .{ .content = &content, .use_cdn = true, .bad_hash = true };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    try std.testing.expectError(
        error.HashMismatch,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            downloadOptions(content.len),
        ),
    );
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "download", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "partial", .{}));
    router.bad_hash = false;
    router.cdn_hashes_missing = true;
    router.missing_hash_reply = true;
    try std.testing.expectError(
        error.MissingHash,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            downloadOptions(content.len),
        ),
    );
    router.bad_key = true;
    try std.testing.expectError(
        error.InvalidRedirect,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            downloadOptions(content.len),
        ),
    );
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "download", .{}));
}

test "deadline and existing target fail before download mutations" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var router: Fake = .{ .content = "bytes", .clock = 100 };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    try std.testing.expectError(
        error.DeadlineExceeded,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            downloadOptions(5),
        ),
    );
    router.clock = 1;
    const target = try tmp.dir.createFile(io, "download", .{});
    try target.writeStreamingAll(io, "original");
    target.close(io);
    try std.testing.expectError(
        error.TargetExists,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            downloadOptions(5),
        ),
    );
    try expectFile(tmp.dir, "download", "original");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

fn photoItem(id: i64) files.MediaItem {
    return .{
        .media = .{ .photo = .{ .file = .{ .small = .{
            .id = -id,
            .parts = 1,
            .name = "photo.jpg",
            .md5_checksum = "00000000000000000000000000000000",
        } } } },
        .caption = "caption",
        .random_id = id,
    };
}

fn sendOptions(store: *files.Store) files.SendOptions {
    return .{
        .dc = 2,
        .peer = .{ .inputPeerSelf = .{} },
        .session = session,
        .control = .{ .deadline = 100 },
        .journal = store,
    };
}

test "photo album owns every resolved reference across response buffer reuse and keeps IDs" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "album.state", "album.lock");
    defer journal.deinit();
    var router: Fake = .{};
    var output: [8192]u8 = undefined;
    const items = [_]files.MediaItem{ photoItem(11), photoItem(12) };
    const body = try files.sendAlbum(&router, &items, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(usize, 4), body.len);
    try std.testing.expectEqual(@as(u32, 2), router.resolve_calls);
    try std.testing.expectEqual(@as(u32, 1), router.album_calls);
    try std.testing.expectEqualSlices(i64, &.{ 11, 12 }, router.last_random_ids[0..2]);
    const prior = try files.sendAlbum(&router, &items, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(usize, 4), prior.len);
    try std.testing.expectEqual(@as(u32, 1), router.album_calls);
}

test "album partial resolution failure sends nothing then explicit resume reuses IDs" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "album.state", "album.lock");
    defer journal.deinit();
    var router: Fake = .{ .fail_resolve = 2 };
    var output: [8192]u8 = undefined;
    const items = [_]files.MediaItem{ photoItem(21), photoItem(22) };
    try std.testing.expectError(
        error.ResolveFailed,
        files.sendAlbum(&router, &items, &output, sendOptions(&journal)),
    );
    try std.testing.expectEqual(@as(u32, 0), router.album_calls);
    router.fail_resolve = null;
    _ = try files.sendAlbum(&router, &items, &output, sendOptions(&journal));
    try std.testing.expectEqualSlices(i64, &.{ 21, 22 }, router.last_random_ids[0..2]);
}

test "ambiguous album send persists uncertainty and never sends again on resume" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "album.state", "album.lock");
    defer journal.deinit();
    var router: Fake = .{ .fail_send = true };
    var output: [8192]u8 = undefined;
    const items = [_]files.MediaItem{ photoItem(31), photoItem(32) };
    try std.testing.expectError(
        error.SendUncertain,
        files.sendAlbum(&router, &items, &output, sendOptions(&journal)),
    );
    router.fail_send = false;
    try std.testing.expectError(
        error.SendUncertain,
        files.sendAlbum(&router, &items, &output, sendOptions(&journal)),
    );
    try std.testing.expectEqual(@as(u32, 1), router.album_calls);
    try std.testing.expectEqual(@as(u32, 2), router.resolve_calls);
}

test "document thumbnail sends with generated attributes and persistent send journal" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{};
    var output: [8192]u8 = undefined;
    const item: files.MediaItem = .{
        .media = .{ .document = .{
            .file = photoItem(40).media.photo.file,
            .thumb = photoItem(41).media.photo.file,
            .mime_type = "application/octet-stream",
            .file_name = "example.bin",
            .force_file = true,
        } },
        .random_id = 42,
    };
    _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
    try std.testing.expectEqual(@as(i64, 42), router.last_random_ids[0]);
    const prior = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(usize, 4), prior.len);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

test "resume verifies a complete CDN hash region when its start precedes durable progress" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content = try allocator.alloc(u8, 12289);
    defer allocator.free(content);
    for (content, 0..) |*byte, index| byte.* = @truncate(index *% 13);
    var router: Fake = .{ .content = content };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var store = try files.Store.init(io, tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var progress: CancelProgress = .{ .store = &store };
    var options = downloadOptions(content.len);
    options.store = &store;
    options.control = .{
        .deadline = 100,
        .cancel = &progress.cancel,
        .context = &progress,
        .progress = CancelProgress.report,
    };
    try std.testing.expectError(
        error.Canceled,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ),
    );
    router.use_cdn = true;
    router.hash_size = 8192;
    router.cdn_hashes_missing = true;
    options.control = .{ .deadline = 100 };
    _ = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        options,
    );
    try expectFile(tmp.dir, "download", content);
    try std.testing.expectEqual(@as(u32, 2), router.hash_calls);
}

test "expired CDN token falls back to authenticated master without repeating redirects" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [4097]u8 = @splat(8);
    var router: Fake = .{ .content = &content, .use_cdn = true, .expired_token = true };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    _ = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        downloadOptions(content.len),
    );
    try expectFile(tmp.dir, "download", &content);
    try std.testing.expectEqual(@as(u32, 3), router.get_calls);
}

test "completed rename with stale durable checkpoint validates published identity and finishes" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var router: Fake = .{ .content = "complete" };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var options = downloadOptions(8);
    const state = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        options,
    );
    var store = try files.Store.init(io, tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    // Emulate a crash after rename and before checkpoint deletion.
    try store.save(&state);
    options.store = &store;
    _ = try files.downloadFile(
        &router,
        io,
        tmp.dir,
        "download",
        "partial",
        buffers.download(),
        options,
    );
    try std.testing.expect((try store.load()) == null);
    try std.testing.expectEqual(@as(u32, 1), router.get_calls);
    try expectFile(tmp.dir, "download", "complete");
}

test "upload cancellation checkpoints acknowledged data and migrates only idempotent parts" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [1025]u8 = @splat(3);
    const file = try source(tmp.dir, &content);
    defer file.close(io);
    var store = try files.Store.init(io, tmp.dir, "upload.state", "upload.lock");
    defer store.deinit();
    var progress: CancelProgress = .{ .store = &store };
    var router: Fake = .{ .content = &content, .migrate_from = 1 };
    var part: [1024]u8 = undefined;
    var reply: [256]u8 = undefined;
    var lanes = [_]files.Lane{.{ .part = &part, .response = &reply }};
    var options: files.UploadOptions = .{
        .dc = 1,
        .session = session,
        .part_size = 1024,
        .control = .{
            .deadline = 100,
            .cancel = &progress.cancel,
            .context = &progress,
            .progress = CancelProgress.report,
        },
        .store = &store,
    };
    try std.testing.expectError(
        error.Canceled,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    const saved = (try store.load()).?;
    try std.testing.expect(progress.durable);
    try std.testing.expectEqual(@as(i32, 2), saved.dc);
    try std.testing.expectEqual(@as(u64, 1024), saved.done);
    options.control = .{ .deadline = 100 };
    const result = try files.uploadFile(&router, io, file, &lanes, options);
    try std.testing.expectEqual(saved.file_id, result.state.file_id);
    try std.testing.expectEqual(@as(u64, content.len), result.state.done);
    try std.testing.expectEqual(@as(u32, 2), router.part_counts[0]);
}

test "invalid alias buffers and checkpoint paths fail before file writes" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var router: Fake = .{ .content = "content" };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var options = downloadOptions(7);
    try std.testing.expectError(
        error.AliasedBuffers,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            .{ .bytes = buffers.data, .response = buffers.data },
            options,
        ),
    );
    var store = try files.Store.init(io, tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    options.store = &store;
    try std.testing.expectError(
        error.InvalidPath,
        files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "download.lock",
            buffers.download(),
            options,
        ),
    );
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "single media ambiguous transport persists random ID and refuses automatic replay" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{ .fail_send = true };
    var output: [8192]u8 = undefined;
    try std.testing.expectError(
        error.SendUncertain,
        files.sendMedia(&router, photoItem(51), &output, sendOptions(&journal)),
    );
    router.fail_send = false;
    try std.testing.expectError(
        error.SendUncertain,
        files.sendMedia(&router, photoItem(51), &output, sendOptions(&journal)),
    );
    try std.testing.expectEqual(@as(i64, 51), router.last_random_ids[0]);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

test "production DcMigration errors redirect stable upload IDs after explicit FILE_MIGRATE" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const content: [1025]u8 = @splat(6);
    const writer = try source(tmp.dir, &content);
    writer.close(io);
    const file = try files.openSource(io, tmp.dir, "source");
    defer file.close(io);
    var router: Fake = .{
        .content = &content,
        .migrate_from = 1,
        .production_errors = true,
    };
    var part: [1024]u8 = undefined;
    var output: [256]u8 = undefined;
    var lanes = [_]files.Lane{.{ .part = &part, .response = &output }};
    const result = try files.uploadFile(&router, io, file, &lanes, .{
        .dc = 1,
        .session = session,
        .part_size = 1024,
        .control = .{ .deadline = 100 },
    });
    try std.testing.expectEqual(@as(i32, 2), result.state.dc);
    try std.testing.expectEqual(router.file_id.?, result.state.file_id);
    try std.testing.expectEqual(@as(u64, content.len), result.state.done);
}

test "download detects corruption or prevents concurrent writes under an exclusive partial lock" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const Corrupt = struct {
        dir: std.Io.Dir,
        fn report(context: ?*anyopaque, progress: files.Progress) void {
            if (progress.completed != progress.total) return;
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const file = self.dir.openFile(io, "partial", .{ .mode = .read_write }) catch return;
            defer file.close(io);
            file.writePositionalAll(io, "corrupt", 0) catch return;
        }
    };
    var context: Corrupt = .{ .dir = tmp.dir };
    var router: Fake = .{ .content = "correct" };
    const buffers = try Buffers.init();
    defer buffers.deinit();
    var options = downloadOptions(7);
    options.control.context = &context;
    options.control.progress = Corrupt.report;
    if (@import("builtin").os.tag == .windows) {
        // Windows mandatory byte locks prevent the callback's independent write.
        _ = try files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        );
        try expectFile(tmp.dir, "download", "correct");
    } else {
        // POSIX advisory locks do not stop writers that ignore the lock.
        try std.testing.expectError(error.HashMismatch, files.downloadFile(
            &router,
            io,
            tmp.dir,
            "download",
            "partial",
            buffers.download(),
            options,
        ));
        try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "download", .{}));
    }
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "partial", .{}));
}

test "migrated upload DC resolves references before sending on the main DC" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "single", "single.lock");
    defer journal.deinit();
    var router: Fake = .{ .content = "", .dc = 9, .send_dc = 2 };
    var item = photoItem(11);
    item.upload_dc = 9;
    var output: [8192]u8 = undefined;
    _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(u32, 1), router.resolve_calls);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
    try std.testing.expect(router.last_send_existing);
    item.upload_dc = 8;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, item, &output, sendOptions(&journal)),
    );
    try std.testing.expectEqual(@as(u32, 1), router.resolve_calls);

    var album_journal = try files.Store.init(io, tmp.dir, "album", "album.lock");
    defer album_journal.deinit();
    var album_router: Fake = .{ .content = "", .dc = 9, .send_dc = 2 };
    var items = [_]files.MediaItem{ photoItem(21), photoItem(22) };
    for (&items) |*entry| entry.upload_dc = 9;
    _ = try files.sendAlbum(&album_router, &items, &output, sendOptions(&album_journal));
    try std.testing.expectEqual(@as(u32, 2), album_router.resolve_calls);
    try std.testing.expectEqual(@as(u32, 1), album_router.album_calls);
}

fn stickerItem() files.MediaItem {
    return .{
        .media = .{ .document = .{
            .file = photoItem(51).media.photo.file,
            .thumb = photoItem(52).media.photo.file,
            .mime_type = "image/webp",
            .file_name = "sticker.webp",
            .width = 512,
            .height = 256,
            .sticker = .{ .alt = "wave" },
        } },
        .random_id = 53,
    };
}

test "new static WebP sticker sends typed attributes and thumbnail through the wire codec" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{ .expected_sticker = .{
        .width = 512,
        .height = 256,
        .alt = "wave",
        .thumb = true,
    } };
    var output: [8192]u8 = undefined;
    const item = stickerItem();
    _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
    try std.testing.expectEqual(@as(u32, 1), router.sticker_queries);
    try std.testing.expectEqual(@as(i64, 53), router.last_random_ids[0]);
    const prior = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(usize, 4), prior.len);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

test "new sticker resolves on its upload DC and sends an owned document reference" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{
        .dc = 9,
        .send_dc = 2,
        .expected_sticker = .{ .width = 512, .height = 256, .alt = "wave", .thumb = true },
        .expected_document = .{ .id = 1, .access_hash = 42, .reference = "\x01" },
    };
    var item = stickerItem();
    item.upload_dc = 9;
    var output: [8192]u8 = undefined;
    _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expectEqual(@as(u32, 1), router.resolve_calls);
    try std.testing.expectEqual(@as(u32, 1), router.sticker_queries);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
    try std.testing.expect(router.last_send_existing);
}

test "existing sticker document sends its stable reference without another upload" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{ .expected_document = .{
        .id = 81,
        .access_hash = -82,
        .reference = "existing-sticker-reference",
    } };
    const item: files.MediaItem = .{
        .media = .{ .existing = .{ .inputMediaDocument = .{
            .flags = 0,
            .id = .{ .inputDocument = .{
                .id = 81,
                .access_hash = -82,
                .file_reference = "existing-sticker-reference",
            } },
        } } },
        .random_id = 83,
    };
    var output: [8192]u8 = undefined;
    _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
    try std.testing.expect(router.last_send_existing);
    try std.testing.expectEqual(@as(u32, 0), router.resolve_calls);
    try std.testing.expectEqual(@as(u32, 0), router.part_calls);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

test "invalid sticker dimensions fail before RPC or preparing a send journal" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send.state", "send.lock");
    defer journal.deinit();
    var router: Fake = .{};
    var output: [8192]u8 = undefined;
    for ([_][2]i32{ .{ 0, 512 }, .{ 512, -1 }, .{ 513, 512 }, .{ 256, 256 } }) |size| {
        var item = stickerItem();
        item.media.document.width = size[0];
        item.media.document.height = size[1];
        try std.testing.expectError(
            error.InvalidLength,
            files.sendMedia(&router, item, &output, sendOptions(&journal)),
        );
    }
    var saved: [256]u8 = undefined;
    try std.testing.expect((try journal.readBytes(&saved)) == null);
    try std.testing.expectEqual(@as(u32, 0), router.send_calls);
    try std.testing.expectEqual(@as(u32, 0), router.resolve_calls);
}

fn motionStickerItem(format: zmt.api.upload.Sticker.Format) files.MediaItem {
    var item = stickerItem();
    item.media.document.sticker.?.format = format;
    if (format == .animated_tgs) {
        item.media.document.mime_type = "application/x-tgsticker";
        item.media.document.file_name = "sticker.tgs";
        item.media.document.height = 512;
    } else {
        item.media.document.mime_type = "video/webm";
        item.media.document.file_name = "sticker.webm";
        item.media.document.sticker.?.duration = 2.5;
    }
    return item;
}

test "TGS and WebM stickers send typed motion attributes through the fake wire router" {
    for ([_]zmt.api.upload.Sticker.Format{ .animated_tgs, .video_webm }) |format| {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        var journal = try files.Store.init(io, tmp.dir, "direct", "direct.lock");
        defer journal.deinit();
        const item = motionStickerItem(format);
        var router: Fake = .{ .expected_sticker = .{
            .width = item.media.document.width.?,
            .height = item.media.document.height.?,
            .alt = "wave",
            .thumb = true,
            .format = format,
            .duration = item.media.document.sticker.?.duration,
        } };
        var output: [8192]u8 = undefined;
        _ = try files.sendMedia(&router, item, &output, sendOptions(&journal));
        try std.testing.expectEqual(@as(u32, 1), router.sticker_queries);
        try std.testing.expectEqual(@as(u32, 1), router.send_calls);
        const prior = try files.sendMedia(&router, item, &output, sendOptions(&journal));
        try std.testing.expectEqual(@as(usize, 4), prior.len);

        var resolved_journal = try files.Store.init(io, tmp.dir, "resolved", "resolved.lock");
        defer resolved_journal.deinit();
        router.dc = 9;
        router.send_dc = 2;
        router.expected_document = .{ .id = 1, .access_hash = 42, .reference = "\x01" };
        var migrated = item;
        migrated.upload_dc = 9;
        _ = try files.sendMedia(&router, migrated, &output, sendOptions(&resolved_journal));
        try std.testing.expectEqual(@as(u32, 1), router.resolve_calls);
        try std.testing.expectEqual(@as(u32, 2), router.sticker_queries);
        try std.testing.expectEqual(@as(u32, 2), router.send_calls);
        try std.testing.expect(router.last_send_existing);

        var existing_journal = try files.Store.init(io, tmp.dir, "existing", "existing.lock");
        defer existing_journal.deinit();
        const existing: files.MediaItem = .{
            .media = .{ .existing = .{ .inputMediaDocument = .{
                .flags = 0,
                .id = .{ .inputDocument = .{
                    .id = 1,
                    .access_hash = 42,
                    .file_reference = "\x01",
                } },
            } } },
            .random_id = 91,
        };
        _ = try files.sendMedia(&router, existing, &output, sendOptions(&existing_journal));
        try std.testing.expectEqual(@as(u32, 1), router.resolve_calls);
        try std.testing.expectEqual(@as(u32, 2), router.sticker_queries);
        try std.testing.expectEqual(@as(u32, 3), router.send_calls);
        try std.testing.expectEqual(@as(u32, 0), router.part_calls);
    }
}

test "invalid motion sticker metadata sends nothing and leaves no send journal" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var journal = try files.Store.init(io, tmp.dir, "send", "send.lock");
    defer journal.deinit();
    var router: Fake = .{};
    var output: [8192]u8 = undefined;
    const durations = [_]?f64{
        null,              0,                  -1, 3.1, std.math.nan(f64),
        std.math.inf(f64), -std.math.inf(f64),
    };
    for (durations) |duration| {
        var item = motionStickerItem(.video_webm);
        item.media.document.sticker.?.duration = duration;
        try std.testing.expectError(
            error.InvalidLength,
            files.sendMedia(&router, item, &output, sendOptions(&journal)),
        );
    }
    var invalid_tgs = motionStickerItem(.animated_tgs);
    invalid_tgs.media.document.height = 256;
    try std.testing.expectError(
        error.InvalidLength,
        files.sendMedia(&router, invalid_tgs, &output, sendOptions(&journal)),
    );
    var invalid_mime = motionStickerItem(.video_webm);
    invalid_mime.media.document.mime_type = "application/x-tgsticker";
    try std.testing.expectError(
        error.InvalidLength,
        files.sendMedia(&router, invalid_mime, &output, sendOptions(&journal)),
    );
    var saved: [256]u8 = undefined;
    try std.testing.expect((try journal.readBytes(&saved)) == null);
    try std.testing.expectEqual(@as(u32, 0), router.send_calls);
    try std.testing.expectEqual(@as(u32, 0), router.resolve_calls);
}
