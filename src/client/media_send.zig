//! Durable orchestration for uploading and sending photo/document media.
//!
//! Files are borrowed for the duration of `send`; checkpoint stores and transfer
//! buffers are private to this logical send. The operation is serialized so a
//! failed submission is never retried after its result becomes ambiguous.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const upload = api.upload;
const files = @import("files.zig");
const forward = @import("forward.zig");
const peers = @import("peers.zig");

const output_bytes = files.media.limits.max_blob_bytes + 8192;
const max_items = 10;

pub const Item = struct {
    file: std.Io.File,
    name: []const u8,
    caption: []const u8 = "",
    kind: union(enum) {
        photo: struct { spoiler: bool = false },
        document: struct {
            mime_type: []const u8 = "application/octet-stream",
            force_file: bool = true,
        },
    },
};

pub const Options = struct {
    peer: api.messages.InputPeer,
    /// Use one private, readable directory per send. Reuse only with the same
    /// files, order, names, captions, options and account when resuming.
    state_dir: std.Io.Dir,
    silent: bool = false,
    part_size: u32 = @intCast(upload.max_part_bytes),
};

fn validateMime(mime: []const u8) !void {
    // Accept a bare type/subtype, without parameters or header delimiters.
    if (mime.len > 255) return error.InvalidMimeType;
    const slash = std.mem.indexOfScalar(u8, mime, '/') orelse return error.InvalidMimeType;
    for ([_][]const u8{ mime[0..slash], mime[slash + 1 ..] }) |token| {
        if (token.len == 0 or token.len > 127 or !std.ascii.isAlphanumeric(token[0]))
            return error.InvalidMimeType;
        for (token) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and
                std.mem.indexOfScalar(u8, "!#$&^_.+-", byte) == null) return error.InvalidMimeType;
        }
    }
}

fn validateItems(io: std.Io, options: Options, items: []const Item) !void {
    try peers.validate(options.peer);
    if (items.len == 0 or items.len > max_items) return error.InvalidAlbumSize;

    for (items) |item| {
        try upload.state.basename(item.name);
        try peers.validateText(item.name);
        if (item.caption.len != 0) try peers.validateText(item.caption);
        if (item.kind == .document) try validateMime(item.kind.document.mime_type);

        const stat = try item.file.stat(io);
        if (stat.kind != .file) return error.InvalidSource;
        _ = try upload.partCount(stat.size, options.part_size);
    }
}

fn mediaOf(uploaded: *const files.Uploaded, item: Item) files.Media {
    return switch (item.kind) {
        .photo => |photo| .{ .photo = .{
            .file = uploaded.inputFile(item.name),
            .spoiler = photo.spoiler,
        } },
        .document => |document| .{ .document = .{
            .file = uploaded.inputFile(item.name),
            .mime_type = document.mime_type,
            .file_name = item.name,
            .force_file = document.force_file,
        } },
    };
}

/// Uploads all borrowed files and submits one media message or a 2..10 item
/// album. A successful upload checkpoint is retained for reconciliation and
/// every send checkpoint is written before the corresponding RPC is attempted.
pub fn send(
    router: anytype,
    io: std.Io,
    allocator: std.mem.Allocator,
    dc: i32,
    binding: [32]u8,
    options: Options,
    items: []const Item,
    control: files.Control,
) !forward.Receipt {
    if (dc <= 0 or std.mem.allEqual(u8, &binding, 0)) return error.InvalidOptions;
    try control.check(router);
    try validateItems(io, options, items);

    var send_store = try files.Store.init(io, options.state_dir, "send.state", "send.lock");
    defer send_store.deinit();

    // A single lane can reuse the final RPC buffer once all parts are saved.
    const response = try allocator.alloc(u8, output_bytes);
    defer {
        std.crypto.secureZero(u8, response);
        allocator.free(response);
    }
    var lanes = [_]files.Lane{.{
        .part = response[0..options.part_size],
        .response = response[options.part_size..][0..256],
    }};

    // Small input files borrow their MD5 from Uploaded until final encoding.
    var uploaded: [max_items]files.Uploaded = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&uploaded));
    var media_items: [max_items]files.MediaItem = undefined;
    var random_ids: [max_items]i64 = undefined;
    for (items, 0..) |item, index| {
        var upload_name: [32]u8 = undefined;
        const state_name = try std.fmt.bufPrint(&upload_name, "upload-{d}.state", .{index});
        var lock_name: [32]u8 = undefined;
        const state_lock = try std.fmt.bufPrint(&lock_name, "upload-{d}.lock", .{index});
        var upload_store = try files.Store.init(
            io,
            options.state_dir,
            state_name,
            state_lock,
        );
        defer upload_store.deinit();

        uploaded[index] = try files.uploadFile(router, io, item.file, &lanes, .{
            .dc = dc,
            .session = binding,
            .part_size = options.part_size,
            .control = control,
            .store = &upload_store,
        });
        media_items[index] = .{
            .media = mediaOf(&uploaded[index], item),
            .caption = item.caption,
            .random_id = uploaded[index].state.random_id,
            .upload_dc = uploaded[index].state.dc,
        };
        random_ids[index] = uploaded[index].state.random_id;
    }

    const send_options: files.SendOptions = .{
        .dc = dc,
        .peer = options.peer.toTl(),
        .session = binding,
        .silent = options.silent,
        .control = control,
        .journal = &send_store,
    };
    const body = if (items.len == 1)
        try files.sendMedia(router, media_items[0], response, send_options)
    else
        try files.sendAlbum(router, media_items[0..items.len], response, send_options);
    const updates = try api.updates.Updates.decode(body, files.media.limits);
    return forward.confirm(updates, random_ids[0..items.len]);
}

fn source(dir: std.Io.Dir, io: std.Io, bytes: []const u8) !std.Io.File {
    const file = try dir.createFile(io, "source", .{ .read = true });
    errdefer file.close(io);
    try file.writeStreamingAll(io, bytes);
    try file.sync(io);
    return file;
}

const Fake = @import("file_fake.zig").Router;
const testing = std.testing;

fn testSend(router: *Fake, dir: std.Io.Dir, items: []const Item) !forward.Receipt {
    return send(
        router,
        testing.io,
        testing.allocator,
        2,
        @splat(1),
        .{ .peer = .self, .state_dir = dir, .part_size = 1024 },
        items,
        .{ .deadline = 100 },
    );
}

test "media send validates the whole album before any upload or durable state" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const file = try source(tmp.dir, testing.io, "payload");
    defer file.close(testing.io);
    const empty = try tmp.dir.createFile(testing.io, "empty", .{ .read = true });
    defer empty.close(testing.io);

    var router: Fake = .{};
    const photo: Item = .{ .file = file, .name = "photo.jpg", .kind = .{ .photo = .{} } };
    var items = [_]Item{ photo, photo };
    items[1].name = "bad/name.jpg";
    try testing.expectError(error.InvalidPath, testSend(&router, tmp.dir, &items));
    items[1] = photo;
    items[1].caption = "\xff";
    try testing.expectError(error.InvalidUtf8, testSend(&router, tmp.dir, &items));
    items[1] = photo;
    items[1].kind = .{ .document = .{ .mime_type = "text/" } };
    try testing.expectError(error.InvalidMimeType, testSend(&router, tmp.dir, &items));
    items[1] = photo;
    items[1].file = empty;
    try testing.expectError(error.InvalidLength, testSend(&router, tmp.dir, &items));

    try testing.expectEqual(0, router.part_calls);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "send.lock", .{}));
}

test "a missing confirmation stays unknown across resume without another send" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const payload = "payload";
    const file = try source(tmp.dir, testing.io, payload);
    defer file.close(testing.io);
    const photo: Item = .{ .file = file, .name = "photo.jpg", .kind = .{ .photo = .{} } };
    var router: Fake = .{ .content = payload };

    for (0..2) |_| {
        try testing.expectError(error.SendOutcomeUnknown, testSend(&router, tmp.dir, &.{photo}));
    }
    try testing.expectEqual(1, router.send_calls);
    try testing.expectEqual(1, router.part_calls);
}

test "document upload resumes with its saved ID and a lost send reply blocks replay" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const payload: *const [1025]u8 = &@splat('x');
    const file = try source(tmp.dir, testing.io, payload);
    defer file.close(testing.io);
    const document: Item = .{
        .file = file,
        .name = "doc.bin",
        .kind = .{ .document = .{} },
    };
    var router: Fake = .{ .content = payload, .fail_part = 1 };
    try testing.expectError(error.Disconnected, testSend(&router, tmp.dir, &.{document}));
    try testing.expectEqual(0, router.send_calls);
    const saved = blk: {
        var store = try files.Store.init(testing.io, tmp.dir, "upload-0.state", "upload-0.lock");
        defer store.deinit();
        break :blk (try store.load()).?;
    };
    try testing.expectEqual(1024, saved.done);

    router.fail_part = null;
    router.fail_send = true;
    try testing.expectError(error.SendUncertain, testSend(&router, tmp.dir, &.{document}));
    router.fail_send = false;
    try testing.expectError(error.SendUncertain, testSend(&router, tmp.dir, &.{document}));
    try testing.expectEqual(1, router.send_calls);
    try testing.expectEqual(1, router.part_counts[0]);
    try testing.expectEqual(1, router.part_counts[1]);
    try testing.expectEqual(saved.random_id, router.last_random_ids[0]);
}
