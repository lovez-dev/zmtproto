//! Opt-in file transfers using the Bot example's existing permanent authorization.
//!
//! file-transfer upload STATE_DIR TRANSFER_DIR PATH [photo|document] [CAPTION]
//! file-transfer album STATE_DIR TRANSFER_DIR PHOTO1 PHOTO2 [PHOTO3 ... PHOTO10]
//! file-transfer download STATE_DIR TRANSFER_DIR MESSAGE_ID TARGET_DIR BASENAME
//!     [CHANNEL_ID CHANNEL_HASH]
//!
//! Set ZMTPROTO_API_ID, ZMTPROTO_API_HASH, ZMTPROTO_BOT_TOKEN and
//! ZMTPROTO_ALLOWED_USER_ID exactly as for the Bot example. Initialize that Bot's
//! checkpoint first, stop the Bot, and keep it stopped throughout the transfer.
//! This tool holds checkpoint.lock and NEVER saves or advances the Bot snapshot.
//! TRANSFER_DIR must be a different private directory, dedicated to one operation.
//! Restart the same command with the same directories to resume acknowledged parts
//! or a synced download prefix. Upload IDs and send random IDs survive restart.
//! A successful send remains recorded; an uncertain send requires external
//! reconciliation and is never replayed automatically. Preserve these journals.
//! Upload defaults to document; albums contain 2-10 photos. Downloads currently
//! accept document messages only. Private downloads must belong to the allowed
//! user; channel downloads require the explicit channel ID and access hash.
//! TARGET_DIR must already exist; BASENAME is a filename, never a path. Existing
//! targets are preserved. Ctrl-C retains resumable transfer files. The overall
//! deadline is bounded by ZMTPROTO_TRANSFER_SECONDS (1-86400, default 3600).
//! New static WebP stickers are available in the library via UploadedDocument.sticker,
//! with positive width/height, a 512-pixel side and typed alt/stickerset metadata.
//! The CLI photo/document modes do not implicitly mark WebP documents as stickers.
//! This executable is compiled offline; its main function is never run by tests.
const std = @import("std");
const builtin = @import("builtin");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("zmtproto_mox");
const checkpoint = @import("bot_checkpoint");
const stop = @import("bot_stop");
const files = driver.files;
const api = zmt.api.full;
const allocator = std.heap.page_allocator;
const buffer_bytes = files.max_download_chunk + 8192;

const help =
    "Usage:\n" ++
    "  file-transfer upload STATE_DIR TRANSFER_DIR PATH [photo|document] [CAPTION]\n" ++
    "  file-transfer album STATE_DIR TRANSFER_DIR PHOTO1 PHOTO2 [PHOTO3 ... PHOTO10]\n" ++
    "  file-transfer download STATE_DIR TRANSFER_DIR MESSAGE_ID TARGET_DIR BASENAME" ++
    " [CHANNEL_ID CHANNEL_HASH]\n" ++
    "Use an existing Bot checkpoint (echo or listen mode), with the Bot stopped.\n" ++
    "Use a separate private TRANSFER_DIR for each operation; " ++
    "repeat the same command to resume.\n" ++
    "Uploads default to documents. Albums contain photos; downloads accept document messages.\n" ++
    "Uncertain sends are never replayed. Keep transfer journals for reconciliation.\n";

const Options = struct {
    command: enum { upload, album, download },
    state_dir: []const u8,
    transfer_dir: []const u8,
    paths: [10][]const u8 = undefined,
    path_count: usize = 0,
    photo: bool = false,
    caption: []const u8 = "",
    message_id: i32 = 0,
    target_dir: []const u8 = "",
    basename: []const u8 = "",
    channel: ?struct { id: i64, access_hash: i64 } = null,

    fn parse(args: []const []const u8) !Options {
        if (args.len < 3 or args[1].len == 0 or args[2].len == 0) return error.InvalidArguments;
        if (std.mem.eql(u8, args[1], args[2])) return error.SharedStateDirectory;
        var options: Options = .{
            .command = undefined,
            .state_dir = args[1],
            .transfer_dir = args[2],
        };
        if (std.mem.eql(u8, args[0], "upload")) {
            if (args.len < 4 or args.len > 6 or args[3].len == 0) return error.InvalidArguments;
            options.command = .upload;
            options.paths[0] = args[3];
            options.path_count = 1;
            if (args.len >= 5) {
                if (std.mem.eql(u8, args[4], "photo")) {
                    options.photo = true;
                } else if (!std.mem.eql(u8, args[4], "document")) return error.InvalidMediaKind;
            }
            if (args.len == 6) options.caption = args[5];
            if (options.caption.len > 16384 or !std.unicode.utf8ValidateSlice(options.caption)) {
                return error.InvalidCaption;
            }
        } else if (std.mem.eql(u8, args[0], "album")) {
            if (args.len < 5 or args.len > 13) return error.InvalidArguments;
            options.command = .album;
            options.photo = true;
            options.path_count = args.len - 3;
            for (args[3..], 0..) |path, index| {
                if (path.len == 0) return error.InvalidArguments;
                options.paths[index] = path;
            }
        } else if (std.mem.eql(u8, args[0], "download")) {
            if ((args.len != 6 and args.len != 8) or args[4].len == 0) {
                return error.InvalidArguments;
            }
            options.command = .download;
            options.message_id = try positive(i32, args[3]);
            options.target_dir = args[4];
            options.basename = args[5];
            try zmt.api.upload.state.basename(options.basename);
            if (options.basename.len > 191) return error.InvalidPath;
            if (args.len == 8) {
                const id = try positive(i64, args[6]);
                const hash = std.fmt.parseInt(i64, args[7], 10) catch return error.InvalidArguments;
                if (hash == 0) return error.InvalidArguments;
                options.channel = .{ .id = id, .access_hash = hash };
            }
        } else return error.InvalidArguments;
        return options;
    }
};

fn positive(comptime T: type, value: []const u8) !T {
    const number = std.fmt.parseInt(T, value, 10) catch return error.InvalidArguments;
    if (number <= 0) return error.InvalidArguments;
    return number;
}

const Progress = struct {
    percent: u8 = 255,
    fn report(context: ?*anyopaque, value: files.Progress) void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        const ratio = if (value.total == 0) 100 else value.completed * 100 / value.total;
        const percent: u8 = @intCast(ratio);
        if (self.percent == percent) return;
        self.percent = percent;
        std.debug.print("{d}/{d} bytes ({d}%)\n", .{ value.completed, value.total, percent });
    }
};

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    var values: [13][]const u8 = undefined;
    var count: usize = 0;
    while (args.next()) |value| {
        if (count == values.len) return error.InvalidArguments;
        values[count] = value;
        count += 1;
    }
    if (count == 0 or (count == 1 and std.mem.eql(u8, values[0], "--help"))) {
        std.debug.print("{s}", .{help});
        return;
    }
    const options = Options.parse(values[0..count]) catch |err| {
        std.debug.print("{s}", .{help});
        return err;
    };
    var env = try init.minimal.environ.createMap(allocator);
    defer {
        for ([_][]const u8{ "ZMTPROTO_API_ID", "ZMTPROTO_API_HASH", "ZMTPROTO_BOT_TOKEN" }) |name| {
            if (env.get(name)) |value| std.crypto.secureZero(u8, @constCast(value));
        }
        env.deinit();
    }
    const credentials = try zmt.auth.bot.Credentials.fromEnvironment(&env);
    const allowed = try positive(i64, env.get("ZMTPROTO_ALLOWED_USER_ID") orelse
        return error.MissingAllowedUser);
    const seconds = try positive(u64, env.get("ZMTPROTO_TRANSFER_SECONDS") orelse "3600");
    if (seconds > 86400) return error.InvalidDeadline;
    run(init.io, credentials, allowed, seconds, options) catch |err| {
        switch (err) {
            error.MissingSavedAuthorization => std.debug.print(
                "Initialize the Bot with this STATE_DIR and allowed user first.\n",
                .{},
            ),
            error.StateInUse, error.WouldBlock => std.debug.print(
                "The Bot or another transfer holds the state lock. Keep the Bot stopped.\n",
                .{},
            ),
            error.SendUncertain => std.debug.print(
                "Send outcome is uncertain. Preserve the journal; " ++
                    "reconcile externally before another send.\n",
                .{},
            ),
            error.AlreadySent => std.debug.print(
                "This transfer journal already records a successful send.\n",
                .{},
            ),
            error.Canceled => std.debug.print(
                "Canceled. Repeat the same command to resume retained file data.\n",
                .{},
            ),
            else => std.debug.print("File transfer stopped: {s}\n", .{@errorName(err)}),
        }
        return err;
    };
}

/// Called only after verifyBot: API/account/recipient identity survives key rotation.
fn accountFingerprint(api_id: i32, bot_id: i64, allowed: i64) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("zmtproto file tool account v2\x00");
    var identity: [20]u8 = undefined;
    std.mem.writeInt(i32, identity[0..4], api_id, .little);
    std.mem.writeInt(i64, identity[4..12], bot_id, .little);
    std.mem.writeInt(i64, identity[12..20], allowed, .little);
    hash.update(&identity);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return digest;
}

fn legacyFingerprint(key_id: u64, bot_id: i64, allowed: i64) [32]u8 {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("zmtproto file tool session v1\x00");
    var identity: [24]u8 = undefined;
    std.mem.writeInt(u64, identity[0..8], key_id, .little);
    std.mem.writeInt(i64, identity[8..16], bot_id, .little);
    std.mem.writeInt(i64, identity[16..24], allowed, .little);
    hash.update(&identity);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return digest;
}
/// Mode fallback never changes the snapshot or weakens the allowed-user check.
fn loadSnapshot(store: anytype, allowed: i64) @TypeOf(store.load(true, allowed)) {
    return store.load(true, allowed) catch |err| {
        if (err != error.CheckpointConfigMismatch) return err;
        return store.load(false, allowed);
    };
}

fn sameDirectory(io: std.Io, first: std.Io.Dir, second: std.Io.Dir) !bool {
    return (try first.stat(io)).inode == (try second.stat(io)).inode;
}

fn run(
    io: std.Io,
    credentials: zmt.auth.bot.Credentials,
    allowed: i64,
    seconds: u64,
    options: Options,
) !void {
    // Require an existing directory before Store.init can create its lock.
    var existing = std.Io.Dir.cwd().openDir(
        io,
        options.state_dir,
        .{ .iterate = true },
    ) catch |err| {
        if (err == error.FileNotFound) return error.MissingSavedAuthorization;
        return err;
    };
    existing.close(io);
    const saved_store = try allocator.create(checkpoint.Store);
    defer allocator.destroy(saved_store);
    try saved_store.init(io, options.state_dir, credentials);
    defer saved_store.deinit();
    var snapshot = (try loadSnapshot(saved_store, allowed)) orelse
        return error.MissingSavedAuthorization;
    defer snapshot.clear();
    if (snapshot.authorization == null or snapshot.flow.bot_id <= 0) {
        return error.MissingSavedAuthorization;
    }
    const saved = &snapshot.authorization.?;
    var transfer_dir = try std.Io.Dir.cwd().createDirPathOpen(io, options.transfer_dir, .{
        .open_options = .{ .iterate = true },
        .permissions = if (builtin.os.tag == .windows) .default_dir else .fromMode(0o700),
    });
    defer transfer_dir.close(io);
    if (try sameDirectory(io, saved_store.dir, transfer_dir)) return error.SharedStateDirectory;
    const operation_lock = try transfer_dir.createFile(io, "operation.lock", .{
        .read = true,
        .truncate = false,
        .lock = .exclusive,
        .lock_nonblocking = true,
        .permissions = if (builtin.os.tag == .windows) .default_file else .fromMode(0o600),
    });
    defer operation_lock.close(io);
    var guard = try stop.Guard.init();
    defer guard.deinit();
    var loop: mox.DefaultLoop = undefined;
    try loop.init(mox.mem.PageAllocator.allocator(), .{
        .operations = 64,
        .resources = 8,
        .events = 64,
        .inbox = 0,
        .file_threads = 0,
    });
    defer {
        loop.shutdown() catch |err| fatal("loop shutdown", err);
        loop.deinit() catch |err| fatal("loop deinit", err);
    }
    const client = try allocator.create(driver.Client);
    defer allocator.destroy(client);
    try client.init(io, &loop, &stop.requested);
    defer client.close() catch |err| fatal("control close", err);
    const deadline = client.now() +| seconds * std.time.ns_per_s;
    client.open_deadline = deadline;
    try client.openSaved(saved);
    try client.verifyBot(credentials.api_id, snapshot.flow.bot_id);
    client.open_deadline = null;
    const router = try allocator.create(driver.Router);
    defer allocator.destroy(router);
    router.* = try driver.Router.init(allocator, client, .{
        .api_id = credentials.api_id,
        .stop = &stop.requested,
        .account_id = snapshot.flow.bot_id,
    });
    defer router.close() catch |err| fatal("router close", err);
    try router.refresh(deadline);
    const data = try allocator.alloc(u8, buffer_bytes);
    defer {
        std.crypto.secureZero(u8, data);
        allocator.free(data);
    }
    const response = try allocator.alloc(u8, buffer_bytes);
    defer {
        std.crypto.secureZero(u8, response);
        allocator.free(response);
    }
    var progress: Progress = .{};
    const control: files.Control = .{
        .deadline = deadline,
        .cancel = &stop.requested,
        .context = &progress,
        .progress = Progress.report,
    };
    const session = accountFingerprint(credentials.api_id, snapshot.flow.bot_id, allowed);
    const legacy_session = legacyFingerprint(saved.key.id, snapshot.flow.bot_id, allowed);
    if (options.command == .download) {
        var target_dir = try std.Io.Dir.cwd().openDir(io, options.target_dir, .{ .iterate = true });
        defer target_dir.close(io);
        if (try sameDirectory(io, saved_store.dir, target_dir)) return error.SharedStateDirectory;
        var metadata = try documentMetadata(router, options, allowed, response, deadline);
        defer metadata.clear();
        var state = try files.Store.init(io, transfer_dir, "download.state", "download.lock");
        defer state.deinit();
        var partial_name: [512]u8 = undefined;
        const partial = try std.fmt.bufPrint(&partial_name, ".{s}.partial", .{options.basename});
        const completed = try files.downloadFile(
            router,
            io,
            target_dir,
            options.basename,
            partial,
            .{
                .bytes = data,
                .response = response,
            },
            .{
                .dc = metadata.dc,
                .session = session,
                .legacy_session = legacy_session,
                .location = metadata.location(),
                .size = metadata.size,
                .store = &state,
                .control = control,
            },
        );
        std.debug.print(
            "Downloaded {d} bytes and atomically published the target.\n",
            .{completed.done},
        );
        return;
    }
    var send_journal = try files.Store.init(io, transfer_dir, "send.state", "send.lock");
    defer send_journal.deinit();
    const peer = if (snapshot.flow.peer) |peer| blk: {
        if (peer.id != allowed) return error.UnexpectedPeer;
        break :blk api.InputPeer{ .inputPeerUser = .{
            .user_id = peer.id,
            .access_hash = peer.access_hash,
        } };
    } else try resolvePeer(router, allowed, response, deadline);
    var uploaded: [10]files.Uploaded = undefined;
    var items: [10]files.MediaItem = undefined;
    // The production Router serializes calls; keep exactly one upload lane.
    var lanes: [1]files.Lane = .{.{
        .part = data[0..zmt.api.upload.max_part_bytes],
        .response = response,
    }};
    for (options.paths[0..options.path_count], 0..) |path, index| {
        std.debug.print("Uploading item {d}/{d}.\n", .{ index + 1, options.path_count });
        progress.percent = 255;
        const file = try files.openSource(io, std.Io.Dir.cwd(), path);
        defer file.close(io);
        var state_name: [48]u8 = undefined;
        var lock_name: [48]u8 = undefined;
        var state = try files.Store.init(
            io,
            transfer_dir,
            try std.fmt.bufPrint(&state_name, "upload-{d}.state", .{index}),
            try std.fmt.bufPrint(&lock_name, "upload-{d}.lock", .{index}),
        );
        defer state.deinit();
        uploaded[index] = try files.uploadFile(router, io, file, &lanes, .{
            .dc = router.control.key.?.dc,
            .session = session,
            .legacy_session = legacyFingerprint(
                router.control.key.?.id,
                snapshot.flow.bot_id,
                allowed,
            ),
            .store = &state,
            .control = control,
        });
        const name = std.fs.path.basename(path);
        const input = uploaded[index].inputFile(name);
        items[index] = .{
            .media = if (options.photo) .{ .photo = .{ .file = input } } else .{ .document = .{
                .file = input,
                .mime_type = "application/octet-stream",
                .file_name = name,
                .force_file = true,
            } },
            .caption = options.caption,
            .random_id = uploaded[index].state.random_id,
            .upload_dc = uploaded[index].state.dc,
        };
    }
    const send_options: files.SendOptions = .{
        .dc = router.control.key.?.dc,
        .peer = peer,
        .session = session,
        .legacy_session = legacy_session,
        .journal = &send_journal,
        .control = control,
    };
    if (options.command == .album) {
        _ = try files.sendAlbum(router, items[0..options.path_count], response, send_options);
    } else {
        _ = try files.sendMedia(router, items[0], response, send_options);
    }
    std.debug.print(
        "Media accepted; the durable send journal prevents duplicate submission.\n",
        .{},
    );
}

fn resolvePeer(router: *driver.Router, allowed: i64, response: []u8, deadline: u64) !api.InputPeer {
    const users = [_]api.InputUser{.{ .inputUser = .{ .user_id = allowed, .access_hash = 0 } }};
    const body = try router.callControl(api.UsersGetUsers{
        .id = try api.Vector(api.InputUser).fromSlice(&users, .{}),
    }, response, deadline);
    const result = try api.UsersGetUsers.Result.decode(body, .{});
    if (result.count != 1) return error.UnexpectedPeer;
    var iterator = result.iterator();
    const user = (try iterator.next()) orelse return error.UnexpectedPeer;
    if (user != .user or user.user.id != allowed) return error.UnexpectedPeer;
    return .{ .inputPeerUser = .{
        .user_id = allowed,
        .access_hash = user.user.access_hash orelse return error.MissingAccessHash,
    } };
}

const DocumentMetadata = struct {
    id: i64,
    access_hash: i64,
    reference: [4096]u8 = @splat(0),
    reference_len: usize,
    dc: i32,
    size: u64,
    fn clear(self: *@This()) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
    fn location(self: *const @This()) api.InputFileLocation {
        return .{ .inputDocumentFileLocation = .{
            .id = self.id,
            .access_hash = self.access_hash,
            .file_reference = self.reference[0..self.reference_len],
            .thumb_size = "",
        } };
    }
};

fn documentMetadata(
    router: *driver.Router,
    options: Options,
    allowed: i64,
    response: []u8,
    deadline: u64,
) !DocumentMetadata {
    const scope: zmt.history.Scope = if (options.channel) |channel| .{ .channel = .{
        .id = channel.id,
        .access_hash = channel.access_hash,
    } } else .account;
    const body = try router.callControl(zmt.history.Request{
        .first_id = options.message_id,
        .count = 1,
        .scope = scope,
    }, response, deadline);
    return decodeDocumentMetadata(body, options, allowed);
}

fn decodeDocumentMetadata(body: []const u8, options: Options, allowed: i64) !DocumentMetadata {
    var limits = zmt.api.messages.response_limits;
    limits.max_blob_bytes = buffer_bytes;
    const page = try zmt.history.Page.decode(body, limits);
    if (page.messages.count != 1) return error.UnexpectedMessage;
    var iterator = page.messages.iterator();
    const message = (try iterator.next()) orelse return error.UnexpectedMessage;
    if (message != .message or message.message.id != options.message_id) {
        return error.UnexpectedMessage;
    }
    const value = message.message;
    if (options.channel) |channel| {
        if (value.peer_id != .peerChannel or value.peer_id.peerChannel.channel_id != channel.id) {
            return error.UnexpectedPeer;
        }
    } else if (value.peer_id != .peerUser or value.peer_id.peerUser.user_id != allowed) {
        return error.UnexpectedPeer;
    }
    const media = value.media orelse return error.ExpectedDocument;
    if (media != .messageMediaDocument) return error.ExpectedDocument;
    const document = media.messageMediaDocument.document orelse return error.ExpectedDocument;
    if (document != .document) return error.ExpectedDocument;
    const file = document.document;
    if (file.size < 0 or file.dc_id <= 0 or file.file_reference.len > 4096) {
        return error.InvalidDocument;
    }
    var owned: DocumentMetadata = .{
        .id = file.id,
        .access_hash = file.access_hash,
        .reference_len = file.file_reference.len,
        .dc = file.dc_id,
        .size = @intCast(file.size),
    };
    @memcpy(owned.reference[0..owned.reference_len], file.file_reference);
    return owned;
}

fn fatal(phase: []const u8, err: anyerror) noreturn {
    std.debug.print("Fatal cleanup error ({s}): {s}\n", .{ phase, @errorName(err) });
    std.process.exit(1);
}

test "file CLI bounds album sizes and accepts only explicit upload media kinds" {
    const document = try Options.parse(&.{ "upload", "bot", "transfer", "file.bin" });
    try std.testing.expect(!document.photo);
    const photo = try Options.parse(&.{
        "upload", "bot", "transfer", "file.jpg", "photo", "caption",
    });
    try std.testing.expect(photo.photo);
    try std.testing.expectEqualStrings("caption", photo.caption);
    const album = try Options.parse(&.{ "album", "bot", "transfer", "one.jpg", "two.jpg" });
    try std.testing.expectEqual(@as(usize, 2), album.path_count);
    try std.testing.expectError(
        error.InvalidArguments,
        Options.parse(&.{ "album", "bot", "transfer", "one" }),
    );
    try std.testing.expectError(
        error.InvalidMediaKind,
        Options.parse(&.{ "upload", "bot", "transfer", "file", "video" }),
    );
    try std.testing.expectError(
        error.SharedStateDirectory,
        Options.parse(&.{ "upload", "same", "same", "file" }),
    );
}

test "file CLI rejects traversal and binds optional channel metadata to positive IDs" {
    const document = try Options.parse(&.{
        "download", "bot", "transfer", "7", "target", "file.bin", "9", "-8",
    });
    try std.testing.expectEqual(@as(i64, 9), document.channel.?.id);
    try std.testing.expectError(
        error.InvalidPath,
        Options.parse(&.{ "download", "bot", "transfer", "7", "target", "../x" }),
    );
    try std.testing.expectError(
        error.InvalidArguments,
        Options.parse(&.{ "download", "bot", "transfer", "0", "target", "file" }),
    );
    try std.testing.expectError(
        error.InvalidArguments,
        Options.parse(&.{ "download", "bot", "transfer", "7", "target", "file", "9", "0" }),
    );
    try std.testing.expectError(
        error.InvalidArguments,
        Options.parse(&.{ "download", "bot", "transfer", "7", "target", "file", "9" }),
    );
}

fn documentPage(output: []u8, peer: api.Peer, caption: []const u8) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = output };
    const ids = zmt.api.constructor_ids;
    if (peer == .peerChannel) {
        try writer.writeInt(u32, ids.@"messages.channelMessages");
        try writer.writeInt(u32, 0); // flags
        try writer.writeInt(i32, 10); // pts
        try writer.writeInt(i32, 1); // count
    } else {
        try writer.writeInt(u32, ids.@"messages.messages");
    }
    try writer.writeVectorHeader(1);
    const Attributes = @FieldType(@FieldType(api.Document, "document"), "attributes");
    const file: api.Document = .{ .document = .{
        .flags = 0,
        .id = 81,
        .access_hash = -42,
        .file_reference = "ref",
        .date = 1,
        .mime_type = "application/octet-stream",
        .size = 1024,
        .dc_id = 2,
        .attributes = try Attributes.fromSlice(&.{}, .{}),
    } };
    const message: api.Message = .{ .message = .{
        .flags = 1 << 9,
        .flags2 = 0,
        .id = 7,
        .peer_id = peer,
        .date = 1,
        .message = caption,
        .media = .{ .messageMediaDocument = .{ .flags = 1, .document = file } },
    } };
    try message.encode(&writer);
    for (0..3) |_| try writer.writeVectorHeader(0); // topics, chats, users
    return writer.written();
}

test "document downloads accept long private and channel captions up to 16 KiB" {
    var output: [17 * 1024]u8 = undefined;
    var options = try Options.parse(&.{ "download", "bot", "transfer", "7", "target", "file.bin" });
    const words: [1500][3]u8 = @splat("文".*);
    const sender: api.Peer = .{ .peerUser = .{ .user_id = 8 } };
    const private = try documentPage(&output, sender, std.mem.asBytes(&words));
    const document = try decodeDocumentMetadata(private, options, 8);
    try std.testing.expectEqual(@as(i64, 81), document.id);
    try std.testing.expectEqualStrings("ref", document.reference[0..document.reference_len]);
    try std.testing.expectError(error.UnexpectedPeer, decodeDocumentMetadata(private, options, 9));

    options.channel = .{ .id = 9, .access_hash = -8 };
    const channel: api.Peer = .{ .peerChannel = .{ .channel_id = 9 } };
    const caption: [16 * 1024 + 1]u8 = @splat('x');
    const page = try documentPage(&output, channel, caption[0 .. caption.len - 1]);
    const post = try decodeDocumentMetadata(page, options, 8);
    try std.testing.expectEqual(@as(i64, 81), post.id);
    try std.testing.expectEqual(@as(u64, 1024), post.size);

    const oversized = try documentPage(&output, channel, &caption);
    try std.testing.expectError(error.LengthLimit, decodeDocumentMetadata(oversized, options, 8));
}

test "transfer account fingerprint survives key rotation and separates APIs accounts and targets" {
    const original = accountFingerprint(1, 2, 3);
    try std.testing.expectEqual(original, accountFingerprint(1, 2, 3));
    try std.testing.expect(!std.mem.eql(u8, &original, &accountFingerprint(4, 2, 3)));
    try std.testing.expect(!std.mem.eql(u8, &original, &accountFingerprint(1, 4, 3)));
    try std.testing.expect(!std.mem.eql(u8, &original, &accountFingerprint(1, 2, 4)));
    const legacy = legacyFingerprint(7, 2, 3);
    try std.testing.expectEqual(legacy, legacyFingerprint(7, 2, 3));
    try std.testing.expect(!std.mem.eql(u8, &legacy, &legacyFingerprint(8, 2, 3)));
    try std.testing.expect(!std.mem.eql(u8, &legacy, &legacyFingerprint(7, 4, 3)));
    try std.testing.expect(!std.mem.eql(u8, &legacy, &legacyFingerprint(7, 2, 4)));
    try std.testing.expect(!std.mem.eql(u8, &original, &legacy));
}

test "checkpoint mode fallback preserves identity and only retries a configuration mismatch" {
    const FakeStore = struct {
        first_error: ?anyerror = null,
        second_error: ?anyerror = null,
        calls: usize = 0,
        modes: [2]bool = undefined,
        fn load(self: *@This(), echo: bool, allowed: ?i64) anyerror!?bool {
            try std.testing.expectEqual(@as(?i64, 17), allowed);
            const call = self.calls;
            self.calls += 1;
            self.modes[call] = echo;
            if (if (call == 0) self.first_error else self.second_error) |err| return err;
            return echo;
        }
    };
    var echo: FakeStore = .{};
    try std.testing.expect((try loadSnapshot(&echo, 17)).?);
    try std.testing.expectEqual(@as(usize, 1), echo.calls);
    var listen: FakeStore = .{ .first_error = error.CheckpointConfigMismatch };
    try std.testing.expect(!(try loadSnapshot(&listen, 17)).?);
    try std.testing.expectEqualSlices(bool, &.{ true, false }, &listen.modes);
    const errors = [_]anyerror{
        error.InvalidCheckpoint,
        error.AuthenticationFailed,
        error.UnexpectedPeer,
    };
    for (errors) |err| {
        var invalid: FakeStore = .{ .first_error = err };
        try std.testing.expectError(err, loadSnapshot(&invalid, 17));
        try std.testing.expectEqual(@as(usize, 1), invalid.calls);
    }
    var mismatch: FakeStore = .{
        .first_error = error.CheckpointConfigMismatch,
        .second_error = error.CheckpointConfigMismatch,
    };
    try std.testing.expectError(error.CheckpointConfigMismatch, loadSnapshot(&mismatch, 17));
    try std.testing.expectEqual(@as(usize, 2), mismatch.calls);
}
