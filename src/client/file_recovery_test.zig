const std = @import("std");
const zmt = @import("zmtproto");
const files = @import("files.zig");
const Fake = @import("file_fake.zig").Router;
const io = std.testing.io;
const account: [32]u8 = @splat(1);

const Fixture = struct {
    tmp: std.testing.TmpDir,
    data: []u8,
    response: []u8,
    const content: [8193]u8 = @splat(0x6a);

    fn init() !Fixture {
        const data = try std.testing.allocator.alloc(u8, files.max_download_chunk + 8192);
        errdefer std.testing.allocator.free(data);
        return .{
            .tmp = std.testing.tmpDir(.{ .iterate = true }),
            .data = data,
            .response = try std.testing.allocator.alloc(u8, files.max_download_chunk + 8192),
        };
    }

    fn deinit(self: *Fixture) void {
        std.testing.allocator.free(self.data);
        std.testing.allocator.free(self.response);
        self.tmp.cleanup();
    }

    fn options(_: *Fixture, store: ?*files.Store) files.DownloadOptions {
        return .{
            .dc = 2,
            .session = account,
            .location = .{ .inputDocumentFileLocation = .{
                .id = 8,
                .access_hash = 9,
                .file_reference = "fresh",
                .thumb_size = "",
            } },
            .size = content.len,
            .chunk_size = 4096,
            .control = .{ .deadline = 100 },
            .store = store,
        };
    }

    fn download(
        self: *Fixture,
        router: anytype,
        transfer_io: std.Io,
        opts: files.DownloadOptions,
    ) !files.DownloadState {
        return files.downloadFile(router, transfer_io, self.tmp.dir, "target", "partial", .{
            .bytes = self.data,
            .response = self.response,
        }, opts);
    }

    fn expectBytes(self: *Fixture, name: []const u8, bytes: []const u8) !void {
        const file = try self.tmp.dir.openFile(io, name, .{});
        defer file.close(io);
        try std.testing.expectEqual(bytes.len, (try file.stat(io)).size);
        const output = self.data[0..bytes.len];
        try std.testing.expectEqual(bytes.len, try file.readPositionalAll(io, output, 0));
        try std.testing.expectEqualSlices(u8, bytes, output);
    }

    fn seedZero(self: *Fixture, store: *files.Store) !files.DownloadState {
        const Stop = struct {
            fn report(context: ?*anyopaque, _: files.Progress) void {
                const flag: *std.atomic.Value(bool) = @ptrCast(@alignCast(context.?));
                flag.store(true, .release);
            }
        };
        var cancel = std.atomic.Value(bool).init(false);
        var router: Fake = .{ .content = &content };
        var opts = self.options(store);
        opts.control.cancel = &cancel;
        opts.control.context = &cancel;
        opts.control.progress = Stop.report;
        try std.testing.expectError(error.Canceled, self.download(&router, io, opts));
        const state = (try store.load()).?;
        try std.testing.expectEqual(@as(u64, 0), state.done);
        try std.testing.expectEqual(@as(u32, 0), router.get_calls);
        return state;
    }
};

test "typed CDN RpcError drops the verifier and resumes on the authenticated origin at the verified prefix" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var router: Fake = .{
        .content = &Fixture.content,
        .use_cdn = true,
        .production_errors = true,
        .expired_token = true,
        .expire_after = 4096,
    };
    var opts = fixture.options(null);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&Fixture.content, &digest, .{});
    opts.expected_sha256 = digest;
    const state = try fixture.download(&router, io, opts);
    try fixture.expectBytes("target", &Fixture.content);
    try std.testing.expectEqual(@as(i32, 2), state.dc);
    try std.testing.expectEqual(@as(u64, 4096), router.last_offsets[1]);
    try std.testing.expectEqual(@as(u32, 1), router.hash_calls);
}

test "typed origin token errors during CDN hash and reupload requests fall back safely" {
    const cases = [_]struct { hashes: bool, reupload: bool }{
        .{ .hashes = true, .reupload = false },
        .{ .hashes = false, .reupload = true },
    };
    for (cases) |case| {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        var router: Fake = .{
            .content = &Fixture.content,
            .use_cdn = true,
            .production_errors = true,
            .cdn_hashes_missing = case.hashes,
            .expire_hash = case.hashes,
            .reupload_needed = case.reupload,
            .expire_reupload = case.reupload,
            .token_message = if (case.reupload) "REQUEST_TOKEN_INVALID" else "FILE_TOKEN_INVALID",
        };
        _ = try fixture.download(&router, io, fixture.options(null));
        try fixture.expectBytes("target", &Fixture.content);
    }
}

test "unrelated typed RpcError preserves the error and never uses the origin fallback" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var router: Fake = .{
        .content = &Fixture.content,
        .use_cdn = true,
        .production_errors = true,
        .expired_token = true,
        .token_message = "ACCESS_DENIED",
    };
    try std.testing.expectError(
        error.RpcError,
        fixture.download(&router, io, fixture.options(null)),
    );
    try std.testing.expectEqual(@as(u32, 1), router.get_calls);
    try std.testing.expectError(error.FileNotFound, fixture.tmp.dir.openFile(io, "target", .{}));
}

const PreparedRouter = struct {
    inner: Fake = .{},
    interrupt: bool = true,
    checks: usize = 0,

    pub fn now(self: *@This()) u64 {
        self.checks += 1;
        return if (self.interrupt and self.checks > 1) 101 else 1;
    }

    pub fn call(self: *@This(), dc: i32, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        return self.inner.call(dc, query, output, deadline);
    }
};

fn existing(reference: []const u8) files.MediaItem {
    return .{
        .media = .{ .existing = .{ .inputMediaDocument = .{
            .flags = 0,
            .id = .{ .inputDocument = .{ .id = 8, .access_hash = 9, .file_reference = reference } },
        } } },
        .caption = "same caption",
        .random_id = 777,
    };
}

fn sendOptions(store: *files.Store) files.SendOptions {
    return .{
        .dc = 2,
        .peer = .{ .inputPeerUser = .{ .user_id = 10, .access_hash = 11 } },
        .session = account,
        .control = .{ .deadline = 100 },
        .journal = store,
    };
}

test "prepared intent permits a fresh reference and new DC but preserves account target caption and random ID" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "send.state", "send.lock");
    defer store.deinit();
    var router: PreparedRouter = .{};
    var options = sendOptions(&store);
    try std.testing.expectError(
        error.DeadlineExceeded,
        files.sendMedia(&router, existing("expired"), fixture.response, options),
    );
    try std.testing.expectEqual(@as(u32, 0), router.inner.send_calls);
    router.interrupt = false;
    options.dc = 3;
    router.inner.send_dc = 3;
    var changed = existing("refreshed");
    changed.caption = "different";
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, changed, fixture.response, options),
    );
    var different = options;
    different.session = @splat(2);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("refreshed"), fixture.response, different),
    );
    different = options;
    different.peer.inputPeerUser.user_id = 12;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("refreshed"), fixture.response, different),
    );
    _ = try files.sendMedia(&router, existing("refreshed"), fixture.response, options);
    try std.testing.expectEqual(@as(i64, 777), router.inner.last_random_ids[0]);
    const prior = try std.testing.allocator.dupe(u8, fixture.response[0..4]);
    defer std.testing.allocator.free(prior);
    @memset(fixture.response, 0);
    const saved = try files.sendMedia(&router, existing("refreshed"), fixture.response, options);
    try std.testing.expectEqualSlices(u8, prior, saved);
    try std.testing.expectEqual(@as(u32, 1), router.inner.send_calls);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("third"), fixture.response, options),
    );
    try std.testing.expectEqual(@as(u32, 1), router.inner.send_calls);
}

test "uncertain submitted intent rejects reference or route changes without a second send" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "send.state", "send.lock");
    defer store.deinit();
    var router: Fake = .{ .fail_send = true };
    var options = sendOptions(&store);
    try std.testing.expectError(
        error.SendUncertain,
        files.sendMedia(&router, existing("original"), fixture.response, options),
    );
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("fresh"), fixture.response, options),
    );
    options.dc = 3;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("original"), fixture.response, options),
    );
    options.dc = 2;
    try std.testing.expectError(
        error.SendUncertain,
        files.sendMedia(&router, existing("original"), fixture.response, options),
    );
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

const FailRename = struct {
    fn replace(
        _: ?*anyopaque,
        _: std.Io.Dir,
        _: []const u8,
        _: std.Io.Dir,
        _: []const u8,
    ) std.Io.Dir.RenameError!void {
        return error.AccessDenied;
    }

    fn publish(
        _: ?*anyopaque,
        _: std.Io.Dir,
        _: []const u8,
        _: std.Io.Dir,
        _: []const u8,
    ) std.Io.Dir.RenamePreserveError!void {
        return error.AccessDenied;
    }

    fn publishUnnamed(
        _: ?*anyopaque,
        _: std.Io.File,
        _: std.Io.Dir,
        _: []const u8,
        _: std.Io.File.HardLinkOptions,
    ) std.Io.File.HardLinkError!void {
        return error.AccessDenied;
    }
};

test "failed first intent save leaves no partial and retry creates offset zero" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var vtable = io.vtable.*;
    vtable.dirRename = FailRename.replace;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var store = try files.Store.init(fault_io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.AccessDenied,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try std.testing.expectError(error.FileNotFound, fixture.tmp.dir.openFile(io, "partial", .{}));
    try std.testing.expect((try store.load()) == null);
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
    store.io = io;
    _ = try fixture.download(&router, io, fixture.options(&store));
    try fixture.expectBytes("target", &Fixture.content);
}

test "durable creation intent survives failed exclusive publication and recreates missing temporary inode" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var vtable = io.vtable.*;
    vtable.dirRenamePreserve = FailRename.publish;
    // Linux may publish an unnamed inode through linkat instead of rename.
    vtable.fileHardLink = FailRename.publishUnnamed;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.AccessDenied,
        fixture.download(&router, fault_io, fixture.options(&store)),
    );
    const intent = (try store.load()).?;
    try std.testing.expectEqual(zmt.api.upload.state.Kind.download_creating, intent.kind);
    try std.testing.expectEqual(@as(u64, 0), intent.done);
    try std.testing.expectError(error.FileNotFound, fixture.tmp.dir.openFile(io, "partial", .{}));
    _ = try fixture.download(&router, io, fixture.options(&store));
    try fixture.expectBytes("target", &Fixture.content);
}

test "creation recovery accepts only its published empty inode before the first ready checkpoint" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    try store.save(&intent);
    var router: Fake = .{ .content = &Fixture.content };
    const state = try fixture.download(&router, io, fixture.options(&store));
    try std.testing.expectEqual(intent.inode, state.inode);
    try std.testing.expectEqual(@as(u64, 0), router.last_offsets[0]);
    try fixture.expectBytes("target", &Fixture.content);
}

test "creation recovery publishes its named temporary inode without adopting an unrelated partial" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    intent.file_id = 12345;
    intent.random_id = 1;
    const temporary = std.fmt.hex(@as(u64, 12345));
    try fixture.tmp.dir.renamePreserve("partial", fixture.tmp.dir, &temporary, io);
    try store.save(&intent);
    var router: Fake = .{ .content = &Fixture.content };
    const state = try fixture.download(&router, io, fixture.options(&store));
    try std.testing.expectEqual(intent.inode, state.inode);
    try fixture.expectBytes("target", &Fixture.content);
}

fn hardLink(dir: std.Io.Dir, old_name: []const u8, new_name: []const u8) !void {
    if (@import("builtin").os.tag == .windows) {
        const Kernel = struct {
            extern "kernel32" fn CreateHardLinkW(
                [*:0]const u16,
                [*:0]const u16,
                ?*anyopaque,
            ) callconv(.winapi) i32;
        };
        var directory: [4096]u8 = undefined;
        const length = try dir.realPath(io, &directory);
        var old_storage: [4096]u8 = undefined;
        var new_storage: [4096]u8 = undefined;
        const old_path = try std.fmt.bufPrint(
            &old_storage,
            "{s}\\{s}",
            .{ directory[0..length], old_name },
        );
        const new_path = try std.fmt.bufPrint(
            &new_storage,
            "{s}\\{s}",
            .{ directory[0..length], new_name },
        );
        const old_wide = try std.unicode.utf8ToUtf16LeAllocZ(std.testing.allocator, old_path);
        defer std.testing.allocator.free(old_wide);
        const new_wide = try std.unicode.utf8ToUtf16LeAllocZ(std.testing.allocator, new_path);
        defer std.testing.allocator.free(new_wide);
        if (Kernel.CreateHardLinkW(new_wide.ptr, old_wide.ptr, null) == 0) {
            return error.HardLinkFailed;
        }
    } else {
        try dir.hardLink(old_name, dir, new_name, io, .{});
    }
}
test "creation intent rejects hardlinked bytes without truncating either name" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    try store.save(&intent);
    const file = try fixture.tmp.dir.openFile(io, "partial", .{ .mode = .read_write });
    try file.writePositionalAll(io, "unrelated", 0);
    file.close(io);
    try hardLink(fixture.tmp.dir, "partial", "other");
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.ResumeMismatch,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try fixture.expectBytes("partial", "unrelated");
    try fixture.expectBytes("other", "unrelated");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "untracked partial and existing destination remain untouched during initialization" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    const unrelated = try fixture.tmp.dir.createFile(io, "partial", .{ .exclusive = true });
    try unrelated.writeStreamingAll(io, "private");
    unrelated.close(io);
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.TargetExists,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try fixture.expectBytes("partial", "private");
    try std.testing.expect((try store.load()) == null);
    const destination = try fixture.tmp.dir.createFile(io, "target", .{ .exclusive = true });
    try destination.writeStreamingAll(io, "destination");
    destination.close(io);
    try std.testing.expectError(
        error.TargetExists,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try fixture.expectBytes("target", "destination");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

const DiagnosticClient = struct {
    last_rpc_error: ?i32 = null,
    rpc_error_text: [256]u8 = @splat(0),
    rpc_error_text_len: usize = 0,
};
const DiagnosticOwned = struct { client: DiagnosticClient = .{} };

/// Matches the concrete Router's copied code and per-connection owned text,
/// without a convenience rpcFailure method or a boxed error response.
const RouterStyle = struct {
    inner: Fake,
    control: *DiagnosticClient,
    slots: [1]?struct { owned: *DiagnosticOwned },
    last_rpc_error: ?i32 = null,

    pub fn now(self: *@This()) u64 {
        return self.inner.now();
    }

    pub fn call(self: *@This(), dc: i32, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        const client = if (dc == 9) &self.slots[0].?.owned.client else self.control;
        client.rpc_error_text_len = 0;
        return self.inner.call(dc, query, output, deadline) catch |err| {
            if (self.inner.rpcFailure()) |failure| {
                client.last_rpc_error = failure.code;
                client.rpc_error_text_len = failure.message.len;
                @memcpy(client.rpc_error_text[0..failure.message.len], failure.message);
                self.last_rpc_error = failure.code;
            }
            return err;
        };
    }
};

test "production Router diagnostic layout classifies only this call and ignores stale origin expiry" {
    const cases = [_]bool{ true, false };
    for (cases) |expires| {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        var origin: DiagnosticClient = .{ .last_rpc_error = 400, .rpc_error_text_len = 18 };
        @memcpy(origin.rpc_error_text[0..18], "FILE_TOKEN_INVALID");
        var cdn: DiagnosticOwned = .{};
        var router: RouterStyle = .{
            .inner = .{
                .content = &Fixture.content,
                .use_cdn = true,
                .production_errors = true,
                .expired_token = true,
                .token_message = if (expires) "FILE_TOKEN_INVALID" else "ACCESS_DENIED",
            },
            .control = &origin,
            .slots = .{.{ .owned = &cdn }},
        };
        if (expires) {
            _ = try fixture.download(&router, io, fixture.options(null));
            try fixture.expectBytes("target", &Fixture.content);
        } else {
            try std.testing.expectError(
                error.RpcError,
                fixture.download(&router, io, fixture.options(null)),
            );
            try std.testing.expectEqual(@as(u32, 1), router.inner.get_calls);
        }
    }
}

const AuthClient = struct { key: ?struct { id: u64, dc: i32 } = .{ .id = 1, .dc = 2 } };
const AuthOwned = struct { client: AuthClient };
const AuthRouter = struct {
    inner: Fake,
    control: *AuthClient,
    slots: [0]?struct {
        owned: *AuthOwned,
        dc: i32,
        role: enum { control, media, cdn },
        ready: bool,
    } = .{},

    pub fn now(self: *@This()) u64 {
        return self.inner.now();
    }

    pub fn call(self: *@This(), dc: i32, query: anytype, output: []u8, deadline: u64) ![]const u8 {
        return self.inner.call(dc, query, output, deadline);
    }
};

test "same account upload refuses key or authorization DC changes while original key resumes acknowledged parts" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const file = try fixture.tmp.dir.createFile(io, "source", .{ .read = true });
    defer file.close(io);
    try file.writeStreamingAll(io, &Fixture.content);
    var store = try files.Store.init(io, fixture.tmp.dir, "upload.state", "upload.lock");
    defer store.deinit();
    var client: AuthClient = .{};
    var router: AuthRouter = .{
        .inner = .{ .content = &Fixture.content, .fail_part = 1 },
        .control = &client,
    };
    var lanes = [_]files.Lane{.{ .part = fixture.data[0..1024], .response = fixture.response }};
    var options: files.UploadOptions = .{
        .dc = 2,
        .session = account,
        .part_size = 1024,
        .store = &store,
        .control = .{ .deadline = 100 },
    };
    try std.testing.expectError(
        error.Disconnected,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    const saved = (try store.load()).?;
    client.key.?.id = 2;
    try std.testing.expectError(
        error.UploadAuthorizationChanged,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    client.key.?.id = 1;
    client.key.?.dc = 3;
    try std.testing.expectError(
        error.UploadAuthorizationChanged,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    client.key.?.dc = 2;
    options.session = @splat(2);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    options.session = account;
    router.inner.fail_part = null;
    const completed = try files.uploadFile(&router, io, file, &lanes, options);
    try std.testing.expectEqual(saved.file_id, completed.state.file_id);
    try std.testing.expectEqual(saved.random_id, completed.state.random_id);
    try std.testing.expectEqual(@as(u32, 1), router.inner.part_counts[0]);
}

test "creation intent rejects a symlink to unrelated bytes without following it" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    try store.save(&intent);
    try fixture.tmp.dir.deleteFile(io, "partial");
    const other = try fixture.tmp.dir.createFile(io, "other", .{ .exclusive = true });
    try other.writeStreamingAll(io, "private");
    other.close(io);
    fixture.tmp.dir.symLink(io, "other", "partial", .{}) catch |err| {
        if (@import("builtin").os.tag == .windows and err == error.PermissionDenied) {
            return error.SkipZigTest;
        }
        return err;
    };
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.ResumeMismatch,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try fixture.expectBytes("other", "private");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "creation recovery refuses a symlink directory entry before opening its bytes" {
    const SymlinkEntry = struct {
        fn stat(
            _: ?*anyopaque,
            dir: std.Io.Dir,
            name: []const u8,
            options: std.Io.Dir.StatFileOptions,
        ) std.Io.Dir.StatFileError!std.Io.File.Stat {
            var result = try io.vtable.dirStatFile(io.userdata, dir, name, options);
            if (std.mem.eql(u8, name, "partial")) result.kind = .sym_link;
            return result;
        }
    };
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    try store.save(&intent);
    var vtable = io.vtable.*;
    vtable.dirStatFile = SymlinkEntry.stat;
    const fault_io: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.ResumeMismatch,
        fixture.download(&router, fault_io, fixture.options(&store)),
    );
    try fixture.expectBytes("partial", "");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "creation recovery refuses an empty hardlinked inode before receiving file bytes" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var intent = try fixture.seedZero(&store);
    intent.kind = .download_creating;
    try store.save(&intent);
    try hardLink(fixture.tmp.dir, "partial", "other");
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.ResumeMismatch,
        fixture.download(&router, io, fixture.options(&store)),
    );
    try fixture.expectBytes("partial", "");
    try fixture.expectBytes("other", "");
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "download account identity survives key rotation while a different account still fails before RPC" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    _ = try fixture.seedZero(&store);
    var client: AuthClient = .{ .key = .{ .id = 99, .dc = 3 } };
    var router: AuthRouter = .{ .inner = .{ .content = &Fixture.content }, .control = &client };
    var options = fixture.options(&store);
    options.session = @splat(2);
    try std.testing.expectError(error.ResumeMismatch, fixture.download(&router, io, options));
    try std.testing.expectEqual(@as(u32, 0), router.inner.get_calls);
    options.session = account;
    _ = try fixture.download(&router, io, options);
    try fixture.expectBytes("target", &Fixture.content);
}

fn legacySend(
    store: *files.Store,
    phase: u32,
    item: files.MediaItem,
    options: files.SendOptions,
) !void {
    var storage: [8192]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    try (zmt.api.full.MessagesSendMedia{
        .flags = if (options.silent) 32 else 0,
        .silent = options.silent,
        .peer = options.peer,
        .media = item.media.existing,
        .message = item.caption,
        .random_id = item.random_id,
    }).encode(&writer);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("zmtproto media journal v1");
    hash.update(&(options.legacy_session orelse options.session));
    var route: [4]u8 = undefined;
    std.mem.writeInt(i32, &route, options.dc, .little);
    hash.update(&route);
    std.mem.writeInt(i32, &route, item.upload_dc orelse options.dc, .little);
    hash.update(&route);
    hash.update(try writer.written());
    var binding: [32]u8 = undefined;
    hash.final(&binding);
    writer = .{ .output = &storage };
    try writer.writeInt(u32, 0x4d534a31);
    try writer.writeInt(u32, phase);
    try writer.writeBytes(&binding);
    try writer.writeInt(u32, 1);
    try writer.writeInt(i64, item.random_id);
    for (0..9) |_| try writer.writeInt(i64, 0);
    var checksum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(try writer.written(), &checksum, .{});
    try writer.writeBytes(&checksum);
    try store.writeBytes(try writer.written());
}

test "legacy prepared send migrates only with the verified legacy identity and exact original intent" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "send.state", "send.lock");
    defer store.deinit();
    var options = sendOptions(&store);
    options.legacy_session = @splat(9);
    const item = existing("original");
    try legacySend(&store, 0, item, options);
    var router: Fake = .{};
    var different = options;
    different.legacy_session = @splat(8);
    different.session = @splat(2);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, item, fixture.response, different),
    );
    different = options;
    different.peer.inputPeerUser.user_id = 12;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, item, fixture.response, different),
    );
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, existing("fresh"), fixture.response, options),
    );
    var changed = item;
    changed.caption = "changed";
    try std.testing.expectError(
        error.ResumeMismatch,
        files.sendMedia(&router, changed, fixture.response, options),
    );
    try std.testing.expectEqual(@as(u32, 0), router.send_calls);
    const result = try files.sendMedia(&router, item, fixture.response, options);
    try std.testing.expectEqual(@as(usize, 4), result.len);
    const bytes = (try store.readBytes(fixture.data)).?;
    try std.testing.expectEqual(@as(u32, 0x4d534a32), std.mem.readInt(u32, bytes[0..4], .little));
    _ = try files.sendMedia(&router, item, fixture.response, options);
    try std.testing.expectEqual(@as(u32, 1), router.send_calls);
}

test "legacy uncertain and sent journals remain unchanged and never replay without a saved reply" {
    for ([_]u32{ 1, 2 }) |phase| {
        var fixture = try Fixture.init();
        defer fixture.deinit();
        var store = try files.Store.init(io, fixture.tmp.dir, "send.state", "send.lock");
        defer store.deinit();
        var options = sendOptions(&store);
        options.legacy_session = @splat(9);
        const item = existing("original");
        try legacySend(&store, phase, item, options);
        const before = (try store.readBytes(fixture.data)).?;
        const snapshot = try std.testing.allocator.dupe(u8, before);
        defer std.testing.allocator.free(snapshot);
        var router: Fake = .{};
        const expected = if (phase == 1) error.SendUncertain else error.AlreadySent;
        try std.testing.expectError(
            expected,
            files.sendMedia(&router, item, fixture.response, options),
        );
        options.dc = 3;
        try std.testing.expectError(
            error.ResumeMismatch,
            files.sendMedia(&router, item, fixture.response, options),
        );
        try std.testing.expectEqualSlices(u8, snapshot, (try store.readBytes(fixture.data)).?);
        try std.testing.expectEqual(@as(u32, 0), router.send_calls);
    }
}

test "legacy download migration preserves account target and size checks and upgrades the saved identity" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var store = try files.Store.init(io, fixture.tmp.dir, "download.state", "download.lock");
    defer store.deinit();
    var saved = try fixture.seedZero(&store);
    saved.session = @splat(9);
    try store.save(&saved);
    var router: Fake = .{ .content = &Fixture.content };
    var options = fixture.options(&store);
    options.legacy_session = @splat(8);
    options.session = @splat(2);
    try std.testing.expectError(error.ResumeMismatch, fixture.download(&router, io, options));
    options.session = account;
    options.legacy_session = @splat(9);
    options.location.inputDocumentFileLocation.id = 10;
    try std.testing.expectError(error.ResumeMismatch, fixture.download(&router, io, options));
    options.location.inputDocumentFileLocation.id = 8;
    options.size += 1;
    try std.testing.expectError(error.ResumeMismatch, fixture.download(&router, io, options));
    options.size = Fixture.content.len;
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
    const completed = try fixture.download(&router, io, options);
    try std.testing.expectEqual(account, completed.session);
    try fixture.expectBytes("target", &Fixture.content);
}

test "legacy upload migration requires the current primary authorization and preserves source checks" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const file = try fixture.tmp.dir.createFile(io, "source", .{ .read = true });
    defer file.close(io);
    try file.writeStreamingAll(io, &Fixture.content);
    var store = try files.Store.init(io, fixture.tmp.dir, "upload.state", "upload.lock");
    defer store.deinit();
    var client: AuthClient = .{};
    var router: AuthRouter = .{
        .inner = .{ .content = &Fixture.content, .fail_part = 1 },
        .control = &client,
    };
    var lanes = [_]files.Lane{.{ .part = fixture.data[0..2048], .response = fixture.response }};
    var options: files.UploadOptions = .{
        .dc = 2,
        .session = account,
        .part_size = 1024,
        .store = &store,
        .control = .{ .deadline = 100 },
    };
    try std.testing.expectError(
        error.Disconnected,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    var saved = (try store.load()).?;
    saved.session = @splat(9);
    std.crypto.hash.sha2.Sha256.hash("zmtproto upload v1", &saved.binding, .{});
    try store.save(&saved);
    options.legacy_session = @splat(8);
    client.key.?.id = 2;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    client.key.?.id = 1;
    options.legacy_session = @splat(9);
    saved.dc = 3;
    try store.save(&saved);
    try std.testing.expectError(
        error.UploadAuthorizationChanged,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    saved.dc = 2;
    saved.digest[0] ^= 1;
    try store.save(&saved);
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    saved.digest[0] ^= 1;
    try store.save(&saved);
    options.part_size = 2048;
    try std.testing.expectError(
        error.ResumeMismatch,
        files.uploadFile(&router, io, file, &lanes, options),
    );
    options.part_size = 1024;
    router.inner.fail_part = null;
    const completed = try files.uploadFile(&router, io, file, &lanes, options);
    try std.testing.expectEqual(account, completed.state.session);
    try std.testing.expectEqual(saved.random_id, completed.state.random_id);
    try std.testing.expectEqual(@as(u32, 1), router.inner.part_counts[0]);
    try std.testing.expect(!std.mem.eql(u8, &saved.binding, &completed.state.binding));
}
