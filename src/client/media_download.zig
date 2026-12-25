//! High-level media download orchestration with an isolated persistent journal.
const std = @import("std");
const zmt = @import("zmtproto");
const files = @import("files.zig");

pub const Source = @import("media_source.zig").Source;
pub const Options = struct {
    source: Source,
    state_dir: std.Io.Dir,
    dir: std.Io.Dir,
    name: []const u8,
    chunk_size: u32 = 128 * 1024,
    expected_sha256: ?[32]u8 = null,
};

/// Publishes one authenticated download without replacing an existing destination.
/// Both directories must be readable and caller-owned. Reserve a separate private
/// state_dir for this task. To resume a synced prefix, supply the same account
/// binding, destination, chunk size and expected hash. File references may refresh.
pub fn download(
    router: anytype,
    io: std.Io,
    allocator: std.mem.Allocator,
    binding: [32]u8,
    options: Options,
    control: files.Control,
) !files.DownloadState {
    try options.source.validate();
    try zmt.api.upload.state.basename(options.name);
    // Snapshot the caller's basename before any callback can reuse its storage.
    var partial_name: [200]u8 = undefined;
    const suffix = ".partial";
    const partial = std.fmt.bufPrint(
        &partial_name,
        ".{s}" ++ suffix,
        .{options.name},
    ) catch return error.InvalidPath;
    try zmt.api.upload.state.basename(partial);
    const target = partial[1 .. partial.len - suffix.len];

    try control.check(router);
    if ((try options.state_dir.stat(io)).inode == (try options.dir.stat(io)).inode) {
        return error.SharedStateDirectory;
    }

    const buffer_size = files.max_download_chunk + 8192;
    const bytes = try allocator.alloc(u8, buffer_size);
    defer {
        std.crypto.secureZero(u8, bytes);
        allocator.free(bytes);
    }
    const response = try allocator.alloc(u8, buffer_size);
    defer {
        std.crypto.secureZero(u8, response);
        allocator.free(response);
    }

    var store = try files.Store.init(
        io,
        options.state_dir,
        "download.state",
        "download.lock",
    );
    defer store.deinit();

    return files.downloadFile(
        router,
        io,
        options.dir,
        target,
        partial,
        .{ .bytes = bytes, .response = response },
        .{
            .dc = options.source.dc,
            .session = binding,
            .location = options.source.location,
            .size = options.source.size,
            .chunk_size = options.chunk_size,
            .control = control,
            .store = &store,
            .expected_sha256 = options.expected_sha256,
        },
    );
}

const Fake = @import("file_fake.zig").Router;
const testing_io = std.testing.io;
const account: [32]u8 = @splat(1);

const Fixture = struct {
    tmp: std.testing.TmpDir,
    state_dir: std.Io.Dir,
    target_dir: std.Io.Dir,
    const content: [8193]u8 = @splat(0x6a);

    fn init() !Fixture {
        var tmp = std.testing.tmpDir(.{ .iterate = true });
        errdefer tmp.cleanup();
        try tmp.dir.createDir(testing_io, "state", .default_dir);
        try tmp.dir.createDir(testing_io, "target", .default_dir);
        const state_dir = try tmp.dir.openDir(testing_io, "state", .{ .iterate = true });
        errdefer state_dir.close(testing_io);
        const target_dir = try tmp.dir.openDir(testing_io, "target", .{ .iterate = true });
        return .{ .tmp = tmp, .state_dir = state_dir, .target_dir = target_dir };
    }

    fn deinit(self: *Fixture) void {
        self.state_dir.close(testing_io);
        self.target_dir.close(testing_io);
        self.tmp.cleanup();
    }

    fn options(self: *Fixture) Options {
        return .{
            .source = .{
                .dc = 2,
                .size = content.len,
                .location = .{ .inputDocumentFileLocation = .{
                    .id = 8,
                    .access_hash = 9,
                    .file_reference = "fresh",
                    .thumb_size = "",
                } },
            },
            .state_dir = self.state_dir,
            .dir = self.target_dir,
            .name = "target.bin",
            .chunk_size = 4096,
        };
    }

    fn expectContent(self: *Fixture) !void {
        const file = try self.target_dir.openFile(testing_io, "target.bin", .{});
        defer file.close(testing_io);
        try std.testing.expectEqual(@as(u64, content.len), (try file.stat(testing_io)).size);
        var actual: [content.len]u8 = undefined;
        const length = try file.readPositionalAll(testing_io, &actual, 0);
        try std.testing.expectEqual(content.len, length);
        try std.testing.expectEqualSlices(u8, &content, &actual);
    }
};

test "download resumes an interrupted transfer from the private state directory" {
    var fixture = try Fixture.init();
    defer fixture.deinit();

    const Stop = struct {
        fn report(context: ?*anyopaque, progress: files.Progress) void {
            if (progress.completed != 0) {
                const cancel: *std.atomic.Value(bool) = @ptrCast(@alignCast(context.?));
                cancel.store(true, .release);
            }
        }
    };
    var cancel = std.atomic.Value(bool).init(false);
    const control: files.Control = .{
        .deadline = 100,
        .cancel = &cancel,
        .context = &cancel,
        .progress = Stop.report,
    };
    var first: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.Canceled,
        download(&first, testing_io, std.testing.allocator, account, fixture.options(), control),
    );

    {
        var state = try files.Store.init(
            testing_io,
            fixture.state_dir,
            "download.state",
            "download.lock",
        );
        defer state.deinit();
        try std.testing.expectEqual(@as(u64, 4096), (try state.load()).?.done);
    }
    try std.testing.expectError(
        error.FileNotFound,
        fixture.target_dir.statFile(testing_io, "target.bin", .{}),
    );

    var options = fixture.options();
    options.source.location.inputDocumentFileLocation.file_reference = "refreshed";
    var second: Fake = .{ .content = &Fixture.content };
    const completed = try download(
        &second,
        testing_io,
        std.testing.allocator,
        account,
        options,
        .{ .deadline = 100 },
    );
    try std.testing.expectEqual(@as(u64, Fixture.content.len), completed.done);
    try std.testing.expectEqual(@as(u64, 4096), second.last_offsets[0]);
    try std.testing.expectError(
        error.FileNotFound,
        fixture.state_dir.statFile(testing_io, "download.state", .{}),
    );
    try fixture.expectContent();
}

test "download rejects invalid sources, unsafe names and directory aliases before locking" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var router: Fake = .{ .content = &Fixture.content };
    const control: files.Control = .{ .deadline = 100 };
    var options = fixture.options();
    options.source.location.inputDocumentFileLocation.id = 0;
    try std.testing.expectError(
        error.InvalidMedia,
        download(&router, testing_io, std.testing.allocator, account, options, control),
    );

    options = fixture.options();
    const too_long: [192]u8 = @splat('x');
    for ([_][]const u8{ "../escape", "dir\\other", "a:b", &too_long }) |name| {
        options.name = name;
        try std.testing.expectError(
            error.InvalidPath,
            download(&router, testing_io, std.testing.allocator, account, options, control),
        );
    }

    options = fixture.options();
    options.dir = try fixture.tmp.dir.openDir(testing_io, "state", .{ .iterate = true });
    defer options.dir.close(testing_io);
    try std.testing.expectError(
        error.SharedStateDirectory,
        download(&router, testing_io, std.testing.allocator, account, options, control),
    );
    try std.testing.expectError(
        error.FileNotFound,
        fixture.state_dir.statFile(testing_io, "download.lock", .{}),
    );
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "download never overwrites an unrelated destination or partial" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    var router: Fake = .{ .content = &Fixture.content };
    const control: files.Control = .{ .deadline = 100 };
    const options = fixture.options();
    for ([_][]const u8{ "target.bin", ".target.bin.partial" }) |name| {
        const existing = try fixture.target_dir.createFile(testing_io, name, .{
            .exclusive = true,
        });
        existing.close(testing_io);
        try std.testing.expectError(
            error.TargetExists,
            download(&router, testing_io, std.testing.allocator, account, options, control),
        );
        const stat = try fixture.target_dir.statFile(testing_io, name, .{});
        try std.testing.expectEqual(@as(u64, 0), stat.size);
        try fixture.target_dir.deleteFile(testing_io, name);
    }
    try std.testing.expectEqual(@as(u32, 0), router.get_calls);
}

test "download verifies an expected digest before publishing" {
    var fixture = try Fixture.init();
    defer fixture.deinit();
    const control: files.Control = .{ .deadline = 100 };
    var options = fixture.options();
    options.expected_sha256 = @as([32]u8, @splat(0));
    var router: Fake = .{ .content = &Fixture.content };
    try std.testing.expectError(
        error.HashMismatch,
        download(&router, testing_io, std.testing.allocator, account, options, control),
    );
    try std.testing.expectError(
        error.FileNotFound,
        fixture.target_dir.statFile(testing_io, options.name, .{}),
    );
}
