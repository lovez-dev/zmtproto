//! Streaming transfers over a caller-owned Router and std.Io files.
//! Router.call(dc, query, output, deadline) returns a boxed result or a typed error.
//! Router.now() uses the same monotonic units as deadline. fileMigration() ?i32
//! reports explicit FILE_MIGRATE rejections; lastFileDc() ?i32 reports the final
//! origin after internal routing. Boxed rpc_error replies are also supported.
//! Parallel upload lanes require a Router safe for concurrent calls and metadata
//! access; use one lane with a serialized Router. No send operation is retried.
//! Uploads retain the existing 4096-part ceiling. Downloads require an exact size
//! and support files up to 64 GiB with trusted CDN hash regions up to 1 MiB.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api.full;
const upload = zmt.api.upload;
const tl = zmt.tl;
const states = upload.state;
const cdn = upload.cdn;

pub const UploadState = states.State;
pub const DownloadState = states.State;
pub const Store = states.Store;
pub const media = @import("file_media.zig");
pub const Media = media.Media;
pub const MediaItem = media.MediaItem;
pub const SendOptions = media.SendOptions;
pub const resolveMedia = media.resolveMedia;
pub const sendMedia = media.sendMedia;
pub const sendAlbum = media.sendAlbum;
pub const max_workers = 8;
pub const max_download_chunk = cdn.max_chunk_bytes;
const limits: zmt.api.ResponseLimits = .{
    .max_blob_bytes = max_download_chunk,
    .max_vector_items = 128,
};

pub const Progress = struct { completed: u64, total: u64 };
pub const Control = struct {
    deadline: u64,
    /// Checked between operations. Configure Router's stop flag with this same
    /// atomic value to interrupt an in-flight RPC; its deadline remains mandatory.
    cancel: ?*const std.atomic.Value(bool) = null,
    context: ?*anyopaque = null,
    progress: ?*const fn (?*anyopaque, Progress) void = null,

    pub fn check(self: Control, router: anytype) !void {
        if (self.cancel) |cancel| {
            if (cancel.load(.acquire)) return error.Canceled;
        }
        if (router.now() >= self.deadline) return error.DeadlineExceeded;
    }

    fn report(self: Control, state: *const states.State) void {
        if (self.progress) |callback| {
            callback(self.context, .{ .completed = state.done, .total = state.total });
        }
    }
};

/// The returned File remains caller-owned and must be closed after transfer.
pub fn openSource(io: std.Io, dir: std.Io.Dir, path: []const u8) !std.Io.File {
    return dir.openFile(io, path, .{ .lock = .shared, .lock_nonblocking = true });
}

pub const UploadOptions = struct {
    dc: i32,
    /// Non-secret fingerprint of the authorized account/session. Required for resume.
    session: [32]u8,
    /// Optional legacy fingerprint, derived from the same verified current key/account.
    legacy_session: ?[32]u8 = null,
    part_size: u32 = upload.max_part_bytes,
    control: Control,
    /// A locked dedicated Store opts into persistent resume, including after errors.
    store: ?*Store = null,
};

pub const Lane = struct {
    /// At least part_size bytes. Each active lane needs disjoint storage.
    part: []u8,
    /// At least 256 bytes; separate from part and all other active lane buffers.
    response: []u8,
};

pub const Uploaded = struct {
    state: UploadState,
    md5: [32]u8,

    /// Borrows name and self.md5 until the returned input file has been encoded.
    pub fn inputFile(self: *const Uploaded, name: []const u8) upload.InputFile {
        if (self.state.total > upload.big_file_threshold) {
            return .{ .big = .{
                .id = self.state.file_id,
                .parts = @intCast(self.state.parts),
                .name = name,
            } };
        }
        return .{ .small = .{
            .id = self.state.file_id,
            .parts = @intCast(self.state.parts),
            .name = name,
            .md5_checksum = &self.md5,
        } };
    }
};

fn fileIdentity(stat: std.Io.File.Stat) u128 {
    return @bitCast(@as(i128, stat.inode));
}

fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const start_a = @intFromPtr(a.ptr);
    const start_b = @intFromPtr(b.ptr);
    return if (start_a <= start_b) start_b - start_a < a.len else start_a - start_b < b.len;
}

fn same(a: [32]u8, b: [32]u8) bool {
    return std.crypto.timing_safe.eql([32]u8, a, b);
}

fn hashFile(
    io: std.Io,
    file: std.Io.File,
    size: u64,
    scratch: []u8,
    control: Control,
    router: anytype,
) ![32]u8 {
    if (scratch.len == 0) return error.BufferTooSmall;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var offset: u64 = 0;
    while (offset < size) {
        try control.check(router);
        const bytes = scratch[0..@intCast(@min(scratch.len, size - offset))];
        if (try file.readPositionalAll(io, bytes, offset) != bytes.len) return error.SourceChanged;
        hash.update(bytes);
        offset += bytes.len;
    }
    var result: [32]u8 = undefined;
    hash.final(&result);
    return result;
}

fn randomId(io: std.Io) !i64 {
    const id = try upload.FileId.random(io);
    return id.value;
}

fn fileMigration(router: anytype) ?i32 {
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (@hasDecl(Router, "fileMigration")) return router.fileMigration();
    if (@hasField(Router, "migration")) {
        const migration = router.migration orelse return null;
        if (migration.reason == .file) return migration.dc;
    }
    if (@hasField(Router, "file_migration_dc")) return router.file_migration_dc;
    return null;
}

fn routedFileDc(router: anytype) ?i32 {
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (@hasDecl(Router, "lastFileDc")) return router.lastFileDc();
    if (@hasField(Router, "last_file_dc")) {
        return if (@TypeOf(router.last_file_dc) == i32)
            (if (router.last_file_dc > 0) router.last_file_dc else null)
        else
            router.last_file_dc;
    }
    return null;
}

fn expiredCdnToken(failure: anytype) bool {
    return failure.code == 400 and
        (std.mem.eql(u8, failure.message, "FILE_TOKEN_INVALID") or
            std.mem.eql(u8, failure.message, "REQUEST_TOKEN_INVALID"));
}

fn clearClientDiagnostic(client: anytype) void {
    const Client = @typeInfo(@TypeOf(client)).pointer.child;
    if (@hasField(Client, "rpc_error_text_len")) client.rpc_error_text_len = 0;
}

/// The concrete Router exposes connection-owned diagnostic copies. Clear their
/// validity markers at this serialized call boundary so stale DC errors cannot
/// be mistaken for the current failure, including when a new slot is opened.
fn clearFileDiagnostics(router: anytype) void {
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (@hasDecl(Router, "rpcFailure")) return;
    if (@hasField(Router, "control") and @hasField(Router, "slots")) {
        clearClientDiagnostic(router.control);
        for (router.slots) |maybe| {
            if (maybe) |slot| clearClientDiagnostic(&slot.owned.client);
        }
    }
}

fn clientExpiry(client: anytype, code: i32) ?bool {
    const Client = @typeInfo(@TypeOf(client)).pointer.child;
    if (@hasField(Client, "rpc_error_text_len")) {
        if (client.last_rpc_error != code or client.rpc_error_text_len == 0) return null;
        var message: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &message);
        const length = client.rpc_error_text_len;
        if (length > message.len) return false;
        @memcpy(message[0..length], client.rpc_error_text[0..length]);
        return expiredCdnToken(.{ .code = code, .message = message[0..length] });
    }
    return null;
}

/// rpcFailure must describe the immediately preceding call, with an owned copy
/// of the diagnostic from the connection that actually processed that call.
fn classifyFileError(router: anytype, err: anyerror) anyerror {
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (err == error.RpcError) {
        if (@hasDecl(Router, "rpcFailure")) {
            if (router.rpcFailure()) |failure| {
                if (expiredCdnToken(failure)) return error.CdnTokenInvalid;
            }
            return err;
        }
        if (@hasField(Router, "control") and @hasField(Router, "slots") and
            @hasField(Router, "last_rpc_error"))
        {
            const code = router.last_rpc_error orelse return err;
            var count: usize = 0;
            var expired = false;
            if (clientExpiry(router.control, code)) |value| {
                count += 1;
                expired = value;
            }
            for (router.slots) |maybe| {
                if (maybe) |slot| {
                    if (&slot.owned.client == router.control) continue;
                    if (clientExpiry(&slot.owned.client, code)) |value| {
                        count += 1;
                        expired = value;
                    }
                }
            }
            if (count == 1 and expired) return error.CdnTokenInvalid;
        }
    }
    return err;
}

/// Follows only explicit FILE_MIGRATE rpc errors, at most three redirects.
/// Transport errors are returned unchanged; ambiguous RPCs are never replayed.
fn callFile(router: anytype, dc: *i32, query: anytype, output: []u8, control: Control) ![]const u8 {
    var redirects: usize = 0;
    while (true) {
        try control.check(router);
        clearFileDiagnostics(router);
        const body = router.call(dc.*, query, output, control.deadline) catch |err| {
            if (err != error.DcMigration) return classifyFileError(router, err);
            const target = fileMigration(router) orelse return err;
            if (target <= 0 or target == dc.* or redirects == 3) return error.MigrationLimit;
            dc.* = target;
            redirects += 1;
            continue;
        };
        if (body.len < 4) return error.InvalidResponse;
        if (std.mem.readInt(u32, body[0..4], .little) != zmt.mtproto.rpc.rpc_error_constructor) {
            if (routedFileDc(router)) |target| {
                if (target <= 0) return error.InvalidResponse;
                dc.* = target;
            }
            return body;
        }
        const failure = try zmt.mtproto.rpc.decodeRpcError(body);
        if (failure.code == 400 and
            (std.mem.eql(u8, failure.message, "FILE_TOKEN_INVALID") or
                std.mem.eql(u8, failure.message, "REQUEST_TOKEN_INVALID")))
        {
            return error.CdnTokenInvalid;
        }
        const migration = zmt.api.dc_migration.classify(failure) orelse return error.FileRpcError;
        if (migration.reason != .file or migration.dc == dc.* or redirects == 3) {
            return error.MigrationLimit;
        }
        dc.* = migration.dc;
        redirects += 1;
    }
}

/// Production parts are scoped to the actual DC authorization key. A missing
/// secondary connection after restart cannot prove that persisted parts survive.
fn uploadBinding(router: anytype, dc: i32, session: [32]u8) ?[32]u8 {
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (@hasField(Router, "control") and @hasField(Router, "slots")) {
        var key_id: ?u64 = null;
        if (router.control.key) |key| {
            if (key.dc == dc) key_id = key.id;
        }
        if (key_id == null) {
            for (router.slots) |maybe| {
                if (maybe) |slot| {
                    if (slot.dc != dc or slot.role == .cdn or !slot.ready) continue;
                    if (slot.owned.client.key) |key| {
                        if (key_id != null and key_id.? != key.id) return null;
                        key_id = key.id;
                    }
                }
            }
        }
        const id = key_id orelse return null;
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("zmtproto upload authorization v2");
        hash.update(&session);
        var identity: [12]u8 = undefined;
        std.mem.writeInt(u64, identity[0..8], id, .little);
        std.mem.writeInt(i32, identity[8..12], dc, .little);
        hash.update(&identity);
        var result: [32]u8 = undefined;
        hash.final(&result);
        return result;
    }
    var binding: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("zmtproto upload v1", &binding, .{});
    return binding;
}

fn legacyUpload(router: anytype, state: *const UploadState, binding: [32]u8, matched: bool) bool {
    if (!matched or !same(state.binding, binding)) return false;
    const Router = @typeInfo(@TypeOf(router)).pointer.child;
    if (@hasField(Router, "control")) {
        if (router.control.key) |key| return key.dc == state.dc;
    }
    return false;
}

fn PartTask(comptime Router: type) type {
    return struct {
        router: Router,
        io: std.Io,
        file: std.Io.File,
        state: *const UploadState,
        lane: Lane,
        index: u32,
        control: Control,

        const Result = struct { dc: i32, length: usize };
        fn run(task: @This()) anyerror!Result {
            try task.control.check(task.router);
            const offset: u64 = @as(u64, task.index) * task.state.part_size;
            const length: usize = @intCast(@min(task.state.part_size, task.state.total - offset));
            const bytes = task.lane.part[0..length];
            defer std.crypto.secureZero(u8, bytes);
            defer std.crypto.secureZero(u8, task.lane.response);
            if (try task.file.readPositionalAll(task.io, bytes, offset) != length) {
                return error.SourceChanged;
            }
            try upload.checkPart(bytes, task.state.part_size, task.index + 1 == task.state.parts);
            var dc = task.state.dc;
            const body = if (task.state.total > upload.big_file_threshold)
                try callFile(task.router, &dc, upload.SaveBigFilePart{
                    .file_id = task.state.file_id,
                    .file_part = @intCast(task.index),
                    .file_total_parts = @intCast(task.state.parts),
                    .bytes = bytes,
                }, task.lane.response, task.control)
            else
                try callFile(task.router, &dc, upload.SaveFilePart{
                    .file_id = task.state.file_id,
                    .file_part = @intCast(task.index),
                    .bytes = bytes,
                }, task.lane.response, task.control);
            if (body.len != 4 or std.mem.readInt(u32, body[0..4], .little) != 0x997275b5) {
                return error.PartRejected;
            }
            return .{ .dc = dc, .length = length };
        }
    };
}

/// Reads by offset, schedules up to eight bounded multipart RPC lanes, and saves
/// only acknowledged part bits. Existing checkpoints bind the source inode,
/// modification time, full SHA-256, account fingerprint and partition size.
/// A source must not be modified while uploading. This function never sends media.
/// Checkpoints remain after success so later sends can retain random_id/file_id.
pub fn uploadFile(
    router: anytype,
    io: std.Io,
    source: std.Io.File,
    lanes: []Lane,
    options: UploadOptions,
) !Uploaded {
    if (lanes.len == 0 or lanes.len > max_workers or options.dc <= 0 or
        std.mem.allEqual(u8, &options.session, 0)) return error.InvalidOptions;
    for (lanes, 0..) |lane, index| {
        if (lane.part.len < options.part_size or lane.response.len < 256) {
            return error.BufferTooSmall;
        }
        if (overlaps(lane.part, lane.response)) return error.AliasedBuffers;
        for (lanes[0..index]) |prior| {
            if (overlaps(prior.part, lane.part) or overlaps(prior.part, lane.response) or
                overlaps(prior.response, lane.part) or overlaps(prior.response, lane.response))
            {
                return error.AliasedBuffers;
            }
        }
    }
    defer for (lanes) |lane| {
        std.crypto.secureZero(u8, lane.part);
        std.crypto.secureZero(u8, lane.response);
    };
    const stat = try source.stat(io);
    if (stat.kind != .file) return error.InvalidSource;
    const parts = try upload.partCount(stat.size, options.part_size);
    const digest = try hashFile(io, source, stat.size, lanes[0].part, options.control, router);
    var binding: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("zmtproto upload v1", &binding, .{});
    var state: UploadState = if (options.store) |store|
        (try store.load()) orelse .{
            .kind = .upload,
            .session = options.session,
            .binding = binding,
            .digest = digest,
            .inode = fileIdentity(stat),
            .mtime = stat.mtime.nanoseconds,
            .total = stat.size,
            .file_id = try randomId(io),
            .random_id = try randomId(io),
            .dc = options.dc,
            .part_size = options.part_size,
            .parts = parts,
        }
    else
        .{
            .kind = .upload,
            .session = options.session,
            .binding = binding,
            .digest = digest,
            .inode = fileIdentity(stat),
            .mtime = stat.mtime.nanoseconds,
            .total = stat.size,
            .file_id = try randomId(io),
            .random_id = try randomId(io),
            .dc = options.dc,
            .part_size = options.part_size,
            .parts = parts,
        };
    try state.validate();
    const legacy_session = if (options.legacy_session) |legacy|
        same(state.session, legacy)
    else
        false;
    if (state.kind != .upload or (!same(state.session, options.session) and !legacy_session) or
        !same(state.digest, digest) or
        state.inode != fileIdentity(stat) or state.mtime != stat.mtime.nanoseconds or
        state.total != stat.size or state.part_size != options.part_size)
    {
        return error.ResumeMismatch;
    }
    const domain = uploadBinding(router, state.dc, options.session);
    const legacy_domain = legacyUpload(router, &state, binding, legacy_session);
    if (state.done != 0 and (domain == null or
        (!same(state.binding, domain.?) and !legacy_domain)))
    {
        return error.UploadAuthorizationChanged;
    }
    state.session = options.session;
    state.binding = domain orelse binding;
    if (options.store) |store| try store.save(&state);
    options.control.report(&state);

    const Task = PartTask(@TypeOf(router));
    var migrations: usize = 0;
    while (state.done != state.total) {
        try options.control.check(router);
        var indices: [max_workers]u32 = undefined;
        var count: usize = 0;
        for (0..state.parts) |index| {
            if (!state.has(@intCast(index))) {
                indices[count] = @intCast(index);
                count += 1;
                if (count == lanes.len) break;
            }
        }
        var results: [max_workers]anyerror!Task.Result = undefined;
        var futures: [max_workers]std.Io.Future(anyerror!Task.Result) = undefined;
        var active: usize = 0;
        defer for (futures[0..active]) |*future| {
            _ = future.cancel(io) catch {};
        };
        for (indices[0..count], lanes[0..count]) |index, lane| {
            const task: Task = .{
                .router = router,
                .io = io,
                .file = source,
                .state = &state,
                .lane = lane,
                .index = index,
                .control = options.control,
            };
            if (count == 1) {
                // Keep serialized production routers on the calling thread.
                results[0] = Task.run(task);
            } else {
                futures[active] = io.async(Task.run, .{task});
                active += 1;
            }
        }
        // Await every lane before mutating state; tasks borrow an immutable snapshot.
        for (futures[0..active], 0..) |*future, index| results[index] = future.await(io);
        active = 0;
        var failure: ?anyerror = null;
        var migrated_dc: ?i32 = null;
        for (results[0..count], indices[0..count]) |result, index| {
            if (result) |success| {
                if (success.dc != state.dc) {
                    if (migrated_dc != null and migrated_dc.? != success.dc) {
                        failure = error.MigrationLimit;
                    }
                    migrated_dc = success.dc;
                }
                try state.mark(index);
                state.done += success.length;
            } else |err| failure = failure orelse err;
        }
        if (migrated_dc) |dc| {
            migrations += 1;
            if (migrations > 3) return error.MigrationLimit;
            // A file's parts belong to one DC. Resend idempotent parts there.
            state.dc = dc;
            state.done = 0;
            state.completed = @splat(0);
        }
        state.binding = uploadBinding(router, state.dc, options.session) orelse
            return error.UploadAuthorizationChanged;
        if (options.store) |store| try store.save(&state);
        options.control.report(&state);
        if (failure) |err| return err;
    }
    const final_stat = try source.stat(io);
    if (final_stat.size != stat.size or final_stat.inode != stat.inode or
        final_stat.mtime.nanoseconds != stat.mtime.nanoseconds or
        !same(digest, try hashFile(io, source, stat.size, lanes[0].part, options.control, router)))
    {
        return error.SourceChanged;
    }
    var md5 = std.crypto.hash.Md5.init(.{});
    var final_hash = std.crypto.hash.sha2.Sha256.init(.{});
    var offset: u64 = 0;
    while (offset < state.total) {
        try options.control.check(router);
        const bytes = lanes[0].part[0..@intCast(@min(lanes[0].part.len, state.total - offset))];
        if (try source.readPositionalAll(io, bytes, offset) != bytes.len) {
            return error.SourceChanged;
        }
        md5.update(bytes);
        final_hash.update(bytes);
        offset += bytes.len;
    }
    var final_digest: [32]u8 = undefined;
    final_hash.final(&final_digest);
    const after_hash = try source.stat(io);
    if (!same(digest, final_digest) or after_hash.size != stat.size or
        after_hash.mtime.nanoseconds != stat.mtime.nanoseconds) return error.SourceChanged;
    var digest_md5: [16]u8 = undefined;
    md5.final(&digest_md5);
    return .{ .state = state, .md5 = std.fmt.bytesToHex(digest_md5, .lower) };
}

pub const DownloadOptions = struct {
    dc: i32,
    session: [32]u8,
    /// Optional legacy fingerprint, derived from the same verified current key/account.
    legacy_session: ?[32]u8 = null,
    location: api.InputFileLocation,
    /// Exact size from authenticated photo/document metadata; unknown sizes are rejected.
    size: u64,
    chunk_size: u32 = 128 * 1024,
    control: Control,
    store: ?*Store = null,
    expected_sha256: ?[32]u8 = null,
};

pub const DownloadBuffers = struct {
    /// Each buffer must have max_download_chunk + 8192 bytes, and be disjoint.
    bytes: []u8,
    response: []u8,
};

fn targetBinding(
    dir: std.Io.Dir,
    io: std.Io,
    target: []const u8,
    partial: []const u8,
    options: DownloadOptions,
    scratch: []u8,
) ![32]u8 {
    var writer: tl.Writer = .{ .output = scratch };
    // File references expire; immutable IDs, hashes and thumbnail selectors bind
    // the file identity while a freshly fetched reference can authorize resume.
    var identity = options.location;
    switch (identity) {
        inline else => |*value| {
            if (@hasField(@TypeOf(value.*), "file_reference")) value.file_reference = "";
        },
    }
    try identity.encode(&writer);
    const location = try writer.written();
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(location);
    hash.update(target);
    hash.update("\x00");
    hash.update(partial);
    const directory = try dir.stat(io);
    var inode: [16]u8 = undefined;
    std.mem.writeInt(u128, &inode, fileIdentity(directory), .little);
    hash.update(&inode);
    if (options.expected_sha256) |digest| hash.update(&digest);
    var result: [32]u8 = undefined;
    hash.final(&result);
    return result;
}

fn noTarget(dir: std.Io.Dir, io: std.Io, name: []const u8) !void {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    return error.TargetExists;
}

fn hashVector(body: []const u8) !api.UploadGetCdnFileHashes.Result {
    return api.UploadGetCdnFileHashes.Result.decode(body, limits);
}

fn cdnChunk(
    router: anytype,
    origin_dc: *i32,
    redirect: *cdn.Redirect,
    offset: u64,
    total: u64,
    buffers: DownloadBuffers,
    control: Control,
) ![]u8 {
    if (redirect.covering(offset) == null) {
        // Hashes behind the durable prefix are no longer needed.
        redirect.hash_count = 0;
        const body = try callFile(router, origin_dc, api.UploadGetCdnFileHashes{
            .file_token = redirect.fileToken(),
            .offset = @intCast(offset),
        }, buffers.response, control);
        try redirect.merge(try hashVector(body));
    }
    var reuploads: usize = 0;
    while (true) {
        const hash = redirect.covering(offset) orelse return error.MissingHash;
        if (hash.offset > total or hash.limit > total - hash.offset) return error.InvalidHash;
        const request_size = std.math.ceilPowerOfTwo(u32, @max(4096, hash.limit)) catch
            return error.InvalidHash;
        const first_window = hash.offset / max_download_chunk;
        const last_window = (hash.offset + request_size - 1) / max_download_chunk;
        if (first_window != last_window) {
            return error.InvalidHash;
        }
        try control.check(router);
        // Never use callFile here: CDN DCs must not redirect to account DCs.
        clearFileDiagnostics(router);
        const body = router.call(redirect.dc, api.UploadGetCdnFile{
            .file_token = redirect.fileToken(),
            .offset = @intCast(hash.offset),
            .limit = @intCast(request_size),
        }, buffers.response, control.deadline) catch |err| return classifyFileError(router, err);
        if (body.len >= 4 and std.mem.readInt(u32, body[0..4], .little) ==
            zmt.mtproto.rpc.rpc_error_constructor)
        {
            const failure = try zmt.mtproto.rpc.decodeRpcError(body);
            if (failure.code == 400 and std.mem.eql(u8, failure.message, "FILE_TOKEN_INVALID")) {
                return error.CdnTokenInvalid;
            }
            return error.FileRpcError;
        }
        const result = try api.UploadCdnFile.decode(body, limits);
        switch (result) {
            .cdnFile => |file| {
                if (file.bytes.len < hash.limit or file.bytes.len > request_size) {
                    return error.InvalidResponse;
                }
                const plain = buffers.bytes[0..hash.limit];
                @memcpy(plain, file.bytes[0..hash.limit]);
                try cdn.decryptVerified(plain, redirect, hash);
                return plain[@intCast(offset - hash.offset)..];
            },
            .cdnFileReuploadNeeded => |needed| {
                if (needed.request_token.len == 0 or
                    needed.request_token.len > cdn.max_token_bytes or
                    reuploads == 3) return error.ReuploadLimit;
                var token: [cdn.max_token_bytes]u8 = undefined;
                defer std.crypto.secureZero(u8, &token);
                @memcpy(token[0..needed.request_token.len], needed.request_token);
                const hashes = try callFile(router, origin_dc, api.UploadReuploadCdnFile{
                    .file_token = redirect.fileToken(),
                    .request_token = token[0..needed.request_token.len],
                }, buffers.response, control);
                try redirect.merge(try hashVector(hashes));
                reuploads += 1;
            },
        }
    }
}

fn emptyOwned(stat: std.Io.File.Stat, state: *const DownloadState) !void {
    if (stat.kind != .file or fileIdentity(stat) != state.inode or
        stat.size != 0 or stat.nlink != 1) return error.ResumeMismatch;
}

/// The intent records the inode before its no-replace publication. Recovery only
/// accepts that exact empty inode; an absent temporary inode can be recreated.
fn initializePartial(
    io: std.Io,
    dir: std.Io.Dir,
    partial: []const u8,
    state: *DownloadState,
    store: *Store,
) !void {
    if (state.inode != 0) {
        if (dir.statFile(io, partial, .{ .follow_symlinks = false })) |stat| {
            try emptyOwned(stat, state);
            return;
        } else |err| {
            if (err != error.FileNotFound) return err;
        }
        if (state.random_id == 1) {
            const temporary = std.fmt.hex(@as(u64, @bitCast(state.file_id)));
            if (dir.statFile(io, &temporary, .{ .follow_symlinks = false })) |stat| {
                try emptyOwned(stat, state);
                const file = try dir.openFile(io, &temporary, .{
                    .mode = .read_write,
                    .follow_symlinks = false,
                    .lock = .exclusive,
                    .lock_nonblocking = true,
                });
                {
                    defer file.close(io);
                    try emptyOwned(try file.stat(io), state);
                    try file.sync(io);
                }
                try dir.renamePreserve(&temporary, dir, partial, io);
                try states.syncDir(dir, io);
                return;
            } else |err| {
                if (err != error.FileNotFound) return err;
            }
        }
    }
    try noTarget(dir, io, partial);
    var atomic = try dir.createFileAtomic(io, partial, .{});
    defer atomic.deinit(io);
    const temporary = std.fmt.hex(atomic.file_basename_hex);
    const stat = if (atomic.file_exists)
        try dir.statFile(io, &temporary, .{ .follow_symlinks = false })
    else
        try atomic.file.stat(io);
    if (stat.kind != .file or stat.size != 0 or
        stat.nlink != @as(std.Io.File.NLink, if (atomic.file_exists) 1 else 0))
    {
        return error.ResumeMismatch;
    }
    state.inode = fileIdentity(stat);
    state.file_id = @bitCast(atomic.file_basename_hex);
    state.random_id = if (atomic.file_exists) 1 else 0;
    try atomic.file.sync(io);
    try states.syncDir(dir, io);
    try store.save(state);
    try atomic.link(io);
    try states.syncDir(dir, io);
}
/// Publishes a complete synced file with a no-replace atomic rename. Destination
/// must be absent. Names are single basenames in a caller-owned private directory.
/// A locked Store explicitly retains partial on errors and enables validated resume;
/// without a Store partial is removed on failure. The caller owns dir and buffers.
/// CDN transport must be configured separately by Router without account import.
pub fn downloadFile(
    router: anytype,
    io: std.Io,
    dir: std.Io.Dir,
    target: []const u8,
    partial: []const u8,
    buffers: DownloadBuffers,
    options: DownloadOptions,
) !DownloadState {
    try states.basename(target);
    try states.basename(partial);
    if (std.mem.eql(u8, target, partial) or options.dc <= 0 or options.size == 0 or
        options.size > cdn.max_file_bytes or std.mem.allEqual(u8, &options.session, 0) or
        options.chunk_size == 0 or options.chunk_size > max_download_chunk or
        options.chunk_size % 4096 != 0 or max_download_chunk % options.chunk_size != 0)
    {
        return error.InvalidOptions;
    }
    if (buffers.bytes.len < max_download_chunk + 8192 or
        buffers.response.len < max_download_chunk + 8192) return error.BufferTooSmall;
    if (overlaps(buffers.bytes, buffers.response)) return error.AliasedBuffers;
    defer std.crypto.secureZero(u8, buffers.bytes);
    defer std.crypto.secureZero(u8, buffers.response);
    if (options.store) |store| {
        if (std.mem.eql(u8, target, store.name) or std.mem.eql(u8, partial, store.name) or
            std.mem.eql(u8, target, store.lock_name) or std.mem.eql(u8, partial, store.lock_name))
        {
            return error.InvalidPath;
        }
    }
    try options.control.check(router);
    var location_bytes: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &location_bytes);
    var location_writer: tl.Writer = .{ .output = &location_bytes };
    try options.location.encode(&location_writer);
    const owned_location = try api.InputFileLocation.decode(try location_writer.written(), .{
        .max_blob_bytes = location_bytes.len,
    });
    var stable_options = options;
    stable_options.location = owned_location;
    const binding = try targetBinding(dir, io, target, partial, stable_options, buffers.bytes);
    const loaded = if (options.store) |store| try store.load() else null;
    if (loaded) |state| {
        const legacy_session = if (options.legacy_session) |legacy|
            same(state.session, legacy)
        else
            false;
        if ((state.kind != .download and state.kind != .download_creating) or
            (!same(state.session, options.session) and !legacy_session) or
            !same(state.binding, binding) or state.total != options.size or
            state.part_size != options.chunk_size) return error.ResumeMismatch;
    }
    noTarget(dir, io, target) catch |err| {
        if (err != error.TargetExists) return err;
        const complete = loaded orelse return error.TargetExists;
        if (complete.done != complete.total) return error.TargetExists;
        const path_stat = try dir.statFile(io, target, .{ .follow_symlinks = false });
        const published_file = try dir.openFile(io, target, .{});
        defer published_file.close(io);
        const published_stat = try published_file.stat(io);
        if (path_stat.kind != .file or fileIdentity(path_stat) != complete.inode or
            fileIdentity(published_stat) != complete.inode or
            published_stat.size != complete.total or
            !same(
                complete.digest,
                try hashFile(
                    io,
                    published_file,
                    complete.total,
                    buffers.bytes,
                    options.control,
                    router,
                ),
            )) return error.ResumeMismatch;
        if (options.expected_sha256) |digest| {
            if (!same(digest, complete.digest)) return error.HashMismatch;
        }
        try states.syncDir(dir, io);
        if (options.store) |store| try store.remove();
        options.control.report(&complete);
        return complete;
    };
    var initial: DownloadState = loaded orelse .{
        .kind = if (options.store != null) .download_creating else .download,
        .session = options.session,
        .binding = binding,
        .digest = undefined,
        .inode = 0,
        .mtime = 0,
        .total = options.size,
        .dc = options.dc,
        .part_size = options.chunk_size,
    };
    initial.session = options.session;
    if (initial.kind == .download_creating) {
        var empty_hash = std.crypto.hash.sha2.Sha256.init(.{});
        empty_hash.final(&initial.digest);
        try initializePartial(io, dir, partial, &initial, options.store.?);
    }
    if (loaded != null or options.store != null) {
        const path_stat = try dir.statFile(io, partial, .{ .follow_symlinks = false });
        if (path_stat.kind != .file or fileIdentity(path_stat) != initial.inode or
            path_stat.nlink != 1) return error.ResumeMismatch;
    }
    const file = if (loaded != null or options.store != null)
        try dir.openFile(io, partial, .{
            .mode = .read_write,
            .follow_symlinks = false,
            .lock = .exclusive,
            .lock_nonblocking = true,
        })
    else
        try dir.createFile(io, partial, .{
            .read = true,
            .exclusive = true,
            .lock = .exclusive,
            .lock_nonblocking = true,
        });
    var file_open = true;
    defer if (file_open) file.close(io);
    var published = false;
    defer if (!published and options.store == null) {
        if (file_open) {
            file.close(io);
            file_open = false;
        }
        dir.deleteFile(io, partial) catch {};
    };
    const stat = try file.stat(io);
    var state = initial;
    if (loaded == null and options.store == null) state.inode = fileIdentity(stat);
    if (stat.kind != .file or stat.nlink != 1 or
        state.inode != fileIdentity(stat) or stat.size < state.done) return error.ResumeMismatch;
    if (state.kind == .download_creating) {
        try emptyOwned(stat, &state);
        state.kind = .download;
        state.file_id = 0;
        state.random_id = 0;
    }
    var rolling_hash = std.crypto.hash.sha2.Sha256.init(.{});
    if (loaded != null) {
        const digest = try hashFile(io, file, state.done, buffers.bytes, options.control, router);
        if (!same(state.digest, digest)) return error.ResumeMismatch;
        var offset: u64 = 0;
        while (offset < state.done) {
            const bytes = buffers.bytes[0..@intCast(@min(buffers.bytes.len, state.done - offset))];
            if (try file.readPositionalAll(io, bytes, offset) != bytes.len) {
                return error.ResumeMismatch;
            }
            rolling_hash.update(bytes);
            offset += bytes.len;
        }
        // Discard writes made after the last durable checkpoint.
        try file.setLength(io, state.done);
    }
    var initial_hash = rolling_hash;
    initial_hash.final(&state.digest);
    try file.sync(io);
    try states.syncDir(dir, io);
    if (options.store) |store| try store.save(&state);
    options.control.report(&state);
    var redirect: ?cdn.Redirect = null;
    defer if (redirect) |*value| value.clear();
    var redirect_count: usize = 0;
    var cdn_allowed = true;
    while (state.done < state.total) {
        try options.control.check(router);
        const bytes = if (redirect) |*value|
            cdnChunk(
                router,
                &state.dc,
                value,
                state.done,
                state.total,
                buffers,
                options.control,
            ) catch |err| {
                if (err != error.CdnTokenInvalid) return err;
                value.clear();
                std.crypto.secureZero(u8, buffers.bytes);
                std.crypto.secureZero(u8, buffers.response);
                redirect = null;
                cdn_allowed = false;
                continue;
            }
        else master: {
            const request_size: u32 = @intCast(@min(
                options.chunk_size,
                max_download_chunk - state.done % max_download_chunk,
            ));
            const body = try callFile(router, &state.dc, api.UploadGetFile{
                .flags = if (cdn_allowed) 3 else 1,
                .precise = true,
                .cdn_supported = cdn_allowed,
                .location = owned_location,
                .offset = @intCast(state.done),
                .limit = @intCast(request_size),
            }, buffers.response, options.control);
            const result = try api.UploadFile.decode(body, limits);
            switch (result) {
                .file => |value| {
                    const expected: usize = @intCast(@min(request_size, state.total - state.done));
                    if (value.bytes.len != expected) return error.InvalidResponse;
                    @memcpy(buffers.bytes[0..expected], value.bytes);
                    break :master buffers.bytes[0..expected];
                },
                .fileCdnRedirect => {
                    if (!cdn_allowed) return error.InvalidRedirect;
                    if (redirect_count == 3) return error.RedirectLimit;
                    redirect = try cdn.Redirect.init(result);
                    redirect_count += 1;
                    continue;
                },
            }
        };
        try options.control.check(router);
        try file.writePositionalAll(io, bytes, state.done);
        rolling_hash.update(bytes);
        // Sync file data before publishing either durable progress or callbacks.
        try file.sync(io);
        state.done += bytes.len;
        var snapshot = rolling_hash;
        snapshot.final(&state.digest);
        if (options.store) |store| try store.save(&state);
        options.control.report(&state);
    }
    if (options.expected_sha256) |digest| {
        if (!same(digest, state.digest)) return error.HashMismatch;
    }
    try options.control.check(router);
    const final_stat = try file.stat(io);
    const disk_digest = try hashFile(
        io,
        file,
        state.total,
        buffers.bytes,
        options.control,
        router,
    );
    if (!same(state.digest, disk_digest)) return error.HashMismatch;
    const path_stat = try dir.statFile(io, partial, .{ .follow_symlinks = false });
    if (final_stat.size != state.total or fileIdentity(final_stat) != state.inode or
        fileIdentity(path_stat) != state.inode or path_stat.kind != .file)
    {
        return error.ResumeMismatch;
    }
    try file.sync(io);
    file.close(io);
    file_open = false;
    try dir.renamePreserve(partial, dir, target, io);
    published = true;
    try states.syncDir(dir, io);
    if (options.store) |store| try store.remove();
    return state;
}

test {
    _ = @import("file_runtime_test.zig");
    _ = @import("file_recovery_test.zig");
}
