//! Socket-free instantiation of every file API with the concrete production Router.
const std = @import("std");
const integration = @import("zmtproto_mox");
const files = integration.files;
const Router = integration.Router;

fn upload(
    router: *Router,
    io: std.Io,
    source: std.Io.File,
    lanes: []files.Lane,
    options: files.UploadOptions,
) anyerror!files.Uploaded {
    return files.uploadFile(router, io, source, lanes, options);
}

fn download(
    router: *Router,
    io: std.Io,
    dir: std.Io.Dir,
    buffers: files.DownloadBuffers,
    options: files.DownloadOptions,
) anyerror!files.DownloadState {
    return files.downloadFile(router, io, dir, "target", "partial", buffers, options);
}

fn resolve(
    router: *Router,
    media: files.Media,
    output: []u8,
    options: files.SendOptions,
) anyerror!files.media.ResolvedMedia {
    return files.resolveMedia(router, media, output, options);
}

fn single(
    router: *Router,
    item: files.MediaItem,
    output: []u8,
    options: files.SendOptions,
) anyerror![]const u8 {
    return files.sendMedia(router, item, output, options);
}

fn album(
    router: *Router,
    items: []const files.MediaItem,
    output: []u8,
    options: files.SendOptions,
) anyerror![]const u8 {
    return files.sendAlbum(router, items, output, options);
}

test "production Router file operations instantiate without live transfers" {
    // Keeping the function addresses observable forces the generic implementations
    // through semantic analysis and code generation, without calling them.
    const functions = [_]*const anyopaque{
        @ptrCast(&upload),
        @ptrCast(&download),
        @ptrCast(&resolve),
        @ptrCast(&single),
        @ptrCast(&album),
        @ptrCast(&integration.Session.sendPhoto),
        @ptrCast(&integration.Session.sendDocument),
        @ptrCast(&integration.Session.sendAlbum),
        @ptrCast(&integration.Session.downloadMedia),
    };
    std.mem.doNotOptimizeAway(&functions);
}
