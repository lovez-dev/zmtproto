//! Filesystem-only fixtures shared by checkpoint and caller tests.

const std = @import("std");
const builtin = @import("builtin");

pub fn blockReplacement(io: std.Io, dir: std.Io.Dir) !void {
    // Keep the old checkpoint separately: a file cannot replace this directory.
    try dir.rename("checkpoint.bin", dir, "checkpoint.saved", io);
    try dir.createDir(io, "checkpoint.bin", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "checkpoint.bin/blocker", .data = "replacement must fail" });
}

pub fn restoreCheckpoint(io: std.Io, dir: std.Io.Dir) !void {
    try dir.deleteFile(io, "checkpoint.bin/blocker");
    try dir.deleteDir(io, "checkpoint.bin");
    try dir.rename("checkpoint.saved", dir, "checkpoint.bin", io);
}

pub fn expectReplacementError(err: anyerror) !void {
    // Windows filesystems differ in the status returned for a directory target.
    if (builtin.os.tag == .windows) {
        try std.testing.expect(err == error.AccessDenied or err == error.IsDir or err == error.PathAlreadyExists);
    } else {
        try std.testing.expectEqual(error.IsDir, err);
    }
    std.debug.print("(OS replacement error: {s}) ", .{@errorName(err)});
}

pub fn expectOnlyFiles(io: std.Io, dir: std.Io.Dir, expected: []const []const u8) !void {
    var iterable = try dir.openDir(io, ".", .{ .iterate = true });
    defer iterable.close(io);
    var iterator = iterable.iterate();
    var count: usize = 0;
    while (try iterator.next(io)) |entry| {
        var found = false;
        for (expected) |name| {
            if (std.mem.eql(u8, entry.name, name)) found = true;
        }
        try std.testing.expect(found);
        count += 1;
    }
    try std.testing.expectEqual(expected.len, count);
}
