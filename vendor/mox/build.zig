const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const io = b.addModule("mox_io", .{
        .root_source_file = b.path("src/mox_io.zig"),
        .target = target,
        .optimize = optimize,
    });
    switch (target.result.os.tag) {
        .windows => {
            io.linkSystemLibrary("kernel32", .{});
            io.linkSystemLibrary("ws2_32", .{});
            io.linkSystemLibrary("ntdll", .{});
        },
        .linux, .macos, .freebsd => {
            io.link_libc = true;
            io.linkSystemLibrary("pthread", .{});
        },
        else => {},
    }
    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/network.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "mox_io", .module = io }},
        }),
    });
    const check = b.step("check", "Compile native backend lifecycle tests");
    check.dependOn(&tests.step);
    b.step("test", "Run native backend lifecycle tests").dependOn(&b.addRunArtifact(tests).step);
    b.default_step = check;
}
