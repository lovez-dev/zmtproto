const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const with_mox = b.option(bool, "with-mox", "Build and run the optional mox_io TCP integration test") orelse false;
    const with_auth_probe = b.option(bool, "with-auth-probe", "Build the opt-in anonymous production auth-key probe") orelse false;

    const module = b.addModule("zmtproto", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tests = b.addTest(.{ .root_module = module });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run protocol tests");
    test_step.dependOn(&run_tests.step);

    if (with_mox) {
        const mox = b.dependency("mox", .{ .target = target, .optimize = optimize });
        const mox_io = mox.module("mox_io");
        const mox_module = b.addModule("zmtproto_mox", .{
            .root_source_file = b.path("src/transport/mox_tcp.zig"),
            .target = target,
            .optimize = optimize,
        });
        mox_module.addImport("mox_io", mox_io);
        mox_module.addImport("zmtproto", module);

        const io_tests = b.createModule(.{
            .root_source_file = b.path("tests/mox_loopback.zig"),
            .target = target,
            .optimize = optimize,
        });
        io_tests.addImport("mox_io", mox_io);
        io_tests.addImport("zmtproto", module);
        io_tests.addImport("zmtproto_mox", mox_module);
        switch (target.result.os.tag) {
            .windows => {
                mox_io.linkSystemLibrary("kernel32", .{});
                mox_io.linkSystemLibrary("ws2_32", .{});
                mox_io.linkSystemLibrary("ntdll", .{});
            },
            .linux, .macos, .freebsd => {
                mox_io.link_libc = true;
                mox_io.linkSystemLibrary("pthread", .{});
            },
            else => {},
        }
        const io_test_artifact = b.addTest(.{ .root_module = io_tests });
        const run_io_tests = b.addRunArtifact(io_test_artifact);
        test_step.dependOn(&run_io_tests.step);

        if (with_auth_probe) {
            const probe_module = b.createModule(.{
                .root_source_file = b.path("tools/auth_key_probe.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "mox_io", .module = mox_io },
                    .{ .name = "zmtproto", .module = module },
                },
            });
            const probe = b.addExecutable(.{ .name = "auth-key-probe", .root_module = probe_module });
            const lifecycle_module = b.createModule(.{
                .root_source_file = b.path("tools/probe_lifecycle.zig"),
                .target = target,
                .optimize = optimize,
            });
            const lifecycle_tests = b.addTest(.{ .root_module = lifecycle_module });
            const run_lifecycle_tests = b.addRunArtifact(lifecycle_tests);
            b.step("test-auth-probe-offline", "Run socket-free auth probe lifecycle tests").dependOn(&run_lifecycle_tests.step);
            const probe_install = b.addInstallArtifact(probe, .{});
            b.step("build-auth-key-probe", "Compile the opt-in anonymous production auth-key probe").dependOn(&probe_install.step);
            const run_probe = b.addRunArtifact(probe);
            b.step("run-auth-key-probe", "Run the opt-in anonymous production auth-key probe").dependOn(&run_probe.step);
        }
    } else if (with_auth_probe) {
        @panic("-Dwith-auth-probe=true requires -Dwith-mox=true");
    }
}
