const std = @import("std");

comptime {
    if (!std.mem.eql(u8, @import("builtin").zig_version_string, "0.14.1")) {
        @compileError("zmtproto requires Zig 0.14.1");
    }
}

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
    const session_tests_module = b.createModule(.{
        .root_source_file = b.path("tests/ping_session.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zmtproto", .module = module }},
    });
    const session_tests = b.addTest(.{ .root_module = session_tests_module });
    const run_session_tests = b.addRunArtifact(session_tests);
    test_step.dependOn(&run_session_tests.step);
    const rpc_tests_module = b.createModule(.{
        .root_source_file = b.path("tests/rpc_session.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zmtproto", .module = module }},
    });
    const rpc_tests = b.addTest(.{ .root_module = rpc_tests_module });
    const run_rpc_tests = b.addRunArtifact(rpc_tests);
    test_step.dependOn(&run_rpc_tests.step);
    const bot_flow = b.createModule(.{
        .root_source_file = b.path("tools/probe_bot.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zmtproto", .module = module }},
    });
    const bot_session_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/bot_session.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zmtproto", .module = module },
            .{ .name = "bot_probe_flow", .module = bot_flow },
        },
    }) });
    const run_bot_session_tests = b.addRunArtifact(bot_session_tests);
    test_step.dependOn(&run_bot_session_tests.step);

    const codegen_module = b.createModule(.{
        .root_source_file = b.path("tools/tl_codegen.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const codegen = b.addExecutable(.{ .name = "tl-codegen", .root_module = codegen_module });
    const generate = b.addRunArtifact(codegen);
    generate.setCwd(b.path("."));
    generate.has_side_effects = true;
    generate.addArgs(&.{ "schema/selected_api.tl", "src/api/generated.zig" });
    b.step("generate-api", "Regenerate the pinned supported API subset offline").dependOn(&generate.step);
    const check_generated = b.addRunArtifact(codegen);
    check_generated.setCwd(b.path("."));
    check_generated.addFileInput(b.path("schema/selected_api.tl"));
    check_generated.addFileInput(b.path("src/api/generated.zig"));
    check_generated.addArgs(&.{ "schema/selected_api.tl", "--check" });
    b.step("check-generated", "Check generated API source against the pinned schema offline").dependOn(&check_generated.step);
    const codegen_tests = b.addTest(.{ .root_module = codegen_module });
    const run_codegen_tests = b.addRunArtifact(codegen_tests);
    run_codegen_tests.setCwd(b.path("."));
    run_codegen_tests.addFileInput(b.path("schema/selected_api.tl"));
    run_codegen_tests.addFileInput(b.path("schema/message_updates.tl"));
    run_codegen_tests.addFileInput(b.path("schema/update_sync.tl"));
    run_codegen_tests.addFileInput(b.path("src/api/generated.zig"));
    b.step("test-codegen", "Run offline schema generator regressions").dependOn(&run_codegen_tests.step);

    const echo_flow_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("examples/bot_echo/flow.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zmtproto", .module = module }},
    }) });
    test_step.dependOn(&b.addRunArtifact(echo_flow_tests).step);
    const recovery_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("examples/bot_echo/tests.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zmtproto", .module = module }},
    }) });
    test_step.dependOn(&b.addRunArtifact(recovery_tests).step);

    if (with_mox) {
        const mox = b.lazyDependency("mox", .{ .target = target, .optimize = optimize }) orelse return;
        const mox_io = mox.module("mox_io");
        const mox_module = b.addModule("zmtproto_mox", .{
            .root_source_file = b.path("src/mox.zig"),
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
        const driver_tests = b.addTest(.{ .root_module = b.createModule(.{
            .root_source_file = b.path("tests/mox_client.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zmtproto", .module = module },
                .{ .name = "zmtproto_mox", .module = mox_module },
                .{ .name = "mox_io", .module = mox_io },
            },
        }) });
        const run_driver_tests = b.addRunArtifact(driver_tests);
        test_step.dependOn(&run_driver_tests.step);
        const runtime_tests = b.addTest(.{ .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bot_echo/runtime.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zmtproto", .module = module },
                .{ .name = "zmtproto_mox", .module = mox_module },
                .{ .name = "mox_io", .module = mox_io },
            },
        }) });
        test_step.dependOn(&b.addRunArtifact(runtime_tests).step);

        const bot_echo = b.addExecutable(.{ .name = "bot-echo", .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bot_echo.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zmtproto", .module = module },
                .{ .name = "zmtproto_mox", .module = mox_module },
                .{ .name = "mox_io", .module = mox_io },
            },
        }) });
        const process_fixture = b.addExecutable(.{ .name = "bot-process-fixture", .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bot_echo/process_fixture.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zmtproto", .module = module },
                .{ .name = "zmtproto_mox", .module = mox_module },
                .{ .name = "mox_io", .module = mox_io },
            },
        }) });
        const process_checks = b.addSystemCommand(&.{if (b.graph.host.result.os.tag == .windows) "python" else "python3"});
        process_checks.addFileArg(b.path("scripts/test-process-lifecycle.py"));
        process_checks.addArtifactArg(process_fixture);
        process_checks.addArtifactArg(bot_echo);
        process_checks.setCwd(b.path("."));
        process_checks.has_side_effects = true;
        b.step("test-process-lifecycle", "Run bounded offline child-process lifecycle checks (Python 3 required)").dependOn(&process_checks.step);

        b.step("build-bot-echo", "Build the private text Bot example").dependOn(&b.addInstallArtifact(bot_echo, .{}).step);
        const run_echo = b.addRunArtifact(bot_echo);
        if (b.args) |args| run_echo.addArgs(args);
        b.step("run-bot-echo", "Run the private text Bot example; defaults to listen mode").dependOn(&run_echo.step);

        if (with_auth_probe) {
            const probe_module = b.createModule(.{
                .root_source_file = b.path("tools/auth_key_probe.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "mox_io", .module = mox_io },
                    .{ .name = "zmtproto", .module = module },
                    .{ .name = "zmtproto_mox", .module = mox_module },
                },
            });
            const probe = b.addExecutable(.{ .name = "auth-key-probe", .root_module = probe_module });
            const offline_probe_step = b.step("test-auth-probe-offline", "Run socket-free probe tests");
            offline_probe_step.dependOn(&run_driver_tests.step);
            const bot_tests = b.addTest(.{ .root_module = b.createModule(.{
                .root_source_file = b.path("tools/probe_bot_test.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "zmtproto", .module = module }},
            }) });
            const run_bot_tests = b.addRunArtifact(bot_tests);
            offline_probe_step.dependOn(&run_bot_tests.step);
            const probe_install = b.addInstallArtifact(probe, .{});
            b.step("build-auth-key-probe", "Compile the opt-in anonymous production auth-key probe").dependOn(&probe_install.step);
            const run_probe = b.addRunArtifact(probe);
            b.step("run-auth-key-probe", "Run the opt-in anonymous production auth-key probe").dependOn(&run_probe.step);
            const run_ping_probe = b.addRunArtifact(probe);
            run_ping_probe.addArg("--ping");
            b.step("run-encrypted-ping-probe", "Run an opt-in anonymous handshake and encrypted ping/pong").dependOn(&run_ping_probe.step);
            const run_bot_probe = b.addRunArtifact(probe);
            run_bot_probe.addArg("--bot-self");
            b.step("run-bot-self-probe", "Authorize a bot and query its identity on the selected production DC").dependOn(&run_bot_probe.step);
        }
    } else if (with_auth_probe) {
        @panic("-Dwith-auth-probe=true requires -Dwith-mox=true");
    }
}
