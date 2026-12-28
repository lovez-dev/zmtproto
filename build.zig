const std = @import("std");

const Import = std.Build.Module.Import;

/// Shared build context so every test and executable is one line to wire.
const Ctx = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,

    fn module(ctx: Ctx, root: []const u8, imports: []const Import) *std.Build.Module {
        return ctx.b.createModule(.{
            .root_source_file = ctx.b.path(root),
            .target = ctx.target,
            .optimize = ctx.optimize,
            .imports = imports,
        });
    }

    /// Build a test artifact from `root` and hook it to `step`.
    fn addTest(ctx: Ctx, step: *std.Build.Step, root: []const u8, imports: []const Import) void {
        const artifact = ctx.b.addTest(.{ .root_module = ctx.module(root, imports) });
        step.dependOn(&ctx.b.addRunArtifact(artifact).step);
    }

    fn addExe(ctx: Ctx, name: []const u8, root: []const u8, imports: []const Import) *std.Build.Step.Compile {
        return ctx.b.addExecutable(.{ .name = name, .root_module = ctx.module(root, imports) });
    }
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const with_mox = b.option(bool, "with-mox", "Build and run the optional mox_io TCP integration test") orelse false;
    const with_auth_probe = b.option(bool, "with-auth-probe", "Build the opt-in anonymous production auth-key probe") orelse false;
    if (with_auth_probe and !with_mox) @panic("-Dwith-auth-probe=true requires -Dwith-mox=true");

    const ctx: Ctx = .{ .b = b, .target = target, .optimize = optimize };
    const module = b.addModule("zmtproto", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const core: []const Import = &.{.{ .name = "zmtproto", .module = module }};

    const test_step = b.step("test", "Run protocol tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = module })).step);
    ctx.addTest(test_step, "tests/ping_session.zig", core);
    ctx.addTest(test_step, "tests/rpc_session.zig", core);
    ctx.addTest(test_step, "tests/bot_session.zig", core);
    ctx.addTest(test_step, "examples/bot_echo/tests.zig", core);

    // Compile every generated codec in sequential shards to bound compiler memory.
    var previous_schema_test: ?*std.Build.Step = null;
    for (0..4) |index| {
        const options = b.addOptions();
        options.addOption(usize, "shard_index", index);
        options.addOption(usize, "shard_count", 4);
        const schema_module = ctx.module("tests/full_schema.zig", core);
        schema_module.addOptions("full_schema_options", options);
        const artifact = b.addTest(.{ .root_module = schema_module });
        if (previous_schema_test) |previous| artifact.step.dependOn(previous);
        const run = b.addRunArtifact(artifact);
        test_step.dependOn(&run.step);
        previous_schema_test = &run.step;
    }

    // Codegen runs on the host so its output is reproducible across targets.
    const codegen_module = b.createModule(.{
        .root_source_file = b.path("tools/tl_codegen.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const codegen = b.addExecutable(.{ .name = "tl-codegen", .root_module = codegen_module });
    const generate = b.addRunArtifact(codegen);
    generate.setCwd(b.path("."));
    generate.has_side_effects = true;
    generate.addArgs(&.{"src/api/generated.zig"});
    b.step("generate-api", "Regenerate the pinned supported API subset offline").dependOn(&generate.step);

    const check_generated = b.addRunArtifact(codegen);
    check_generated.setCwd(b.path("."));
    check_generated.addFileInput(b.path("schema/api.tl"));
    check_generated.addFileInput(b.path("schema/pfs.tl"));
    check_generated.addFileInput(b.path("src/api/generated.zig"));
    check_generated.addArgs(&.{"--check"});
    b.step("check-generated", "Check generated API source against the pinned schema offline").dependOn(&check_generated.step);

    const run_codegen_tests = b.addRunArtifact(b.addTest(.{ .root_module = codegen_module }));
    run_codegen_tests.setCwd(b.path("."));
    for ([_][]const u8{
        "schema/api.tl",
        "schema/message_updates.tl",
        "schema/update_sync.tl",
        "schema/channel_sync.tl",
        "schema/file_upload.tl",
        "schema/dc_migration.tl",
        "schema/pfs.tl",
        "src/api/generated.zig",
    }) |input| run_codegen_tests.addFileInput(b.path(input));
    b.step("test-codegen", "Run offline schema generator regressions").dependOn(&run_codegen_tests.step);

    // Host-side schema comparison against downloaded upstream candidates; args
    // are the candidate paths, e.g. `zig build check-upstream -- out/upstream/*.tl`.
    const upstream_module = b.createModule(.{
        .root_source_file = b.path("tools/tl_upstream_check.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const run_upstream_check = b.addRunArtifact(b.addExecutable(.{ .name = "tl-upstream-check", .root_module = upstream_module }));
    run_upstream_check.setCwd(b.path("."));
    run_upstream_check.addPassthruArgs();
    b.step("check-upstream", "Compare pinned schema/*.tl with the rolling upstream TL sources").dependOn(&run_upstream_check.step);
    const run_upstream_tests = b.addRunArtifact(b.addTest(.{ .root_module = upstream_module }));
    b.step("test-upstream-check", "Run offline upstream comparison regressions").dependOn(&run_upstream_tests.step);

    if (!with_mox) return;

    const mox = b.lazyDependency("mox", .{ .target = target, .optimize = optimize }) orelse return;
    const mox_io = mox.module("mox_io");
    const mox_module = b.addModule("zmtproto_mox", .{
        .root_source_file = b.path("src/mox.zig"),
        .target = target,
        .optimize = optimize,
    });
    mox_module.addImport("mox_io", mox_io);
    mox_module.addImport("zmtproto", module);
    const mox_imports: []const Import = &.{
        .{ .name = "zmtproto", .module = module },
        .{ .name = "zmtproto_mox", .module = mox_module },
        .{ .name = "mox_io", .module = mox_io },
    };

    const bench = ctx.addExe("bench-runtime", "tools/bench_runtime.zig", mox_imports);
    const bench_step = b.step("bench-runtime", "Measure offline update dispatch and text encoding");
    bench_step.dependOn(&b.addRunArtifact(bench).step);
    const checkpoint_module = ctx.module("examples/bot_echo/store.zig", &.{
        .{ .name = "zmtproto", .module = module },
    });
    const stop_module = ctx.module("examples/bot_echo/stop.zig", &.{});
    const transfer_imports: []const Import = &.{
        .{ .name = "zmtproto", .module = module },
        .{ .name = "zmtproto_mox", .module = mox_module },
        .{ .name = "mox_io", .module = mox_io },
        .{ .name = "bot_checkpoint", .module = checkpoint_module },
        .{ .name = "bot_stop", .module = stop_module },
    };
    const file_transfer = b.addExecutable(.{
        .name = "file-transfer",
        .root_module = ctx.module("tools/file_transfer.zig", transfer_imports),
    });
    b.step("build-file-transfer", "Build the opt-in resumable file transfer tool")
        .dependOn(&b.addInstallArtifact(file_transfer, .{}).step);
    const run_transfer = b.addRunArtifact(file_transfer);
    run_transfer.addPassthruArgs();
    b.step("run-file-transfer", "Run explicitly requested file transfers using saved Bot auth")
        .dependOn(&run_transfer.step);
    const transfer_tests = b.step("test-file-transfer", "Validate transfer tool options offline");
    ctx.addTest(transfer_tests, "tools/file_transfer.zig", transfer_imports);
    test_step.dependOn(transfer_tests);

    const options_tests = b.addTest(.{
        .root_module = ctx.module("examples/bot_echo.zig", mox_imports),
        .filters = &.{"Bot options"},
    });
    const options_step = b.step("test-bot-options", "Validate Bot runtime options offline");
    options_step.dependOn(&b.addRunArtifact(options_tests).step);
    test_step.dependOn(options_step);

    const runtime_tests = b.step("test-runtime", "Run file, routing and key-rotation runtime tests");
    ctx.addTest(runtime_tests, "src/mox.zig", &.{
        .{ .name = "zmtproto", .module = module },
        .{ .name = "mox_io", .module = mox_io },
    });
    ctx.addTest(runtime_tests, "src/client/router_test.zig", mox_imports);
    ctx.addTest(runtime_tests, "src/client/call_test.zig", mox_imports);

    // Use the same native libraries as test-runtime, including libc on POSIX.
    const rounds = b.option(u8, "soak-rounds", "Offline soak rounds (1-100, default 2)") orelse 2;
    const soak = b.addTest(.{
        .root_module = ctx.module("src/client/call_test.zig", mox_imports),
        .filters = &.{"opt-in loopback soak"},
    });
    b.step("check-soak", "Link the offline soak binary without running it").dependOn(&soak.step);
    // A stale test filter or a missing environment variable must not pass a zero-round run.
    const run_soak = b.addRunFile(soak.getEmittedBin());
    run_soak.step.name = b.fmt("run {d} offline soak rounds", .{rounds});
    run_soak.setEnvironmentVariable("ZMTPROTO_SOAK_ROUNDS", b.fmt("{d}", .{rounds}));
    run_soak.expectExitCode(0);
    run_soak.expectStdErrMatch(b.fmt("Loopback soak completed: {d} rounds,", .{rounds}));
    run_soak.has_side_effects = true;
    b.step("test-soak", "Repeat offline RPC and mixed recovery checks").dependOn(&run_soak.step);

    const profile_module = ctx.module("tools/user_profile.zig", mox_imports);
    const follow_imports: []const Import = &.{
        .{ .name = "zmtproto", .module = module },
        .{ .name = "zmtproto_mox", .module = mox_module },
        .{ .name = "mox_io", .module = mox_io },
        .{ .name = "user_profile", .module = profile_module },
    };
    ctx.addTest(runtime_tests, "examples/user_follow.zig", follow_imports);
    test_step.dependOn(runtime_tests);

    ctx.addTest(test_step, "tests/mox_loopback.zig", mox_imports);
    const driver_tests = b.addTest(.{ .root_module = ctx.module("tests/mox_client.zig", mox_imports) });
    const run_driver_tests = b.addRunArtifact(driver_tests);
    test_step.dependOn(&run_driver_tests.step);
    // Keep runtime-local reset and persistence cases separate from the core Bot suite.
    const bot_runtime_tests = b.step("test-bot-runtime", "Validate Bot baseline and commit safety");
    {
        const artifact = b.addTest(.{
            .root_module = ctx.module("examples/bot_echo/runtime.zig", mox_imports),
            .filters = &.{ "commit stops on OS replacement failure", "runtime baseline", "echo-first" },
        });
        bot_runtime_tests.dependOn(&b.addRunArtifact(artifact).step);
        test_step.dependOn(bot_runtime_tests);
    }

    const user_follow = ctx.addExe("user-follow", "examples/user_follow.zig", follow_imports);
    b.step("build-user-follow", "Build the read-only user update example").dependOn(&b.addInstallArtifact(user_follow, .{}).step);

    const bot_echo = ctx.addExe("bot-echo", "examples/bot_echo.zig", mox_imports);
    const process_fixture = ctx.addExe("bot-process-fixture", "examples/bot_echo/process_fixture.zig", mox_imports);
    const process_runner = ctx.addExe(
        "bot-process-lifecycle",
        "examples/bot_echo/process_lifecycle.zig",
        mox_imports,
    );
    const process_build = b.step("build-process-lifecycle", "Compile the offline lifecycle runner and fixture");
    process_build.dependOn(&b.addInstallArtifact(process_fixture, .{}).step);
    process_build.dependOn(&b.addInstallArtifact(process_runner, .{}).step);
    const process_checks = b.addRunArtifact(process_runner);
    process_checks.addArtifactArg(process_fixture);
    process_checks.addArtifactArg(bot_echo);
    process_checks.setCwd(b.path("."));
    process_checks.has_side_effects = true;
    b.step("test-process-lifecycle", "Run bounded offline child-process lifecycle checks").dependOn(&process_checks.step);

    b.step("build-bot-echo", "Build the private text Bot example").dependOn(&b.addInstallArtifact(bot_echo, .{}).step);
    const run_echo = b.addRunArtifact(bot_echo);
    run_echo.addPassthruArgs();
    b.step("run-bot-echo", "Run the private text Bot example; defaults to listen mode").dependOn(&run_echo.step);

    if (!with_auth_probe) return;

    const probe = ctx.addExe("auth-key-probe", "tools/auth_key_probe.zig", mox_imports);
    const offline_probe = b.step("test-auth-probe-offline", "Run socket-free probe tests");
    offline_probe.dependOn(&run_driver_tests.step);
    offline_probe.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = ctx.module("tools/probe_bot_test.zig", core) })).step);
    ctx.addTest(offline_probe, "tools/auth_key_probe.zig", mox_imports);
    ctx.addTest(offline_probe, "tools/media_probe.zig", mox_imports);
    ctx.addTest(offline_probe, "examples/bot_echo/channel_probe.zig", mox_imports);
    const session_probe = ctx.addExe("session-probe", "tools/session_probe.zig", mox_imports);
    if (target.result.os.tag == .windows) {
        session_probe.root_module.linkSystemLibrary("user32", .{});
        session_probe.root_module.addWin32ResourceFile(.{ .file = b.path("tools/login.rc") });
    }
    ctx.addTest(offline_probe, "tools/session_probe.zig", mox_imports);
    b.step("build-session-probe", "Compile the account and opt-in media probe")
        .dependOn(&b.addInstallArtifact(session_probe, .{}).step);
    const run_session = b.addRunArtifact(session_probe);
    run_session.has_side_effects = true;
    run_session.addPassthruArgs();
    b.step("run-session-probe", "Run an explicit account or media check on Telegram")
        .dependOn(&run_session.step);
    test_step.dependOn(offline_probe);
    b.step("build-auth-key-probe", "Compile the opt-in anonymous production auth-key probe").dependOn(&b.addInstallArtifact(probe, .{}).step);
    const run_auth_probe = b.addRunArtifact(probe);
    run_auth_probe.has_side_effects = true;
    run_auth_probe.addPassthruArgs();
    b.step("run-auth-key-probe", "Run the opt-in anonymous production auth-key probe")
        .dependOn(&run_auth_probe.step);
    const run_ping_probe = b.addRunArtifact(probe);
    run_ping_probe.addArg("--ping");
    run_ping_probe.has_side_effects = true;
    run_ping_probe.addPassthruArgs();
    b.step("run-encrypted-ping-probe", "Run an opt-in anonymous handshake and encrypted ping/pong").dependOn(&run_ping_probe.step);
    const run_bot_probe = b.addRunArtifact(probe);
    run_bot_probe.addArg("--bot-self");
    run_bot_probe.has_side_effects = true;
    run_bot_probe.addPassthruArgs();
    b.step("run-bot-self-probe", "Authorize a bot and query its identity on the selected production DC").dependOn(&run_bot_probe.step);

    const media_probe = ctx.addExe("media-probe", "tools/media_probe.zig", mox_imports);
    b.step("build-media-probe", "Compile the opt-in document upload probe").dependOn(&b.addInstallArtifact(media_probe, .{}).step);
    const run_media_probe = b.addRunArtifact(media_probe);
    b.step("run-media-probe", "Upload one document and send it to the authorized user").dependOn(&run_media_probe.step);

    const channel_probe = ctx.addExe("channel-probe", "examples/bot_echo/channel_probe.zig", mox_imports);
    b.step("build-channel-probe", "Compile the opt-in channel update probe").dependOn(&b.addInstallArtifact(channel_probe, .{}).step);
    const run_channel_probe = b.addRunArtifact(channel_probe);
    b.step("run-channel-probe", "Observe live channel updates without mutating state").dependOn(&run_channel_probe.step);
}
