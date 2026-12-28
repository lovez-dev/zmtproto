const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const core_only = b.option(bool, "core-only", "Use the default SDK without Mox") orelse false;
    const sdk = if (core_only)
        b.dependency("zmtproto", .{ .target = target, .optimize = optimize })
    else
        b.dependency("zmtproto", .{
            .target = target,
            .optimize = optimize,
            .@"with-mox" = true,
        });

    const module = b.createModule(.{
        .root_source_file = b.path(if (core_only) "core.zig" else "consumer.zig"),
        .target = target,
        .optimize = optimize,
    });
    module.addImport("zmtproto", sdk.module("zmtproto"));
    if (core_only) {
        module.addAnonymousImport("sdk_manifest", .{ .root_source_file = sdk.path("build.zig.zon") });
    }
    if (!core_only) {
        module.addImport("zmtproto_mox", sdk.module("zmtproto_mox"));
        module.addAnonymousImport("session_index", .{ .root_source_file = sdk.path("API.md") });
    }

    const tests = b.addTest(.{ .root_module = module });
    const run = b.addRunArtifact(tests);
    b.step("test", "Run the offline consumer example").dependOn(&run.step);
}
