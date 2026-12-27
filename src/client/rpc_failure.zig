//! Owned RPC diagnostics for application code. Never retain the server's message.
const std = @import("std");
const zmt = @import("zmtproto");
const RpcError = zmt.mtproto.rpc.RpcError;
const Migration = zmt.api.dc_migration.Migration;

pub const RpcFailure = struct {
    code: i32,
    kind: Kind,
    retry_after_seconds: ?u32,
    migration: ?Migration,

    pub const Kind = enum {
        migration,
        rate_limit,
        authorization,
        permission,
        invalid_request,
        not_found,
        server,
        unknown,
    };

    /// A category alone does not authorize a retry or a change of DC.
    pub fn classify(failure: RpcError) RpcFailure {
        return fromFields(failure.code, retryAfter(failure), redirect(failure));
    }

    /// Use the details validated against the full message, even when a legacy
    /// client diagnostic only retains a truncated prefix.
    pub fn fromFields(code: i32, seconds: ?u32, migration: ?Migration) RpcFailure {
        return .{
            .code = code,
            .kind = switch (code) {
                303 => if (migration != null) .migration else .unknown,
                400 => .invalid_request,
                401 => .authorization,
                403 => .permission,
                404 => .not_found,
                420 => .rate_limit,
                -503, 500...599 => .server,
                else => .unknown,
            },
            .retry_after_seconds = seconds,
            .migration = migration,
        };
    }
};

fn redirect(failure: RpcError) ?Migration {
    const migration = zmt.api.dc_migration.classify(failure) orelse return null;
    // parseInt also accepts signs and underscores. Require a decimal DC suffix.
    const marker = "_MIGRATE_";
    const offset = std.mem.indexOf(u8, failure.message, marker) orelse return null;
    for (failure.message[offset + marker.len ..]) |byte| {
        if (!std.ascii.isDigit(byte)) return null;
    }
    return migration;
}

fn retryAfter(failure: RpcError) ?u32 {
    if (failure.code != 420) return null;
    for ([_][]const u8{ "FLOOD_WAIT_", "FLOOD_PREMIUM_WAIT_" }) |prefix| {
        if (!std.mem.startsWith(u8, failure.message, prefix)) continue;
        const digits = failure.message[prefix.len..];
        for (digits) |byte| if (!std.ascii.isDigit(byte)) return null;
        const seconds = std.fmt.parseInt(u32, digits, 10) catch return null;
        if (seconds != 0 and seconds <= std.time.s_per_day) return seconds;
    }
    return null;
}

test "RPC failure classifies common codes without retaining server text" {
    const cases = [_]struct { code: i32, kind: RpcFailure.Kind }{
        .{ .code = 400, .kind = .invalid_request },
        .{ .code = 401, .kind = .authorization },
        .{ .code = 403, .kind = .permission },
        .{ .code = 404, .kind = .not_found },
        .{ .code = 500, .kind = .server },
        .{ .code = -503, .kind = .server },
        .{ .code = 99, .kind = .unknown },
    };
    for (cases) |case| {
        const details = RpcFailure.classify(.{ .code = case.code, .message = "FLOOD_WAIT_10" });
        try std.testing.expectEqual(case.code, details.code);
        try std.testing.expectEqual(case.kind, details.kind);
        try std.testing.expect(details.retry_after_seconds == null);
        try std.testing.expect(details.migration == null);
    }
}

test "RPC failure only exposes a bounded decimal flood wait on rate limits" {
    const waits = [_][]const u8{ "FLOOD_WAIT_1", "FLOOD_PREMIUM_WAIT_86400" };
    for (waits, [_]u32{ 1, 86400 }) |name, n| {
        const details = RpcFailure.classify(.{ .code = 420, .message = name });
        try std.testing.expectEqual(.rate_limit, details.kind);
        try std.testing.expectEqual(n, details.retry_after_seconds.?);
        try std.testing.expect(details.migration == null);
    }

    const invalid = [_][]const u8{
        "FLOOD_WAIT_",
        "FLOOD_WAIT_0",
        "FLOOD_WAIT_+1",
        "FLOOD_WAIT_1_0",
        "FLOOD_WAIT_42s",
        "FLOOD_WAIT_86401",
        "FLOOD_WAIT_4294967296",
        "FLOOD_PREMIUM_WAIT_-2",
        "USER_MIGRATE_1",
    };
    for (invalid) |name| {
        const details = RpcFailure.classify(.{ .code = 420, .message = name });
        try std.testing.expectEqual(.rate_limit, details.kind);
        try std.testing.expect(details.retry_after_seconds == null);
        try std.testing.expect(details.migration == null);
    }
}

test "RPC failure validates a migration target and keeps the exact redirect scope" {
    const cases = [_]struct { name: []const u8, reason: zmt.api.dc_migration.Redirect }{
        .{ .name = "PHONE_MIGRATE_3", .reason = .login },
        .{ .name = "NETWORK_MIGRATE_3", .reason = .login },
        .{ .name = "USER_MIGRATE_3", .reason = .user },
        .{ .name = "FILE_MIGRATE_3", .reason = .file },
    };
    for (cases) |case| {
        const details = RpcFailure.classify(.{ .code = 303, .message = case.name });
        try std.testing.expectEqual(.migration, details.kind);
        try std.testing.expectEqual(case.reason, details.migration.?.reason);
        try std.testing.expectEqual(3, details.migration.?.dc);
        try std.testing.expect(details.retry_after_seconds == null);
    }

    const invalid = [_][]const u8{
        "USER_MIGRATE_0",
        "NETWORK_MIGRATE_+3",
        "PHONE_MIGRATE_6",
        "FILE_MIGRATE_0_3",
        "MIGRATE_2",
    };
    for (invalid) |name| {
        const details = RpcFailure.classify(.{ .code = 303, .message = name });
        try std.testing.expectEqual(.unknown, details.kind);
        try std.testing.expect(details.migration == null);
    }
}
