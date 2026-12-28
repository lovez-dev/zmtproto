const std = @import("std");
const zmt = @import("zmtproto");
const mox = @import("mox_io");
const routing = @import("zmtproto_mox").router;
const driver = @import("zmtproto_mox");
const full = zmt.api.full;
const mode = enum { success, file, user, rejection, transport, flood, import_failure, wrong_identity, cancel_open };
const user: full.User = .{ .user = .{ .flags = 1 << 10, .flags2 = 0, .self = true, .id = 77 } };

const Scenario = struct {
    behavior: mode = .success,
    queries: usize = 0,
    exports: usize = 0,
    imports: usize = 0,
    opened: usize = 0,
    closed: usize = 0,
    initialized: usize = 0,
    fail_close: bool = false,
    fail_media: bool = false,
    expired_dc: ?i32 = null,
    part_request: [64]u8 = undefined,
    part_request_len: usize = 0,
    stop: ?*std.atomic.Value(bool) = null,
    last_media_only: bool = false,
    invalidate_borrowed: ?[]u8 = null,
    bad_cdn_config: bool = false,
    config_requests: usize = 0,
    cdn_config_requests: usize = 0,
};
const Fake = struct {
    pub const Driver = struct {
        network: driver.Network = .{},
        scenario: *Scenario,
        io: std.Io = std.testing.io,
        key: ?zmt.auth.handshake.AuthKey,
        role: routing.Role = .control,
        is_temporary: bool = false,
        broken: bool = false,
        notifications_pending: bool = false,
        last_rpc_error: ?i32 = null,
        migration_dc: ?i32 = null,
        retry_after_seconds: ?u32 = null,
        migration: ?zmt.api.dc_migration.Migration = null,
        pub fn now(_: *const @This()) u64 {
            return 10;
        }
        pub fn savedAuthorization(self: *const @This()) ?zmt.auth.saved.Authorization {
            return .{ .key = self.key.?, .clock_offset_ns = 0 };
        }
        pub fn call(self: *@This(), query: anytype, output: []u8, _: u64) ![]const u8 {
            var request: [1024]u8 = undefined;
            var writer: zmt.tl.Writer = .{ .output = &request };
            try query.encode(&writer);
            var reader: zmt.tl.Reader = .{ .input = try writer.written() };
            var id = try reader.readInt(u32);
            if (id == 0xda9b0d0d) {
                try std.testing.expectEqual(@as(i32, 238), try reader.readInt(i32));
                try std.testing.expectEqual(@as(u32, 0xc1cd5ea9), try reader.readInt(u32));
                _ = try reader.readInt(u32);
                try std.testing.expectEqual(@as(i32, 123), try reader.readInt(i32));
                for (0..2) |_| _ = try reader.readString(256);
                try std.testing.expectEqualStrings(zmt.version, try reader.readString(256));
                for (0..3) |_| _ = try reader.readString(256);
                id = try reader.readInt(u32);
                self.scenario.initialized += 1;
            }
            self.last_rpc_error = null;
            self.migration_dc = null;
            self.retry_after_seconds = null;
            self.migration = null;
            writer = .{ .output = output };
            if (id == full.HelpGetConfig.constructor_id) {
                self.scenario.config_requests += 1;
                const options = [_]full.DcOption{
                    .{ .flags = 0, .id = 2, .ip_address = "127.0.0.2", .port = 443 },
                    .{ .flags = 2, .media_only = true, .id = 2, .ip_address = "127.0.0.3", .port = 444 },
                    .{ .flags = 8, .cdn = true, .id = 203, .ip_address = "127.0.0.4", .port = 445 },
                    .{ .flags = 1, .ipv6 = true, .id = 2, .ip_address = "::1", .port = 446 },
                };
                var config = std.mem.zeroes(full.Config);
                config.dc_options = try full.Vector(full.DcOption).fromSlice(&options, .{});
                config.this_dc = 1;
                config.expires = 2000000000;
                config.dc_txt_domain_name = "example.invalid";
                config.me_url_prefix = "https://example.invalid/";
                try config.encode(&writer);
                return writer.written();
            }
            if (id == full.HelpGetCdnConfig.constructor_id) {
                self.scenario.cdn_config_requests += 1;
                if (self.scenario.bad_cdn_config) {
                    try writer.writeInt(u32, 0);
                    return writer.written();
                }
                var pem: [512]u8 = undefined;
                const keys = [_]full.CdnPublicKey{.{
                    .dc_id = 203,
                    .public_key = try testPem(&pem, zmt.auth.production_key.key),
                }};
                try (full.CdnConfig{ .public_keys = try full.Vector(full.CdnPublicKey).fromSlice(&keys, .{}) }).encode(&writer);
                return writer.written();
            }
            if (id == full.AuthExportAuthorization.constructor_id) {
                self.scenario.exports += 1;
                if (self.scenario.invalidate_borrowed) |bytes| @memset(bytes, 0);
                try std.testing.expectEqual(@as(i32, 2), try reader.readInt(i32));
                try (full.AuthExportedAuthorization{ .id = 99, .bytes = "opaque-token" }).encode(&writer);
                return writer.written();
            }
            if (id == full.AuthImportAuthorization.constructor_id) {
                if (self.role == .cdn) return error.AccountImportedToCdn;
                self.scenario.imports += 1;
                try std.testing.expectEqual(@as(i64, 99), try reader.readInt(i64));
                try std.testing.expectEqualStrings("opaque-token", try reader.readBytes(4096));
                if (self.scenario.behavior == .import_failure) {
                    self.last_rpc_error = 403;
                    return error.RpcError;
                }
                const imported_user: full.User = if (self.scenario.behavior == .wrong_identity)
                    .{ .user = .{ .flags = 1 << 10, .flags2 = 0, .self = true, .id = 88 } }
                else
                    user;
                try (full.AuthAuthorization{ .authorization = .{ .flags = 0, .user = imported_user } }).encode(&writer);
                return writer.written();
            }
            if (id == full.UsersGetUsers.constructor_id) {
                const users = [_]full.User{user};
                try (try full.Vector(full.User).fromSlice(&users, .{})).encode(&writer);
                return writer.written();
            }
            if (id == full.UploadSaveFilePart.constructor_id or id == full.UploadSaveBigFilePart.constructor_id) {
                const bytes = reader.input[reader.position - 4 ..];
                if (self.scenario.part_request_len != 0) {
                    try std.testing.expectEqualSlices(u8, self.scenario.part_request[0..self.scenario.part_request_len], bytes);
                } else {
                    @memcpy(self.scenario.part_request[0..bytes.len], bytes);
                    self.scenario.part_request_len = bytes.len;
                }
            }
            self.scenario.queries += 1;
            if (self.scenario.expired_dc == self.key.?.dc) {
                self.last_rpc_error = 401;
                return error.AuthorizationExpired;
            }
            if (self.scenario.fail_media and self.key.?.dc == 2) {
                self.broken = true;
                return error.OperationFailed;
            }
            if (self.key.?.dc == 1) {
                switch (self.scenario.behavior) {
                    .file, .user => {
                        self.migration = .{ .dc = 2, .reason = if (self.scenario.behavior == .file) .file else .user };
                        self.migration_dc = 2;
                        self.last_rpc_error = 303;
                        return error.DcMigration;
                    },
                    .rejection => if (self.scenario.queries == 1) {
                        return error.ServerRejectedRequest;
                    },
                    .transport => {
                        self.broken = true;
                        return error.OperationFailed;
                    },
                    .flood => {
                        self.retry_after_seconds = 30;
                        self.last_rpc_error = 420;
                        return error.FloodWait;
                    },
                    else => {},
                }
            }
            try writer.writeInt(u32, 0x997275b5);
            return writer.written();
        }
    };
    pub const Owned = struct { client: Driver };
    pub fn create(allocator: std.mem.Allocator, source: *Driver, _: ?*const std.atomic.Value(bool)) !*Owned {
        const owned = try allocator.create(Owned);
        owned.* = .{ .client = .{ .scenario = source.scenario, .key = null } };
        return owned;
    }
    pub fn open(owned: *Owned, endpoint: routing.Endpoint, role: routing.Role, keys: ?[]const zmt.crypto.rsa.PublicKey, _: u64) !void {
        owned.client.scenario.opened += 1;
        owned.client.role = role;
        owned.client.scenario.last_media_only = endpoint.media_only;
        owned.client.key = .{ .bytes = @splat(7), .id = 9, .dc = endpoint.dc, .server_salt = 1, .server_time = 1000 };
        if (role == .cdn) try std.testing.expect(keys != null and keys.?.len != 0);
        if (owned.client.scenario.behavior == .cancel_open) {
            owned.client.scenario.stop.?.store(true, .release);
        }
    }
    pub fn destroy(allocator: std.mem.Allocator, owned: *Owned) !void {
        if (owned.client.scenario.fail_close) return error.CloseFailed;
        owned.client.scenario.closed += 1;
        owned.client.key.?.clear();
        allocator.destroy(owned);
    }
};
const Pool = routing.RouterWithBackend(Fake, 2);
fn control(scenario: *Scenario) Fake.Driver {
    return .{ .scenario = scenario, .key = .{ .bytes = @splat(7), .id = 9, .dc = 1, .server_salt = 1, .server_time = 1000 } };
}
fn endpoints(pool: *Pool) void {
    pool.endpoints[0] = .{ .dc = 2, .address = mox.types.Address.loopback(1234) };
    pool.endpoints[1] = .{ .dc = 2, .address = mox.types.Address.loopback(1235), .media_only = true };
    pool.endpoints[2] = .{ .dc = 203, .address = mox.types.Address.loopback(1236), .cdn = true };
    pool.endpoint_count = 3;
}
const Read = struct {
    pub fn encode(_: @This(), writer: *zmt.tl.Writer) !void {
        try writer.writeInt(u32, full.UploadGetFile.constructor_id);
    }
};
const Mutation = struct {
    pub fn encode(_: @This(), writer: *zmt.tl.Writer) !void {
        try writer.writeInt(u32, full.MessagesSendMessage.constructor_id);
    }
};

test "FILE_MIGRATE opens a media endpoint and imports copied account authorization once" {
    var scenario: Scenario = .{ .behavior = .file };
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
    defer pool.close() catch @panic("cleanup failed");
    endpoints(&pool);
    var output: [64]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &.{ 0xb5, 0x75, 0x72, 0x99 }, try pool.call(1, Read{}, &output, 100));
    try std.testing.expectEqual(@as(usize, 1), scenario.exports);
    try std.testing.expectEqual(@as(usize, 1), scenario.imports);
    try std.testing.expectEqual(@as(usize, 1), scenario.initialized);
    try std.testing.expectEqual(@as(u16, 1235), pool.select(2, .media).?.address.port);
    try std.testing.expectEqual(@as(u16, 1234), pool.select(2, .control).?.address.port);
    _ = try pool.call(2, Read{}, &output, 100);
    try std.testing.expectEqual(@as(usize, 1), scenario.imports);
    try std.testing.expectEqual(@as(i32, 1), pool.savedAuthorization().?.key.dc);
}

test "session-bound routes refuse to migrate the control connection behind the owner" {
    var scenario: Scenario = .{ .behavior = .user };
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{
        .api_id = 123,
        .max_connections = 2,
        .session_bound = true,
    });
    defer pool.close() catch @panic("cleanup failed");
    endpoints(&pool);
    var output: [64]u8 = undefined;
    try std.testing.expectError(error.DcMigration, pool.call(1, Read{}, &output, 100));
    try std.testing.expectEqual(.migration, pool.failure.?.kind);
    try std.testing.expectEqual(.user, pool.failure.?.migration.?.reason);
    try std.testing.expect(pool.control == &source);
    try std.testing.expectEqual(@as(usize, 0), scenario.exports);
    try std.testing.expectEqual(@as(usize, 1), scenario.queries);
}

test "USER_MIGRATE changes control only after verified authorization import" {
    var scenario: Scenario = .{ .behavior = .user };
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
    endpoints(&pool);
    var output: [64]u8 = undefined;
    _ = try pool.callControl(full.HelpGetNearestDc{}, &output, 100);
    try std.testing.expectEqual(@as(i32, 2), pool.savedAuthorization().?.key.dc);
    try std.testing.expect(pool.notifications_pending);
    try pool.close();
    try std.testing.expectEqual(@as(usize, 1), scenario.closed);
    try std.testing.expectEqual(@as(i32, 1), source.key.?.dc);
}

test "only known reads retry explicit rejection while mutations transport and flood errors do not resend" {
    var output: [64]u8 = undefined;
    for ([_]mode{ .rejection, .transport, .flood }) |behavior| {
        var scenario: Scenario = .{ .behavior = behavior };
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
        defer pool.close() catch @panic("cleanup failed");
        if (behavior == .rejection) {
            _ = try pool.call(1, Read{}, &output, 100);
            try std.testing.expectEqual(@as(usize, 2), scenario.queries);
        } else {
            try std.testing.expectError(if (behavior == .transport) error.OperationFailed else error.FloodWait, pool.call(1, Read{}, &output, 100));
            if (behavior == .flood) {
                try std.testing.expectEqual(30, pool.failure.?.retry_after_seconds.?);
                try std.testing.expectError(error.RpcTimeout, pool.call(1, Read{}, &output, 10));
            }
            try std.testing.expect(pool.failure == null);
            try std.testing.expectEqual(@as(usize, 1), scenario.queries);
        }
    }
    for ([_]mode{ .rejection, .file, .user }) |behavior| {
        var scenario: Scenario = .{ .behavior = behavior };
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
        defer pool.close() catch @panic("cleanup failed");
        try std.testing.expectError(if (behavior == .rejection) error.ServerRejectedRequest else error.DcMigration, pool.call(1, Mutation{}, &output, 100));
        try std.testing.expectEqual(@as(usize, 1), scenario.queries);
        try std.testing.expectEqual(@as(usize, 0), scenario.opened);
    }
}

test "CDN uses independent key and never imports account auth including DC IDs above five" {
    var scenario: Scenario = .{};
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
    defer pool.close() catch @panic("cleanup failed");
    endpoints(&pool);
    pool.cdn_keys.entries[0] = .{ .dc = 203, .key = zmt.auth.production_key.key };
    pool.cdn_keys.count = 1;
    var output: [64]u8 = undefined;
    _ = try pool.call(203, full.UploadGetCdnFile{ .file_token = "file", .offset = 0, .limit = 4096 }, &output, 100);
    try std.testing.expectEqual(@as(usize, 0), scenario.exports);
    try std.testing.expectEqual(@as(usize, 0), scenario.imports);
    try std.testing.expectEqual(@as(usize, 1), scenario.initialized);
    try std.testing.expect(pool.select(203, .control) == null);
    _ = try pool.call(1, full.UploadGetCdnFileHashes{ .file_token = "token", .offset = 0 }, &output, 100);
    try std.testing.expectEqual(@as(usize, 1), scenario.opened);
    try std.testing.expectEqual(@as(usize, 0), scenario.exports);
}

test "pool capacity cancellation deadlines failed imports and close failures retain safe ownership" {
    var output: [64]u8 = undefined;
    for ([_]mode{ .import_failure, .wrong_identity, .cancel_open }) |behavior| {
        var flag = std.atomic.Value(bool).init(false);
        var scenario: Scenario = .{ .behavior = behavior, .stop = &flag };
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2, .stop = &flag });
        endpoints(&pool);
        try std.testing.expectError(switch (behavior) {
            .import_failure => error.RpcError,
            .wrong_identity => error.UnexpectedAccountIdentity,
            else => error.Canceled,
        }, pool.call(2, Read{}, &output, 100));
        if (behavior == .import_failure) {
            try std.testing.expectEqual(.permission, pool.failure.?.kind);
            try std.testing.expect(source.last_rpc_error == null);
        }
        try std.testing.expectEqual(scenario.opened, scenario.closed);
        try std.testing.expectEqual(@as(i32, 1), pool.control.key.?.dc);
        try pool.close();
    }
    var flag = std.atomic.Value(bool).init(false);
    var scenario: Scenario = .{};
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 1, .stop = &flag });
    endpoints(&pool);
    _ = try pool.call(2, Read{}, &output, 100);
    try std.testing.expectError(error.PoolFull, pool.call(3, Read{}, &output, 100));
    flag.store(true, .release);
    try std.testing.expectError(error.Canceled, pool.call(1, Read{}, &output, 100));
    flag.store(false, .release);
    try std.testing.expectError(error.RpcTimeout, pool.call(1, Read{}, &output, 10));
    scenario.fail_close = true;
    try std.testing.expectError(error.CloseFailed, pool.close());
    scenario.fail_close = false;
    try pool.close();
    try std.testing.expectEqual(@as(usize, 1), scenario.closed);
    try std.testing.expectError(error.RouterClosed, pool.call(1, Read{}, &output, 100));
}

fn testPem(output: []u8, key: zmt.crypto.rsa.PublicKey) ![]const u8 {
    var der: [270]u8 = undefined;
    @memcpy(der[0..9], &[_]u8{ 0x30, 0x82, 1, 0x0a, 2, 0x82, 1, 1, 0 });
    @memcpy(der[9..265], &key.modulus);
    @memcpy(der[265..270], &[_]u8{ 2, 3, 1, 0, 1 });
    var base64: [360]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&base64, &der);
    return std.fmt.bufPrint(output, "-----BEGIN RSA PUBLIC KEY-----\n{s}\n-----END RSA PUBLIC KEY-----\n", .{encoded});
}

test "exact Config and CdnConfig refresh copies endpoint roles and RSA trust atomically" {
    var scenario: Scenario = .{};
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
    defer pool.close() catch @panic("cleanup failed");
    try pool.refresh(100);
    try std.testing.expectEqual(@as(usize, 4), pool.endpoint_count);
    try std.testing.expectEqual(@as(u16, 443), pool.select(2, .control).?.address.port);
    try std.testing.expectEqual(@as(u16, 444), pool.select(2, .media).?.address.port);
    try std.testing.expectEqual(@as(u16, 445), pool.select(203, .cdn).?.address.port);
    source.network.prefer_ipv6 = true;
    try std.testing.expectEqual(@as(u16, 446), pool.select(2, .control).?.address.port);
    try std.testing.expectEqual(@as(u16, 446), pool.select(2, .media).?.address.port);
    try std.testing.expectEqual(@as(u16, 445), pool.select(203, .cdn).?.address.port);
    source.network.prefer_ipv6 = false;
    try std.testing.expectEqual(@as(usize, 1), pool.cdn_keys.count);
    try std.testing.expectEqualDeep(zmt.auth.production_key.key, pool.cdn_keys.entries[0].key);
    scenario.bad_cdn_config = true;
    try std.testing.expectError(error.UnexpectedConstructor, pool.refresh(100));
    try std.testing.expectEqual(@as(usize, 4), pool.endpoint_count);
    try std.testing.expectEqual(@as(u16, 444), pool.select(2, .media).?.address.port);
    try std.testing.expectEqual(@as(usize, 2), scenario.config_requests);
    try std.testing.expectEqual(@as(usize, 2), scenario.cdn_config_requests);
}

test "CDN PEM decoder rejects unsupported malformed and missing DC trust" {
    const dc = zmt.api.dc_migration;
    try std.testing.expectError(error.InvalidPublicKey, dc.parseRsaPem("not a PEM"));
    try std.testing.expectError(error.InvalidPublicKey, dc.parseRsaPem("-----BEGIN RSA PUBLIC KEY-----\nMAA=\n-----END RSA PUBLIC KEY-----"));
    var keys: dc.CdnKeys = .{};
    var output: [1]zmt.crypto.rsa.PublicKey = undefined;
    try std.testing.expectError(error.UntrustedServerKey, keys.forDc(203, &output));
    keys.entries[0] = .{ .dc = 203, .key = zmt.auth.production_key.key };
    keys.count = 1;
    try std.testing.expectError(error.LengthLimit, keys.forDc(203, output[0..0]));
}

test "upload parts follow only explicit FILE_MIGRATE and retain stable file and part IDs" {
    const queries = .{
        full.UploadSaveFilePart{ .file_id = 81, .file_part = 2, .bytes = "abcd" },
        full.UploadSaveBigFilePart{ .file_id = 82, .file_part = 2, .file_total_parts = 4, .bytes = "abcd" },
    };
    inline for (queries) |query| {
        var scenario: Scenario = .{ .behavior = .file };
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
        defer pool.close() catch @panic("cleanup failed");
        endpoints(&pool);
        var output: [64]u8 = undefined;
        _ = try pool.call(1, query, &output, 100);
        try std.testing.expectEqual(@as(usize, 2), scenario.queries);
        try std.testing.expectEqual(@as(?i32, 2), pool.lastFileDc());
        try std.testing.expect(!scenario.last_media_only);
        try std.testing.expectEqual(routing.Role.control, pool.slots[0].?.role);
        try std.testing.expectEqual(@as(usize, 1), scenario.imports);
    }
    for ([_]mode{ .transport, .rejection, .user }) |behavior| {
        var scenario: Scenario = .{ .behavior = behavior };
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
        defer pool.close() catch @panic("cleanup failed");
        var output: [64]u8 = undefined;
        try std.testing.expectError(switch (behavior) {
            .transport => error.OperationFailed,
            .rejection => error.ServerRejectedRequest,
            else => error.DcMigration,
        }, pool.call(1, queries[0], &output, 100));
        try std.testing.expectEqual(@as(usize, 1), scenario.queries);
    }
}

test "expired media authorization is rebuilt only on the next explicit request" {
    const queries = .{
        Read{},
        full.UploadSaveFilePart{ .file_id = 81, .file_part = 2, .bytes = "abcd" },
    };
    inline for (queries) |query| {
        var scenario: Scenario = .{};
        var source = control(&scenario);
        var pool = try Pool.init(std.testing.allocator, &source, .{
            .api_id = 123,
            .max_connections = 1,
            .session_bound = true,
        });
        defer pool.close() catch @panic("cleanup failed");
        endpoints(&pool);
        var output: [64]u8 = undefined;
        _ = try pool.call(2, query, &output, 100);

        scenario.expired_dc = 2;
        try std.testing.expectError(error.AuthorizationExpired, pool.call(2, query, &output, 100));
        try std.testing.expectEqual(.authorization, pool.failure.?.kind);
        try std.testing.expectEqual(401, pool.failure.?.code);
        try std.testing.expectEqual(2, scenario.queries);
        try std.testing.expectEqual(1, scenario.opened);
        try std.testing.expect(pool.control == &source);
        try std.testing.expect(source.last_rpc_error == null and !source.broken);

        _ = try pool.callControl(full.HelpGetNearestDc{}, &output, 100);
        try std.testing.expect(pool.failure == null);
        try std.testing.expectEqual(1, scenario.opened);

        scenario.expired_dc = null;
        _ = try pool.call(2, query, &output, 100);
        try std.testing.expectEqual(4, scenario.queries);
        try std.testing.expectEqual(1, scenario.closed);
        try std.testing.expectEqual(2, scenario.opened);
        try std.testing.expectEqual(2, scenario.exports);
        try std.testing.expectEqual(2, scenario.imports);
    }
}

test "repeated explicit calls after more than capacity transport failures recycle all broken slots" {
    var scenario: Scenario = .{ .fail_media = true };
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 1 });
    endpoints(&pool);
    var output: [64]u8 = undefined;
    for (0..6) |_| {
        try std.testing.expectError(error.OperationFailed, pool.call(2, Read{}, &output, 100));
    }
    try std.testing.expectEqual(@as(usize, 6), scenario.opened);
    try std.testing.expectEqual(@as(usize, 5), scenario.closed);
    try pool.close();
    try std.testing.expectEqual(scenario.opened, scenario.closed);
}

test "production router and specialized client entry points compile" {
    std.testing.refAllDecls(routing.MoxBackend);
    std.testing.refAllDecls(routing.Router);
    std.testing.refAllDecls(driver.Client);
}

test "routing freezes borrowed query fields before control auth calls reuse their backing buffer" {
    var borrowed = [_]u8{ 1, 2, 3, 4 };
    var scenario: Scenario = .{ .invalidate_borrowed = &borrowed };
    var source = control(&scenario);
    var pool = try Pool.init(std.testing.allocator, &source, .{ .api_id = 123, .max_connections = 2 });
    defer pool.close() catch @panic("pool cleanup failed");
    endpoints(&pool);
    var output: [64]u8 = undefined;
    _ = try pool.call(2, full.UploadSaveFilePart{
        .file_id = 10,
        .file_part = 0,
        .bytes = &borrowed,
    }, &output, 1000);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &borrowed);
    const sent = try full.UploadSaveFilePart.decode(scenario.part_request[0..scenario.part_request_len], .{});
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, sent.bytes);
    try std.testing.expectEqual(@as(?i32, 2), pool.lastFileDc());
}
