//! Serialized, bounded multi-DC routing. The caller retains the borrowed control
//! client and closes it after Router.close. Every pooled connection has its own
//! completion loop, so a synchronous call never consumes another client's I/O.
const std = @import("std");
const mox = @import("mox_io");
const zmt = @import("zmtproto");
const driver = @import("mox.zig");
const migration = zmt.api.dc_migration;
const full = zmt.api.full;
pub const Role = driver.Client.Role;
pub const Router = RouterWithBackend(MoxBackend, 8);

pub const Options = struct {
    api_id: i32,
    max_connections: usize = 4,
    max_redirects: u8 = 3,
    /// At most this many explicit server rejections of known read-only queries.
    /// Transport errors, unknown methods and mutations are never retried.
    max_rejections: u8 = 1,
    stop: ?*const std.atomic.Value(bool) = null,
    control_initialized: bool = true,
    account_id: ?i64 = null,
    /// A Session owns the control connection. File redirects can use pooled
    /// connections, but user migration must never switch just the media path.
    session_bound: bool = false,
};

pub const Endpoint = struct {
    dc: i32,
    address: mox.types.Address,
    media_only: bool = false,
    cdn: bool = false,
};

const Empty = struct {
    pub fn encode(_: @This(), _: *zmt.tl.Writer) zmt.tl.Error!void {}
};
fn Wrapped(comptime Query: type) type {
    return struct {
        query: Query,
        api_id: i32,
        pub fn encode(self: @This(), writer: *zmt.tl.Writer) !void {
            try (zmt.api.connection.Init{
                .api_id = self.api_id,
                .device_model = "zmtproto",
                .system_version = @tagName(@import("builtin").os.tag),
                .app_version = "0.1.0",
            }).encode(writer, Empty{});
            try self.query.encode(writer);
        }
    };
}

pub fn isIdempotent(id: u32) bool {
    return switch (id) {
        full.HelpGetConfig.constructor_id,
        full.HelpGetCdnConfig.constructor_id,
        full.HelpGetNearestDc.constructor_id,
        full.UsersGetUsers.constructor_id,
        full.UploadGetFile.constructor_id,
        full.UploadGetWebFile.constructor_id,
        full.UploadGetCdnFile.constructor_id,
        full.UploadGetCdnFileHashes.constructor_id,
        full.UploadGetFileHashes.constructor_id,
        => true,
        else => false,
    };
}

fn isFilePart(id: u32) bool {
    return id == full.UploadSaveFilePart.constructor_id or id == full.UploadSaveBigFilePart.constructor_id;
}

fn isOriginFileMethod(id: u32) bool {
    return isFilePart(id) or id == full.UploadGetFile.constructor_id or
        id == full.UploadGetFileHashes.constructor_id or id == full.UploadGetCdnFileHashes.constructor_id or
        id == full.UploadReuploadCdnFile.constructor_id;
}

const PreparedQuery = struct {
    storage: []u8,
    length: usize,
    id: u32,

    pub fn encode(self: PreparedQuery, writer: *zmt.tl.Writer) zmt.tl.Error!void {
        if (writer.position > writer.output.len or self.length > writer.output.len - writer.position) return error.NoSpace;
        @memcpy(writer.output[writer.position..][0..self.length], self.storage[0..self.length]);
        writer.position += self.length;
    }

    fn clear(self: PreparedQuery, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.storage);
        allocator.free(self.storage);
    }
};

fn prepare(allocator: std.mem.Allocator, query: anytype) !PreparedQuery {
    // Freeze wire bytes before config/auth calls reuse any caller-borrowed fields.
    // Retry authority and every send use the same bytes, even for custom encoders.
    const storage = try allocator.alloc(u8, driver.file_frame_bytes);
    errdefer {
        std.crypto.secureZero(u8, storage);
        allocator.free(storage);
    }
    var writer: zmt.tl.Writer = .{ .output = storage };
    try query.encode(&writer);
    _ = try writer.written();
    if (writer.position < 4) return error.InvalidLength;
    return .{ .storage = storage, .length = writer.position, .id = std.mem.readInt(u32, storage[0..4], .little) };
}

/// Backend exposes Driver, Owned{client: Driver}, create, open and destroy.
/// It is a socket boundary for deterministic fault/cancellation tests. Production
/// uses MoxBackend; the policy, transfer and retry paths are shared unchanged.
pub fn RouterWithBackend(comptime Backend: type, comptime capacity: usize) type {
    return struct {
        const Self = @This();
        const Client = Backend.Driver;
        const Slot = struct {
            owned: *Backend.Owned,
            dc: i32,
            role: Role,
            ready: bool = false,
            initialized: bool = false,
        };
        allocator: std.mem.Allocator,
        control: *Client,
        borrowed_control: *Client,
        options: Options,
        control_initialized: bool,
        slots: [capacity]?Slot = @splat(null),
        endpoints: [64]Endpoint = undefined,
        endpoint_count: usize = 0,
        cdn_keys: migration.CdnKeys = .{},
        config_expires: i32 = 0,
        closed: bool = false,
        notifications_pending: bool = false,
        last_rpc_error: ?i32 = null,
        migration_dc: ?i32 = null,
        file_migration_dc: ?i32 = null,
        last_file_dc: ?i32 = null,
        retry_after_seconds: ?u32 = null,
        /// Last backend rejection, including errors from a pooled media DC.
        failure: ?driver.RpcFailure = null,
        account_id: ?i64,

        /// Initialize at any address, then keep this router stable while in use.
        /// control is borrowed, already connected and permanently authorized.
        /// Saved keys remain owned by Client; savedAuthorization returns a copy
        /// that the caller must protect and clear. No credentials are persisted.
        pub fn init(allocator: std.mem.Allocator, control: *Client, options: Options) !Self {
            if (options.api_id <= 0 or options.max_connections == 0 or
                options.max_connections > capacity or options.max_redirects > 8 or
                options.max_rejections > 2) return error.InvalidOptions;
            if (control.key == null or control.is_temporary or control.role != .control) {
                return error.PermanentAuthorizationRequired;
            }
            return .{
                .allocator = allocator,
                .control = control,
                .borrowed_control = control,
                .options = options,
                .control_initialized = options.control_initialized,
                .account_id = options.account_id,
            };
        }

        pub fn now(self: *const Self) u64 {
            return self.borrowed_control.now();
        }

        pub fn fileMigration(self: *const Self) ?i32 {
            return self.file_migration_dc;
        }

        pub fn lastFileDc(self: *const Self) ?i32 {
            return self.last_file_dc;
        }

        pub fn savedAuthorization(self: *const Self) ?zmt.auth.saved.Authorization {
            if (self.closed) return null;
            return self.control.savedAuthorization();
        }

        fn check(self: *const Self, deadline: u64) !void {
            if (self.closed) return error.RouterClosed;
            if (self.options.stop) |flag| {
                if (flag.load(.acquire)) return error.Canceled;
            }
            if (self.now() >= deadline) return error.RpcTimeout;
        }

        fn capture(self: *Self, client: *Client) void {
            self.notifications_pending = self.notifications_pending or client.notifications_pending;
            self.last_rpc_error = client.last_rpc_error;
            self.migration_dc = client.migration_dc;
            self.file_migration_dc = if (client.migration) |redirect|
                (if (redirect.reason == .file) redirect.dc else null)
            else
                null;
            self.retry_after_seconds = client.retry_after_seconds;
            self.failure = if (client.last_rpc_error) |code|
                driver.RpcFailure.fromFields(code, client.retry_after_seconds, client.migration)
            else
                null;
        }

        fn invoke(self: *Self, client: *Client, initialized: *bool, query: anytype, output: []u8, deadline: u64) ![]const u8 {
            try self.check(deadline);
            const previous_stop = if (@hasField(Client, "call_stop")) client.call_stop else null;
            if (@hasField(Client, "call_stop")) client.call_stop = self.options.stop;
            defer if (@hasField(Client, "call_stop")) {
                client.call_stop = previous_stop;
            };
            defer self.capture(client);
            if (!initialized.*) {
                const result = try client.call(Wrapped(@TypeOf(query)){
                    .query = query,
                    .api_id = self.options.api_id,
                }, output, deadline);
                initialized.* = true;
                return result;
            }
            if (@TypeOf(query) == PreparedQuery and @hasDecl(Client, "callUpdateBody")) {
                const media_send = query.id == full.MessagesSendMedia.constructor_id or
                    query.id == full.MessagesSendMultiMedia.constructor_id;
                if (self.options.session_bound and media_send) {
                    if (client != self.borrowed_control) return error.MigrationNotPermitted;
                    return client.callUpdateBody(query, output, deadline);
                }
            }
            return client.call(query, output, deadline);
        }

        /// Refresh exact layer-238 Config and CDN key objects atomically. Endpoint
        /// values and RSA keys are copied before the next control receive.
        pub fn refresh(self: *Self, deadline: u64) !void {
            self.failure = null;
            var storage: [64 * 1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &storage);
            const config = try full.Config.decode(try self.invoke(self.control, &self.control_initialized, full.HelpGetConfig{}, &storage, deadline), .{});
            var next: [64]Endpoint = undefined;
            var count: usize = 0;
            var iterator = config.dc_options.iterator();
            while (try iterator.next()) |option| {
                if (option.id <= 0 or option.port <= 0 or option.port > 65535) return error.InvalidDc;
                // A secret requires MTProxy transport. tcpo_only and
                // this_port_only still support this plain TCP transport.
                if (option.secret != null) continue;
                const address = try std.Io.net.IpAddress.parse(option.ip_address, @intCast(option.port));
                if (count == next.len) return error.LengthLimit;
                next[count] = .{
                    .dc = option.id,
                    .address = switch (address) {
                        .ip4 => |ip| mox.types.Address.ipv4(ip.bytes, ip.port),
                        .ip6 => |ip| mox.types.Address.ipv6(ip.bytes, ip.port, 0),
                    },
                    .media_only = option.media_only,
                    .cdn = option.cdn,
                };
                count += 1;
            }
            const expires = config.expires;
            const keys = try migration.CdnKeys.decode(try self.invoke(self.control, &self.control_initialized, full.HelpGetCdnConfig{}, &storage, deadline));
            self.endpoints = next;
            self.endpoint_count = count;
            self.cdn_keys = keys;
            self.config_expires = expires;
        }

        pub fn select(self: *const Self, dc: i32, role: Role) ?Endpoint {
            const prefer_ipv6 = @hasField(Client, "network") and self.control.network.prefer_ipv6;
            const family: mox.types.Address.Family = if (prefer_ipv6) .ipv6 else .ipv4;
            var fallback: ?Endpoint = null;
            var best: u8 = 0;
            for (self.endpoints[0..self.endpoint_count]) |endpoint| {
                if (endpoint.dc != dc or endpoint.cdn != (role == .cdn)) continue;
                if (role == .control and endpoint.media_only) continue;
                // Prefer a dedicated media endpoint within the chosen family.
                // Preserve the default preference for dedicated IPv4 media.
                const dedicated = role == .media and endpoint.media_only;
                const match = endpoint.address.family == family;
                var score: u8 = 0;
                if (dedicated) score += if (prefer_ipv6) @as(u8, 1) else 2;
                if (match) score += if (prefer_ipv6) @as(u8, 2) else 1;
                if (fallback == null or score > best) {
                    best = score;
                    fallback = endpoint;
                }
            }
            return fallback;
        }

        fn identity(self: *Self, deadline: u64) !i64 {
            if (self.account_id) |id| return id;
            if (@hasField(Client, "account_id")) {
                if (self.control.account_id) |id| {
                    self.account_id = id;
                    return id;
                }
            }
            const users = [_]full.InputUser{.{ .inputUserSelf = .{} }};
            const query = full.UsersGetUsers{
                .id = try full.Vector(full.InputUser).fromSlice(&users, .{}),
            };
            var output: [32 * 1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &output);
            const result = try full.UsersGetUsers.Result.decode(try self.invoke(self.control, &self.control_initialized, query, &output, deadline), .{});
            if (result.count != 1) return error.UnexpectedAccountIdentity;
            var iterator = result.iterator();
            const user = (try iterator.next()).?;
            if (user != .user or !user.user.self) return error.UnexpectedAccountIdentity;
            self.account_id = user.user.id;
            return user.user.id;
        }

        fn transfer(self: *Self, slot: *Slot, deadline: u64) !void {
            if (slot.role == .cdn) return error.MigrationNotPermitted;
            const expected_id = try self.identity(deadline);
            var token: [8192]u8 = undefined;
            defer std.crypto.secureZero(u8, &token);
            const exported = try migration.ExportedAuthorization.decode(try self.invoke(self.control, &self.control_initialized, full.AuthExportAuthorization{ .dc_id = slot.dc }, &token, deadline), .{});
            var output: [32 * 1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &output);
            const authorization = try full.AuthAuthorization.decode(try self.invoke(&slot.owned.client, &slot.initialized, full.AuthImportAuthorization{ .id = exported.id, .bytes = exported.bytes }, &output, deadline), .{});
            if (authorization != .authorization or authorization.authorization.user != .user or
                !authorization.authorization.user.user.self or authorization.authorization.user.user.id != expected_id)
            {
                return error.UnexpectedAccountIdentity;
            }
        }

        fn retire(self: *Self, index: usize) !void {
            const slot = self.slots[index] orelse return;
            // On cleanup failure preserve ownership and storage for close retry.
            try Backend.destroy(self.allocator, slot.owned);
            self.slots[index] = null;
        }

        fn acquire(self: *Self, dc: i32, role: Role, deadline: u64) !*Slot {
            try self.check(deadline);
            if (self.config_expires != 0) {
                const time = try driver.wallTime(self.control.io);
                if (@as(i64, self.config_expires) <= time.unix_seconds) try self.refresh(deadline);
            }
            for (self.slots, 0..) |maybe, index| {
                if (maybe) |slot| {
                    if (slot.ready and !slot.owned.client.broken) continue;
                    if (&slot.owned.client == self.control) return error.ControlConnectionBroken;
                    self.notifications_pending = self.notifications_pending or slot.owned.client.notifications_pending;
                    try self.retire(index);
                }
            }
            for (&self.slots, 0..) |*maybe, index| {
                if (maybe.*) |*slot| {
                    if (slot.dc != dc or slot.role != role) continue;
                    if (slot.ready and !slot.owned.client.broken) return slot;
                    if (&slot.owned.client == self.control) return error.ControlConnectionBroken;
                    try self.retire(index);
                }
            }
            var free: ?usize = null;
            for (self.slots[0..self.options.max_connections], 0..) |slot, index| {
                if (slot == null) {
                    free = index;
                    break;
                }
            }
            if (free == null) return error.PoolFull;
            var endpoint = self.select(dc, role);
            if (endpoint == null) {
                try self.refresh(deadline);
                endpoint = self.select(dc, role);
            }
            const selected = endpoint orelse return error.DcEndpointUnavailable;
            var rsa_keys: [16]zmt.crypto.rsa.PublicKey = undefined;
            const keys: ?[]const zmt.crypto.rsa.PublicKey = if (role == .cdn)
                try self.cdn_keys.forDc(dc, &rsa_keys)
            else
                null;
            const owned = try Backend.create(self.allocator, self.control, self.options.stop);
            self.slots[free.?] = .{ .owned = owned, .dc = dc, .role = role };
            errdefer self.retire(free.?) catch {};
            const slot = &self.slots[free.?].?;
            try Backend.open(owned, selected, role, keys, deadline);
            // CDN connections use their own key and never receive account auth.
            if (role != .cdn) try self.transfer(slot, deadline);
            slot.ready = true;
            return slot;
        }

        /// Route a query to a main/media DC. CDN file methods select the CDN role
        /// from their wire method automatically. dc=0 selects the current control.
        /// Only allowlisted reads follow ordinary rejections. Stable upload parts
        /// may follow explicit FILE_MIGRATE rejections. Transport/flood errors
        /// never cause a resend or hidden sleep; hashes always use the origin DC.
        pub fn call(self: *Self, dc: i32, query: anytype, output: []u8, deadline: u64) ![]const u8 {
            self.failure = null;
            try self.check(deadline);
            const prepared = try prepare(self.allocator, query);
            defer prepared.clear(self.allocator);
            const id = prepared.id;
            const role: Role = if (id == full.UploadGetCdnFile.constructor_id) .cdn else if (id == full.UploadGetFile.constructor_id) .media else .control;
            return self.callRole(dc, role, prepared, output, deadline, id);
        }

        pub fn callControl(self: *Self, query: anytype, output: []u8, deadline: u64) ![]const u8 {
            self.failure = null;
            try self.check(deadline);
            const prepared = try prepare(self.allocator, query);
            defer prepared.clear(self.allocator);
            return self.callRole(0, .control, prepared, output, deadline, prepared.id);
        }

        fn callRole(self: *Self, requested_dc: i32, requested_role: Role, query: anytype, output: []u8, deadline: u64, id: u32) ![]const u8 {
            var dc = if (requested_dc == 0) self.control.key.?.dc else requested_dc;
            if (dc <= 0) return error.InvalidDc;
            var role = requested_role;
            var redirects: u8 = 0;
            var rejections: u8 = 0;
            while (true) {
                self.failure = null;
                try self.check(deadline);
                const use_control = dc == self.control.key.?.dc and role != .cdn;
                const slot = if (use_control) null else try self.acquire(dc, role, deadline);
                const client = if (slot) |entry| &entry.owned.client else self.control;
                const initialized = if (slot) |entry| &entry.initialized else &self.control_initialized;
                const result = self.invoke(client, initialized, query, output, deadline) catch |err| {
                    if (err == error.AuthorizationExpired) {
                        // Retire only the affected pool entry on the next acquisition.
                        // Preserve the rejection and leave retries to the caller.
                        if (slot) |entry| entry.ready = false;
                        return err;
                    }
                    const part_redirect = err == error.DcMigration and client.migration != null and
                        client.migration.?.reason == .file and isFilePart(id);
                    if (!isIdempotent(id) and !part_redirect) return err;
                    if (err == error.ServerRejectedRequest and rejections < self.options.max_rejections) {
                        rejections += 1;
                        continue;
                    }
                    if (err != error.DcMigration) return err;
                    const redirect = client.migration orelse return err;
                    if (redirects >= self.options.max_redirects or redirect.dc == dc or role == .cdn) return error.MigrationLimit;
                    redirects += 1;
                    switch (redirect.reason) {
                        .login => return error.MigrationNotPermitted,
                        .file => {
                            if (id != full.UploadGetFile.constructor_id and id != full.UploadGetFileHashes.constructor_id and id != full.UploadGetCdnFileHashes.constructor_id and !isFilePart(id)) return error.MigrationNotPermitted;
                            dc = redirect.dc;
                            role = if (id == full.UploadGetFile.constructor_id) .media else .control;
                        },
                        .user => {
                            if (self.options.session_bound) return error.DcMigration;
                            const target = try self.acquire(redirect.dc, .control, deadline);
                            self.control = &target.owned.client;
                            self.control_initialized = target.initialized;
                            self.notifications_pending = true;
                            dc = redirect.dc;
                            role = .control;
                        },
                    }
                    continue;
                };
                if (isOriginFileMethod(id)) self.last_file_dc = client.key.?.dc;
                return result;
            }
        }

        /// Close every owned connection before release. A failure leaves its slot
        /// allocated; retry close while the router and borrowed control stay alive.
        /// The caller alone closes borrowed_control, even after a USER_MIGRATE.
        pub fn close(self: *Self) !void {
            self.closed = true;
            self.control = self.borrowed_control;
            var failure: ?anyerror = null;
            for (0..self.slots.len) |index| {
                self.retire(index) catch |err| {
                    failure = err;
                };
            }
            if (failure) |err| return err;
            self.endpoint_count = 0;
            self.cdn_keys = .{};
        }
    };
}

pub const MoxBackend = MoxBackendFor(driver.Client);

/// Use the control client's frame and expansion limits on pooled connections too.
pub fn MoxBackendFor(comptime Client: type) type {
    return struct {
        pub const Driver = Client;
        pub const Owned = struct { loop: mox.DefaultLoop, client: Driver };

        pub fn create(
            allocator: std.mem.Allocator,
            source: *Driver,
            stop: ?*const std.atomic.Value(bool),
        ) !*Owned {
            const owned = try allocator.create(Owned);
            errdefer allocator.destroy(owned);
            try owned.loop.init(mox.mem.PageAllocator.allocator(), .{
                .operations = 16,
                .resources = 2,
                .events = 16,
                .inbox = 16,
                .file_threads = 0,
            });
            errdefer owned.loop.deinit() catch {};
            try owned.client.init(source.io, &owned.loop, stop);
            owned.client.network = source.network;
            return owned;
        }

        pub fn open(
            owned: *Owned,
            endpoint: Endpoint,
            role: Role,
            keys: ?[]const zmt.crypto.rsa.PublicKey,
            deadline: u64,
        ) !void {
            owned.client.endpoint = endpoint.address;
            owned.client.role = role;
            if ((role == .cdn) != endpoint.cdn or (role == .control and endpoint.media_only))
                return error.InvalidEndpointRole;
            owned.client.media_only = endpoint.media_only;
            owned.client.trusted_keys = keys;
            defer owned.client.trusted_keys = null;
            owned.client.open_deadline = deadline;
            defer owned.client.open_deadline = null;
            try owned.client.open(endpoint.dc);
        }

        pub fn destroy(allocator: std.mem.Allocator, owned: *Owned) !void {
            try owned.client.close();
            try owned.loop.shutdown();
            // The client has already consumed all operation and close completions.
            try owned.loop.deinit();
            allocator.destroy(owned);
        }
    };
}
