//! Existing-account login on a serialized permanent control client. Calls are
//! synchronous. Only the restore-time identity read may retry a rejected stale salt.
const std = @import("std");
const api = @import("../api/generated.zig");
const tl = @import("../tl/root.zig");
const srp = @import("srp.zig");
const store = @import("user_store.zig");

pub const Start = struct {
    init: api.connection.Init,
    api_hash: []const u8,
    /// International number with a leading plus and at most 15 digits.
    phone: []const u8,
};

pub const Delivery = enum { app, sms, call, sms_word, sms_phrase };
pub const Code = struct {
    delivery: Delivery,
    digits: ?usize,
    /// Server resend hint, not a local expiry time or permission to auto-resend.
    timeout_seconds: ?i32,
};

pub const State = union(enum) {
    idle,
    code: Code,
    password,
    authorized: i64,
    closed,
};

fn checkedUser(user: api.full.User) !i64 {
    if (user != .user or !user.user.self or user.user.bot or user.user.deleted or
        user.user.min or user.user.id <= 0) return error.UnexpectedAccountIdentity;
    return user.user.id;
}

fn controlKey(client: anytype) !u64 {
    if (client.role != .control or client.media_only or client.is_temporary or client.broken)
        return error.InvalidLoginClient;
    const key = if (client.key) |*key| key else return error.ConnectionNotReady;
    if (key.id == 0) return error.ConnectionNotReady;
    return key.id;
}

fn Initial(comptime Query: type) type {
    return struct {
        init: api.connection.Init,
        query: Query,

        pub fn encode(self: @This(), writer: *tl.Writer) !void {
            try self.init.encode(writer, self.query);
        }
    };
}

/// Separate from sign-in so transports can recognize the read-only restore query.
pub const VerifySelf = Initial(api.full.UsersGetUsers);

fn rpcIs(client: anytype, code: i32, name: []const u8) bool {
    return client.last_rpc_error == code and
        std.mem.eql(u8, name, client.rpc_error_text[0..client.rpc_error_text_len]);
}

fn deliveryInfo(kind: api.full.AuthSentCodeType, timeout: ?i32) !Code {
    const delivery: Delivery = switch (kind) {
        .sentCodeTypeApp => .app,
        .sentCodeTypeSms => .sms,
        .sentCodeTypeCall => .call,
        .sentCodeTypeSmsWord => .sms_word,
        .sentCodeTypeSmsPhrase => .sms_phrase,
        else => return error.UnsupportedCodeDelivery,
    };
    const digits: ?usize = switch (kind) {
        inline .sentCodeTypeApp, .sentCodeTypeSms, .sentCodeTypeCall => |value| blk: {
            if (value.length <= 0 or value.length > 32) return error.InvalidCodeChallenge;
            break :blk @intCast(value.length);
        },
        else => null,
    };
    if (timeout != null and timeout.? < 0) return error.InvalidCodeChallenge;
    return .{ .delivery = delivery, .digits = digits, .timeout_seconds = timeout };
}

/// Use a fresh Login per connection. Keep scratch disjoint from all other
/// arguments; it is erased after each RPC operation. Never copy a pending Login.
pub const Login = struct {
    state: State = .idle,
    api_id: i32 = 0,
    key_id: u64 = 0,
    phone: [16]u8 = @splat(0),
    phone_len: usize = 0,
    hash: [256]u8 = @splat(0),
    hash_len: usize = 0,
    attempts: u8 = 0,

    /// Forget local challenges. This neither revokes authorization nor closes I/O.
    pub fn clear(self: *Login) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.state = .closed;
    }

    fn forgetCode(self: *Login) void {
        std.crypto.secureZero(u8, &self.phone);
        std.crypto.secureZero(u8, &self.hash);
        self.phone_len = 0;
        self.hash_len = 0;
    }

    fn checkBinding(self: *const Login, client: anytype) !void {
        const expected: ?i64 = if (self.state == .authorized) self.state.authorized else null;
        if (self.key_id != try controlKey(client) or client.account_id != expected)
            return error.LoginClientChanged;
    }

    fn publish(self: *Login, client: anytype, user_id: i64) void {
        self.forgetCode();
        self.state = .{ .authorized = user_id };
        client.account_id = user_id;
    }

    fn accept(self: *Login, client: anytype, auth: api.full.AuthAuthorization) !void {
        if (auth == .authorizationSignUpRequired) return error.SignUpRequired;
        try self.checkBinding(client);
        self.publish(client, try checkedUser(auth.authorization.user));
    }

    /// Start only after open() on a fresh permanent key. For a login DC redirect,
    /// use client.migration and restart on a fresh connection explicitly.
    pub fn sendCode(
        self: *Login,
        client: anytype,
        start: Start,
        scratch: []u8,
        until: u64,
    ) !void {
        if (self.state != .idle or client.account_id != null) return error.InvalidLoginState;
        if (start.init.api_id <= 0) return error.InvalidApiId;
        if (start.api_hash.len != 32) return error.InvalidApiHash;
        for (start.api_hash) |byte| if (!std.ascii.isHex(byte)) return error.InvalidApiHash;
        if (start.phone.len < 3 or start.phone.len > self.phone.len or
            start.phone[0] != '+' or start.phone[1] == '0') return error.InvalidPhoneNumber;
        for (start.phone[1..]) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidPhoneNumber;

        self.key_id = try controlKey(client);
        self.api_id = start.init.api_id;
        self.state = .closed;
        errdefer self.clear();
        defer std.crypto.secureZero(u8, scratch);
        const request: Initial(api.full.AuthSendCode) = .{
            .init = start.init,
            .query = .{
                .phone_number = start.phone,
                .api_id = self.api_id,
                .api_hash = start.api_hash,
                .settings = .{ .flags = 0 },
            },
        };
        const result = try client.call(request, scratch, until);
        switch (try api.full.AuthSentCode.decode(result, .{})) {
            .sentCodeSuccess => |success| try self.accept(client, success.authorization),
            .sentCodePaymentRequired => return error.PaymentRequired,
            .sentCode => |sent| {
                const hash = sent.phone_code_hash;
                if (hash.len == 0 or hash.len > self.hash.len) return error.InvalidCodeChallenge;
                const code = try deliveryInfo(sent.type, sent.timeout);
                @memcpy(self.phone[0..start.phone.len], start.phone);
                self.phone_len = start.phone.len;
                @memcpy(self.hash[0..hash.len], hash);
                self.hash_len = hash.len;
                self.state = .{ .code = code };
            },
        }
    }

    /// Only explicit bad-input rejections permit a retry. Transport and parsing
    /// failures are terminal: the server may already have authorized the key.
    pub fn signIn(
        self: *Login,
        client: anytype,
        code: []const u8,
        scratch: []u8,
        until: u64,
    ) !void {
        if (self.state != .code) return error.InvalidLoginState;
        try self.checkBinding(client);
        if (code.len == 0 or code.len > 256) return error.InvalidPhoneCode;
        if (self.state.code.digits) |digits| {
            if (code.len != digits) return error.InvalidPhoneCode;
            for (code) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidPhoneCode;
        }

        defer std.crypto.secureZero(u8, scratch);
        const challenge = self.state;
        self.state = .closed;
        defer if (self.state != .code) self.forgetCode();
        self.attempts += 1;
        const request: api.full.AuthSignIn = .{
            .flags = 1,
            .phone_number = self.phone[0..self.phone_len],
            .phone_code_hash = self.hash[0..self.hash_len],
            .phone_code = code,
        };
        const result = client.call(request, scratch, until) catch |err| {
            if (err == error.AuthorizationExpired and
                rpcIs(client, 401, "SESSION_PASSWORD_NEEDED"))
            {
                self.state = .password;
                self.attempts = 0;
                return;
            }
            if (err == error.RpcError and rpcIs(client, 400, "PHONE_CODE_INVALID")) {
                if (self.attempts < 3) self.state = challenge;
                return error.InvalidPhoneCode;
            }
            if (err == error.RpcError and rpcIs(client, 400, "PHONE_CODE_EXPIRED"))
                return error.PhoneCodeExpired;
            return err;
        };
        try self.accept(client, try api.full.AuthAuthorization.decode(result, .{}));
    }

    /// Fetch a new SRP challenge for each explicit attempt. The caller owns
    /// and must erase the password. Both RPCs share one absolute deadline.
    pub fn checkPassword(
        self: *Login,
        client: anytype,
        password: []const u8,
        scratch: []u8,
        until: u64,
    ) !void {
        if (self.state != .password) return error.InvalidLoginState;
        try self.checkBinding(client);
        if (password.len == 0 or password.len > 1024) return error.InvalidPasswordLength;
        self.state = .closed;
        defer std.crypto.secureZero(u8, scratch);
        const body = try client.call(api.full.AccountGetPassword{}, scratch, until);
        const challenge = try api.full.AccountPassword.decode(body, .{});
        var proof = try srp.prove(client.io, &challenge, password);
        defer proof.clear();
        try self.checkBinding(client);
        self.attempts += 1;
        const request: api.full.AuthCheckPassword = .{
            .password = .{ .inputCheckPasswordSRP = .{
                .srp_id = proof.srp_id,
                .A = &proof.A,
                .M1 = &proof.M1,
            } },
        };
        const result = client.call(request, scratch, until) catch |err| {
            if (err == error.RpcError and rpcIs(client, 400, "PASSWORD_HASH_INVALID")) {
                if (self.attempts < 3) self.state = .password;
                return error.InvalidPassword;
            }
            return err;
        };
        try self.accept(client, try api.full.AuthAuthorization.decode(result, .{}));
    }

    /// Save only the verified permanent key. Clear the returned copy after use.
    pub fn snapshot(self: *const Login, client: anytype) !store.Snapshot {
        if (self.state != .authorized) return error.InvalidLoginState;
        try self.checkBinding(client);
        return .{
            .api_id = self.api_id,
            .user_id = self.state.authorized,
            .authorization = client.savedAuthorization() orelse return error.ConnectionNotReady,
        };
    }

    /// Use an initialized unopened client. As with openSaved, the caller must
    /// close the client even on failure. A local snapshot is not proof of login.
    pub fn restore(
        self: *Login,
        client: anytype,
        init: api.connection.Init,
        saved: *const store.Snapshot,
        scratch: []u8,
        until: u64,
    ) !void {
        if (self.state != .idle or client.handle != null or client.account_id != null or
            client.role != .control or client.media_only) return error.InvalidLoginState;
        if (init.api_id <= 0 or saved.api_id != init.api_id or saved.user_id <= 0)
            return error.UnexpectedAccountIdentity;
        try saved.authorization.validate();
        if (client.now() >= until) return error.RpcTimeout;
        self.state = .closed;
        errdefer self.clear();
        defer std.crypto.secureZero(u8, scratch);
        const previous = client.open_deadline;
        client.open_deadline = @min(previous orelse until, until);
        defer client.open_deadline = previous;
        try client.openSaved(&saved.authorization);
        self.key_id = saved.authorization.key.id;
        self.api_id = init.api_id;
        try self.checkBinding(client);
        const users = [_]api.full.InputUser{.{ .inputUserSelf = .{} }};
        const request: VerifySelf = .{
            .init = init,
            .query = .{ .id = try api.full.Vector(api.full.InputUser).fromSlice(&users, .{}) },
        };
        const result = try client.call(request, scratch, until);
        const entries = try api.full.UsersGetUsers.Result.decode(result, .{});
        if (entries.count != 1) return error.UnexpectedAccountIdentity;
        var it = entries.iterator();
        const id = try checkedUser((try it.next()) orelse return error.UnexpectedAccountIdentity);
        if (id != saved.user_id) return error.UnexpectedAccountIdentity;
        try self.checkBinding(client);
        self.publish(client, id);
    }

    /// After success remove the checkpoint. Close the client on every outcome;
    /// never automatically retry or discard the checkpoint on a transport error.
    pub fn logOut(self: *Login, client: anytype, scratch: []u8, until: u64) !void {
        if (self.state != .authorized) return error.InvalidLoginState;
        try self.checkBinding(client);
        self.clear();
        defer client.account_id = null;
        defer std.crypto.secureZero(u8, scratch);
        const body = try client.call(api.full.AuthLogOut{}, scratch, until);
        _ = try api.full.AuthLoggedOut.decode(body, .{});
    }
};
