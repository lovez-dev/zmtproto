//! Scripted RPC replies exercise the real request encoders without accounts or sockets.
const std = @import("std");
const testing = std.testing;
const zmt = @import("../root.zig");
const user = @import("user.zig");
const tl = zmt.tl;
const deadline = 500;
const start: user.Start = .{
    .init = .{
        .api_id = 42,
        .device_model = "test",
        .system_version = "test",
        .app_version = "test",
    },
    .api_hash = &@as([32]u8, @splat('0')),
    .phone = "+12025550123",
};
const material: [256]u8 = @splat(0x56);
const Response = enum {
    code,
    invalid,
    expired,
    password,
    invalid_password,
    timeout,
    authorized,
    already_authorized,
    sign_up,
    other_user,
    logged_out,
    malformed,
};

const Client = struct {
    io: std.Io = testing.io,
    account_id: ?i64 = null,
    key: ?zmt.auth.handshake.AuthKey = null,
    role: enum { control, cdn } = .control,
    media_only: bool = false,
    broken: bool = false,
    is_temporary: bool = false,
    rpc_error_text: [128]u8 = @splat(0),
    rpc_error_text_len: usize = 0,
    last_rpc_error: ?i32 = null,
    handle: ?u32 = null,
    open_deadline: ?u64 = null,
    response: Response = .code,
    calls: usize = 0,
    proofs: usize = 0,
    challenges: usize = 0,

    fn fresh() Client {
        return .{ .key = .{
            .id = zmt.crypto.kdf.authKeyId(&material),
            .bytes = material,
            .dc = 2,
            .server_salt = 1,
            .server_time = 1,
        } };
    }

    pub fn now(_: *Client) u64 {
        return 1;
    }

    pub fn openSaved(self: *Client, value: *const zmt.auth.saved.Authorization) !void {
        try testing.expectEqual(@as(?u64, deadline), self.open_deadline);
        self.key = value.key;
        self.handle = 1;
    }

    pub fn savedAuthorization(self: *Client) ?zmt.auth.saved.Authorization {
        return .{ .key = self.key.?, .clock_offset_ns = 0 };
    }

    fn failure(self: *Client, code: i32, message: []const u8) anyerror {
        self.last_rpc_error = code;
        self.rpc_error_text_len = message.len;
        @memcpy(self.rpc_error_text[0..message.len], message);
        return if (code == 401) error.AuthorizationExpired else error.RpcError;
    }

    fn writeUser(writer: *tl.Writer, id: i64) !void {
        try writer.writeInt(u32, 0xb1b8cc83);
        try writer.writeInt(u32, 1 << 10); // self
        try writer.writeInt(u32, 0);
        try writer.writeInt(i64, id);
    }

    fn writeChallenge(writer: *tl.Writer) !void {
        try writer.writeInt(u32, 0x957b50fb); // account.password
        try writer.writeInt(u32, 4);
        try writer.writeInt(u32, 0x3a912d4a);
        try writer.writeBytes(&@as([16]u8, @splat(1)));
        try writer.writeBytes(&@as([16]u8, @splat(2)));
        try writer.writeInt(i32, 3);
        try writer.writeBytes(&zmt.crypto.dh.telegram_prime);
        try writer.writeBytes(&@as([256]u8, @splat(0x55)));
        try writer.writeInt(i64, 71);
        try writer.writeInt(u32, 0xd45ab096);
        try writer.writeInt(u32, 0x004a8537);
        try writer.writeBytes("");
    }

    pub fn call(self: *Client, query: anytype, output: []u8, until: u64) ![]const u8 {
        try testing.expectEqual(@as(u64, deadline), until);
        self.calls += 1;
        var encoded: [1024]u8 = undefined;
        var request: tl.Writer = .{ .output = &encoded };
        try query.encode(&request);
        var r: tl.Reader = .{ .input = try request.written() };
        var tag = try r.readInt(u32);
        const wrapped = tag == 0xda9b0d0d;
        if (wrapped) {
            try testing.expectEqual(zmt.api.connection.layer, try r.readInt(i32));
            try testing.expectEqual(@as(u32, 0xc1cd5ea9), try r.readInt(u32));
            try testing.expectEqual(@as(u32, 0), try r.readInt(u32));
            try testing.expectEqual(start.init.api_id, try r.readInt(i32));
            for (0..6) |_| _ = try r.readString(256);
            tag = try r.readInt(u32);
        }
        var writer: tl.Writer = .{ .output = output };
        switch (tag) {
            0xa677244f => {
                try testing.expect(wrapped);
                try testing.expectEqualStrings(start.phone, try r.readString(16));
                try testing.expectEqual(start.init.api_id, try r.readInt(i32));
                try testing.expectEqualStrings(start.api_hash, try r.readString(32));
                try testing.expectEqual(@as(u32, 0xad253d78), try r.readInt(u32));
                try testing.expectEqual(@as(u32, 0), try r.readInt(u32));
            },
            0x8d52a951 => {
                try testing.expectEqual(@as(u32, 1), try r.readInt(u32));
                try testing.expectEqualStrings(start.phone, try r.readString(16));
                try testing.expectEqualStrings("challenge", try r.readString(16));
                try testing.expectEqualStrings("00000", try r.readString(8));
            },
            0x548a30f5 => {
                try r.finish();
                self.challenges += 1;
                try writeChallenge(&writer);
                return writer.written();
            },
            0xd18b4d16 => {
                try testing.expectEqual(@as(u32, 0xd27ff082), try r.readInt(u32));
                try testing.expectEqual(@as(i64, 71), try r.readInt(i64));
                try testing.expectEqual(@as(usize, 256), (try r.readBytes(256)).len);
                try testing.expectEqual(@as(usize, 32), (try r.readBytes(32)).len);
                self.proofs += 1;
            },
            0x0d91a548 => {
                try testing.expect(wrapped);
                try testing.expectEqual(@as(usize, 1), try r.readVectorHeader(1));
                try testing.expectEqual(@as(u32, 0xf7c1b13f), try r.readInt(u32));
                try r.finish();
                try writer.writeVectorHeader(1);
                try writeUser(&writer, if (self.response == .other_user) 8 else 7);
                return writer.written();
            },
            0x3e72ba19 => try testing.expect(
                self.response == .logged_out or self.response == .timeout,
            ),
            else => return error.UnexpectedQuery,
        }
        try r.finish();
        switch (self.response) {
            .code => {
                try writer.writeInt(u32, 0x5e002502);
                try writer.writeInt(u32, 4);
                try writer.writeInt(u32, 0x3dbb5986);
                try writer.writeInt(i32, 5);
                try writer.writeString("challenge");
                try writer.writeInt(i32, 60);
            },
            .invalid => return self.failure(400, "PHONE_CODE_INVALID"),
            .expired => return self.failure(400, "PHONE_CODE_EXPIRED"),
            .password => return self.failure(401, "SESSION_PASSWORD_NEEDED"),
            .invalid_password => return self.failure(400, "PASSWORD_HASH_INVALID"),
            .timeout => return error.RpcTimeout,
            .sign_up => {
                try writer.writeInt(u32, 0x44747e9a);
                try writer.writeInt(u32, 0);
            },
            .authorized, .already_authorized => {
                if (self.response == .already_authorized) try writer.writeInt(u32, 0x2390fe44);
                try writer.writeInt(u32, 0x2ea2c0d4);
                try writer.writeInt(u32, 0);
                try writeUser(&writer, 7);
            },
            .logged_out => {
                try writer.writeInt(u32, 0xc3a2835f);
                try writer.writeInt(u32, 0);
            },
            .malformed => try writer.writeInt(u32, 0x2ea2c0d4),
            .other_user => return error.UnexpectedQuery,
        }
        return writer.written();
    }
};

test "user login validates state and key binding, reuses copied challenge and resumes only self" {
    var login: user.Login = .{};
    defer login.clear();
    var client = Client.fresh();
    var scratch: [1024]u8 = undefined;
    try testing.expectError(
        error.InvalidLoginState,
        login.signIn(&client, "00000", &scratch, deadline),
    );
    client.role = .cdn;
    try testing.expectError(
        error.InvalidLoginClient,
        login.sendCode(&client, start, &scratch, deadline),
    );
    client.role = .control;
    try testing.expectEqual(@as(usize, 0), client.calls);
    try login.sendCode(&client, start, &scratch, deadline);
    try testing.expectEqual(user.Delivery.app, login.state.code.delivery);
    try testing.expectEqual(@as(?i32, 60), login.state.code.timeout_seconds);
    try testing.expect(std.mem.allEqual(u8, &scratch, 0));
    try testing.expectError(error.InvalidPhoneCode, login.signIn(&client, "1", &scratch, deadline));
    client.key.?.id ^= 1;
    try testing.expectError(
        error.LoginClientChanged,
        login.signIn(&client, "00000", &scratch, deadline),
    );
    client.key.?.id ^= 1;
    try testing.expectEqual(@as(usize, 1), client.calls);

    client.response = .invalid;
    try testing.expectError(
        error.InvalidPhoneCode,
        login.signIn(&client, "00000", &scratch, deadline),
    );
    client.response = .authorized;
    try login.signIn(&client, "00000", &scratch, deadline);
    try testing.expectEqual(@as(i64, 7), login.state.authorized);
    try testing.expect(std.mem.allEqual(u8, &login.hash, 0));
    var saved = try login.snapshot(&client);
    defer saved.clear();

    var wrong: Client = .{ .response = .other_user };
    var rejected: user.Login = .{};
    try testing.expectError(
        error.UnexpectedAccountIdentity,
        rejected.restore(&wrong, start.init, &saved, &scratch, deadline),
    );
    try testing.expect(wrong.account_id == null and rejected.state == .closed);
    var restored: Client = .{};
    var resumed: user.Login = .{};
    try resumed.restore(&restored, start.init, &saved, &scratch, deadline);
    try testing.expectEqual(@as(?i64, 7), restored.account_id);
    try testing.expect(restored.open_deadline == null);
    restored.response = .logged_out;
    try resumed.logOut(&restored, &scratch, deadline);
    try testing.expect(restored.account_id == null and resumed.state == .closed);
    try testing.expectError(error.InvalidLoginState, resumed.snapshot(&restored));
}

test "user login bounds code attempts and discards the rejected challenge" {
    var login: user.Login = .{};
    defer login.clear();
    var client = Client.fresh();
    var scratch: [512]u8 = undefined;
    try login.sendCode(&client, start, &scratch, deadline);
    client.response = .invalid;
    for (0..3) |_| {
        try testing.expectError(
            error.InvalidPhoneCode,
            login.signIn(&client, "00000", &scratch, deadline),
        );
    }
    try testing.expect(login.state == .closed);
    try testing.expect(std.mem.allEqual(u8, &login.hash, 0));
    try testing.expectError(
        error.InvalidLoginState,
        login.signIn(&client, "00000", &scratch, deadline),
    );
    try testing.expectEqual(@as(usize, 4), client.calls);
}

test "user login never retries ambiguous, expired, malformed or signup results" {
    const cases = [_]struct { reply: Response, expected: anyerror }{
        .{ .reply = .expired, .expected = error.PhoneCodeExpired },
        .{ .reply = .timeout, .expected = error.RpcTimeout },
        .{ .reply = .sign_up, .expected = error.SignUpRequired },
        .{ .reply = .malformed, .expected = error.EndOfInput },
    };
    for (cases) |case| {
        var login: user.Login = .{};
        var client = Client.fresh();
        var scratch: [512]u8 = undefined;
        try login.sendCode(&client, start, &scratch, deadline);
        client.response = case.reply;
        try testing.expectError(case.expected, login.signIn(&client, "00000", &scratch, deadline));
        try testing.expect(login.state == .closed and client.account_id == null);
        try testing.expect(std.mem.allEqual(u8, &login.phone, 0));
        try testing.expect(std.mem.allEqual(u8, &scratch, 0));
        try testing.expectEqual(@as(usize, 2), client.calls);
    }
}

test "user login requires a fresh SRP challenge after an explicit password rejection" {
    var login: user.Login = .{};
    defer login.clear();
    var client = Client.fresh();
    var scratch: [1024]u8 = undefined;
    try login.sendCode(&client, start, &scratch, deadline);
    client.response = .password;
    try login.signIn(&client, "00000", &scratch, deadline);
    try testing.expect(login.state == .password and client.account_id == null);
    try testing.expect(std.mem.allEqual(u8, &login.hash, 0));
    client.response = .invalid_password;
    try testing.expectError(
        error.InvalidPassword,
        login.checkPassword(&client, "test-only", &scratch, deadline),
    );
    try testing.expect(login.state == .password);
    client.response = .authorized;
    try login.checkPassword(&client, "second-test-only", &scratch, deadline);
    try testing.expectEqual(@as(i64, 7), login.state.authorized);
    try testing.expectEqual(@as(usize, 2), client.challenges);
    try testing.expectEqual(@as(usize, 2), client.proofs);
    try testing.expect(std.mem.allEqual(u8, &scratch, 0));
}

test "user login accepts immediate authorization but never retries logout on timeout" {
    var login: user.Login = .{};
    var client = Client.fresh();
    client.response = .already_authorized;
    var scratch: [512]u8 = undefined;
    try login.sendCode(&client, start, &scratch, deadline);
    try testing.expectEqual(@as(i64, 7), login.state.authorized);
    client.response = .timeout;
    try testing.expectError(error.RpcTimeout, login.logOut(&client, &scratch, deadline));
    try testing.expectError(error.InvalidLoginState, login.logOut(&client, &scratch, deadline));
    try testing.expectEqual(@as(usize, 2), client.calls);
}
