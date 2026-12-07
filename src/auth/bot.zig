//! Socket-free identity-only Bot authorization. Credentials retain environment
//! storage; the caller keeps it valid through encoding and clears copies on exit.

const zmt = @import("../root.zig");
const std = @import("std");
const api = zmt.api;

pub const Credentials = struct {
    api_id: i32,
    api_hash: []const u8,
    bot_token: []const u8,

    pub fn fromEnvironment(env: *const std.process.Environ.Map) !Credentials {
        const id = env.get("ZMTPROTO_API_ID") orelse return error.MissingApiId;
        const api_id = std.fmt.parseInt(i32, id, 10) catch return error.InvalidApiId;
        if (api_id <= 0) return error.InvalidApiId;
        const hash = env.get("ZMTPROTO_API_HASH") orelse return error.MissingApiHash;
        if (hash.len != 32) return error.InvalidApiHash;
        for (hash) |byte| if (!std.ascii.isHex(byte)) return error.InvalidApiHash;
        const token = env.get("ZMTPROTO_BOT_TOKEN") orelse return error.MissingBotToken;
        const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidBotToken;
        if (colon == 0 or colon + 1 == token.len or token.len > 256) return error.InvalidBotToken;
        for (token[0..colon]) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidBotToken;
        for (token[colon + 1 ..]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-') return error.InvalidBotToken;
        return .{ .api_id = api_id, .api_hash = hash, .bot_token = token };
    }
};

pub const Flow = union(enum) {
    authorize,
    get_me: i64,
    done,

    pub fn encode(self: Flow, credentials: Credentials, writer: *zmt.tl.Writer) !void {
        switch (self) {
            .authorize => {
                try writer.writeInt(u32, 0xbf9459b7); // invokeWithoutUpdates
                try (api.connection.Init{
                    .api_id = credentials.api_id,
                    .app_version = "0.0.0",
                    .device_model = "zmtproto probe",
                    .system_version = @tagName(@import("builtin").os.tag),
                }).encode(writer, api.full.AuthImportBotAuthorization{
                    .flags = 0,
                    .api_id = credentials.api_id,
                    .api_hash = credentials.api_hash,
                    .bot_auth_token = credentials.bot_token,
                });
            },
            .get_me => {
                try writer.writeInt(u32, 0xbf9459b7); // invokeWithoutUpdates
                const input_users = [_]api.full.InputUser{.{ .inputUserSelf = .{} }};
                try (api.full.UsersGetUsers{
                    .id = try api.full.Vector(api.full.InputUser).fromSlice(&input_users, .{}),
                }).encode(writer);
            },
            .done => return error.ProbeComplete,
        }
    }

    /// The caller correlates the reply with the current request and consumes it
    /// before reusing plaintext. Only the numeric ID survives the first reply.
    pub fn accept(self: *Flow, outcome: zmt.mtproto.rpc.Outcome) !void {
        const body = switch (outcome) {
            .success => |body| body,
            .rpc_error => return error.BotRpcError,
        };
        switch (self.*) {
            .authorize => {
                const auth = switch (try api.full.AuthAuthorization.decode(body, .{})) {
                    .authorization => |auth| auth,
                    .authorizationSignUpRequired => return error.UnexpectedSignUp,
                };
                const user = switch (auth.user) {
                    .user => |user| user,
                    .userEmpty => return error.ExpectedBotUser,
                };
                if (!user.bot or user.id <= 0) return error.ExpectedBotUser;
                self.* = .{ .get_me = user.id };
            },
            .get_me => |id| {
                const users = try api.full.UsersGetUsers.Result.decode(body, .{ .max_vector_items = 1024 });
                if (users.count != 1) return error.ExpectedOneSelfUser;
                var it = users.iterator();
                const user = switch ((try it.next()) orelse return error.ExpectedOneSelfUser) {
                    .user => |user| user,
                    .userEmpty => return error.ExpectedBotUser,
                };
                if (!user.bot or !user.self or user.id != id) return error.UnexpectedBotIdentity;
                self.* = .done;
            },
            .done => return error.ProbeComplete,
        }
    }
};
