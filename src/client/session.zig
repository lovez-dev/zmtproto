//! One serialized, account-aware control connection. Keep the initialized
//! session in final storage until close succeeds. The caller owns the Mox loop.
const std = @import("std");
const zmt = @import("zmtproto");
const driver = @import("mox.zig");
const events = @import("events.zig");
const bot = @import("bot.zig");
const rich = @import("rich_text.zig");
const polls = @import("polls.zig");
const peers = @import("peers.zig");
const accounts = @import("account.zig");
const community = @import("community.zig");
const dialogs = @import("dialogs.zig");
const filters = @import("filters.zig");
const drafts = @import("drafts.zig");
const read_state = @import("read_state.zig");
const notifications = @import("notifications.zig");
const history = @import("history.zig");
const lookup = @import("lookup.zig");
const reactions = @import("reactions.zig");
const activity = @import("activity.zig");
const edit = @import("edit.zig");
const forward = @import("forward.zig");
const delete = @import("delete.zig");
const files = @import("files.zig");
const routing = @import("router.zig");
const media = @import("media_send.zig");
const download = @import("media_download.zig");
const contacts = @import("contacts.zig");
const groups = @import("groups.zig");
const invites = @import("invites.zig");
const permissions = @import("permissions.zig");
const follower = @import("follow.zig");
const cursors = @import("cursor_store.zig");
const InputPeer = zmt.api.messages.InputPeer;
const full = zmt.api.full;
const auth = zmt.auth;
const messages = zmt.api.messages;
const Updates = zmt.api.updates.Updates;

pub const Identity = union(enum) {
    bot: i64,
    user: i64,

    pub fn id(self: Identity) i64 {
        return switch (self) {
            .bot, .user => |value| value,
        };
    }
};

/// The ID belongs to one logical send. Persist it before submitting if the
/// application needs to reconcile ambiguous transport failures after restart.
pub fn newRandomId(io: std.Io) !i64 {
    var bytes: [8]u8 = undefined;
    try io.randomSecure(&bytes);
    const id = std.mem.readInt(i64, &bytes, .little);
    if (id == 0) return error.InvalidRandomId;
    return id;
}

fn confirmedId(value: Updates, random_id: i64) !i32 {
    const receipt = try forward.confirm(value, &.{random_id});
    return receipt.ids()[0];
}

// Bind retries to the API, verified account and destination, not a replaceable
// auth key or access hash. Upload parts also have their own DC/key binding.
fn transferBinding(api_id: i32, account: Identity, peer: ?messages.InputPeer) [32]u8 {
    var data: [22]u8 = @splat(0);
    std.mem.writeInt(i32, data[0..4], api_id, .little);
    data[4] = @intFromBool(account == .bot);
    std.mem.writeInt(i64, data[5..13], account.id(), .little);
    if (peer) |destination| {
        data[13] = switch (destination) {
            .self => 1,
            .user => 2,
            .chat => 3,
            .channel => 4,
        };
        const id = switch (destination) {
            .self => account.id(),
            .chat => |id| id,
            .user, .channel => |entity| entity.id,
        };
        std.mem.writeInt(i64, data[14..22], id, .little);
    }
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("zmtproto session transfer v1");
    hash.update(&data);
    var binding: [32]u8 = undefined;
    hash.final(&binding);
    return binding;
}

pub const Session = SessionWithClient(driver.Client);

/// Accepts ClientWithLimits for smaller control frames. Do not mix raw driver
/// operations with session operations or retain slices delivered to handlers.
pub fn SessionWithClient(comptime Client: type) type {
    return struct {
        const Self = @This();
        const Phase = enum { idle, signing_in, ready, closing };
        const MediaRouter = routing.RouterWithBackend(routing.MoxBackendFor(Client), 8);

        client: Client,
        handlers: events.Handlers,
        phase: Phase = .idle,
        login: auth.user.Login = .{},
        account: ?Identity = null,
        subscribed: bool = false,
        api_id: i32 = 0,
        media_router: ?*MediaRouter = null,
        media_operation: bool = false,
        scratch: [32 * 1024]u8 = undefined,

        pub fn init(
            self: *Self,
            io: std.Io,
            loop: anytype,
            stop: ?*const std.atomic.Value(bool),
            handlers: events.Handlers,
        ) !void {
            self.* = .{ .client = undefined, .handlers = handlers };
            try self.client.init(io, loop, stop);
        }

        pub fn now(self: *const Self) u64 {
            return self.client.now();
        }

        /// Copy diagnostics before starting another operation or closing.
        /// Reads of identity and snapshots leave the diagnostic intact.
        pub fn lastRpcFailure(self: *const Self) ?driver.RpcFailure {
            if (self.media_operation) return self.media_router.?.failure;
            return self.client.lastRpcFailure();
        }

        fn beginOperation(self: *Self) !void {
            if (self.client.notification_active) return error.NotificationReentry;
            if (self.client.last_rpc_error != null) self.client.clearRpcFailure();
            self.media_operation = false;
        }

        /// Configure before connecting. Preserved across follow and close.
        /// Pass .{} while idle to restore direct connections.
        pub fn setNetwork(self: *Self, network: driver.Network) !void {
            try self.beginOperation();
            if (self.phase != .idle) return error.InvalidSessionState;
            try network.validate();
            self.client.network = network;
        }

        pub fn identity(self: *const Self) ?Identity {
            const account = self.account orelse return null;
            if (self.phase != .ready or self.client.broken or
                self.client.account_id != account.id()) return null;
            return account;
        }

        fn idle(self: *Self, until: u64) !void {
            try self.beginOperation();
            if (self.phase != .idle) return error.InvalidSessionState;
            if (self.now() >= until) return error.RpcTimeout;
            self.phase = .signing_in;
        }

        fn snapshotIdentity(self: *const Self) !Identity {
            if (self.client.notification_active) return error.NotificationReentry;
            return self.identity() orelse error.ConnectionNotReady;
        }

        fn ready(self: *Self) !Identity {
            try self.beginOperation();
            return self.identity() orelse error.ConnectionNotReady;
        }

        fn dispatch(raw: ?*anyopaque, value: Updates) anyerror!void {
            const self: *Self = @ptrCast(@alignCast(raw.?));
            if (self.identity() == null) return error.ConnectionNotReady;
            try self.handlers.dispatch(value);
        }

        fn publish(self: *Self, account: Identity) !void {
            if (account.id() <= 0 or self.client.account_id != account.id() or self.client.broken)
                return error.UnexpectedAccountIdentity;
            self.account = account;
            self.phase = .ready;
            // Suppress application callbacks until the server confirms identity.
            self.client.notification_context = self;
            self.client.on_notification = dispatch;
        }

        fn publishBot(
            self: *Self,
            api_id: i32,
            bot_id: i64,
            queries: *events.RestoreQueries,
            until: u64,
        ) !void {
            self.api_id = api_id;
            try self.publish(.{ .bot = bot_id });
            if (queries.writer.position == 0) return;
            errdefer self.client.broken = true;
            {
                self.client.notification_active = true;
                defer self.client.notification_active = false;
                try queries.deliver();
            }
            try self.client.acknowledgeUntil(until +| std.time.ns_per_s);
        }

        /// Only close is valid after terminal authorization or transport failure.
        pub fn connectBot(self: *Self, dc: i32, credentials: auth.bot.Credentials, until: u64) !void {
            try self.idle(until);
            errdefer self.phase = .closing;
            self.client.open_deadline = until;
            defer self.client.open_deadline = null;
            try self.client.open(dc);
            var queries: events.RestoreQueries = .{
                .handlers = self.handlers,
                .writer = .{ .output = &self.scratch },
            };
            defer std.crypto.secureZero(u8, &self.scratch);
            const id = try self.client.authorizeBotWithQueries(credentials, until, &queries);
            try self.publishBot(credentials.api_id, id, &queries, until);
        }

        pub fn restoreBot(
            self: *Self,
            saved: *const auth.saved.Authorization,
            api_id: i32,
            bot_id: i64,
            until: u64,
        ) !void {
            try self.resumeBot(saved, api_id, bot_id, null, null, until);
        }

        fn resumeBot(
            self: *Self,
            saved: *const auth.saved.Authorization,
            api_id: i32,
            bot_id: i64,
            previous: ?messages.State,
            failed: ?*bool,
            until: u64,
        ) !void {
            if (api_id <= 0 or bot_id <= 0) {
                try self.beginOperation();
                return error.UnexpectedAccountIdentity;
            }
            try self.idle(until);
            errdefer self.phase = .closing;
            self.client.open_deadline = until;
            defer self.client.open_deadline = null;
            try self.client.openSaved(saved);
            var queries: events.RestoreQueries = .{
                .handlers = self.handlers,
                .previous = previous,
                .failed = failed,
                .writer = .{ .output = &self.scratch },
            };
            defer std.crypto.secureZero(u8, &self.scratch);
            try self.client.verifyBotWithQueries(api_id, bot_id, until, &queries);
            try self.publishBot(api_id, bot_id, &queries, until);
        }

        pub fn botSnapshot(self: *const Self) !auth.saved.Authorization {
            if (try self.snapshotIdentity() != .bot) return error.UnexpectedAccountIdentity;
            return self.client.savedAuthorization() orelse error.ConnectionNotReady;
        }

        fn userStep(self: *Self) !auth.user.State {
            switch (self.login.state) {
                .authorized => |id| {
                    self.api_id = self.login.api_id;
                    try self.publish(.{ .user = id });
                },
                .code, .password => {},
                else => return error.InvalidLoginState,
            }
            return self.login.state;
        }

        pub fn connectUser(
            self: *Self,
            dc: i32,
            start: auth.user.Start,
            until: u64,
        ) !auth.user.State {
            try self.idle(until);
            errdefer self.phase = .closing;
            self.client.open_deadline = until;
            defer self.client.open_deadline = null;
            try self.client.open(dc);
            try self.login.sendCode(&self.client, start, &self.scratch, until);
            return self.userStep();
        }

        fn requireChallenge(self: *Self) !void {
            try self.beginOperation();
            if (self.phase != .signing_in or self.client.broken) return error.InvalidLoginState;
        }

        pub fn signIn(self: *Self, code: []const u8, until: u64) !auth.user.State {
            try self.requireChallenge();
            try self.login.signIn(&self.client, code, &self.scratch, until);
            return self.userStep();
        }

        pub fn checkPassword(self: *Self, password: []const u8, until: u64) !auth.user.State {
            try self.requireChallenge();
            try self.login.checkPassword(&self.client, password, &self.scratch, until);
            return self.userStep();
        }

        pub fn restoreUser(
            self: *Self,
            metadata: zmt.api.connection.Init,
            saved: *const auth.user_store.Snapshot,
            until: u64,
        ) !void {
            try self.idle(until);
            errdefer self.phase = .closing;
            try self.login.restore(&self.client, metadata, saved, &self.scratch, until);
            _ = try self.userStep();
        }

        pub fn userSnapshot(self: *Self) !auth.user_store.Snapshot {
            if (try self.snapshotIdentity() != .user) return error.UnexpectedAccountIdentity;
            return self.login.snapshot(&self.client);
        }

        /// Remove persistent state only after server confirmation. Always close.
        pub fn logOutUser(self: *Self, until: u64) !void {
            if (try self.ready() != .user) return error.UnexpectedAccountIdentity;
            defer self.phase = .closing;
            try self.login.logOut(&self.client, &self.scratch, until);
        }

        fn rpcFailed(self: *Self, err: anyerror) anyerror {
            if (err == error.AuthorizationExpired or self.client.broken) self.phase = .closing;
            return err;
        }

        fn updateResult(self: *Self, query: anytype, until: u64) !Updates {
            return self.client.callUpdates(query, until) catch |err| return self.rpcFailed(err);
        }

        fn callResult(self: *Self, query: anytype, output: []u8, until: u64) ![]const u8 {
            return self.client.call(query, output, until) catch |err| return self.rpcFailed(err);
        }

        fn boolResult(self: *Self, query: anytype, until: u64) !bool {
            var output: [4]u8 = undefined;
            const body = try self.callResult(query, &output, until);
            return @import("receipts.zig").boolean(body);
        }

        /// All profile slices borrow output, not session storage. A mismatched
        /// self result invalidates the connection rather than switching accounts.
        pub fn getMe(self: *Self, output: []u8, until: u64) !peers.Profile {
            const account = try self.ready();
            const inputs = [_]full.InputUser{.{ .inputUserSelf = .{} }};
            const query: full.UsersGetUsers = .{
                .id = try full.Vector(full.InputUser).fromSlice(&inputs, .{}),
            };
            const body = try self.callResult(query, output, until);
            return peers.profile(body, account.id(), account == .bot) catch |err| {
                if (err == error.UnexpectedAccountIdentity) self.phase = .closing;
                return err;
            };
        }

        fn profileResult(
            self: *Self,
            query: anytype,
            own_id: i64,
            output: []u8,
            until: u64,
        ) !peers.Profile {
            const body = try self.callResult(query, output, until);
            return accounts.decodeProfile(body, own_id) catch |err| {
                if (err == error.UnexpectedAccountIdentity) self.phase = .closing;
                return err;
            };
        }

        /// Only supplied fields change. The returned profile borrows output.
        pub fn updateProfile(
            self: *Self,
            options: accounts.ProfileUpdate,
            output: []u8,
            until: u64,
        ) !peers.Profile {
            const own_id = try self.requireUser();
            return self.profileResult(try options.request(), own_id, output, until);
        }

        pub fn checkUsername(self: *Self, name: []const u8, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try accounts.checkRequest(name), until);
        }

        /// An empty name removes the basic username. Availability is server-controlled.
        pub fn updateUsername(
            self: *Self,
            name: []const u8,
            output: []u8,
            until: u64,
        ) !peers.Profile {
            const own_id = try self.requireUser();
            return self.profileResult(try accounts.usernameRequest(name), own_id, output, until);
        }

        /// Set a new avatar from an already uploaded file, with no local file I/O.
        pub fn uploadProfilePhoto(
            self: *Self,
            file: full.InputFile,
            output: []u8,
            until: u64,
        ) !full.PhotosPhoto {
            _ = try self.requireUser();
            const query = try accounts.uploadRequest(file);
            return accounts.decodePhoto(try self.callResult(query, output, until));
        }

        /// Upload a caller-owned JPEG and set it as the avatar. The final change
        /// has no idempotency key, so never retry it on an ambiguous response.
        pub fn uploadProfilePhotoFile(
            self: *Self,
            source: std.Io.File,
            output: []u8,
            until: u64,
        ) !full.PhotosPhoto {
            const own_id = try self.requireUser();
            const control: files.Control = .{ .deadline = until, .cancel = self.client.stop };
            const account = Identity{ .user = own_id };
            const router = try self.transferRouter(account, control);
            defer self.finishTransfer(router);
            const size = zmt.api.upload.max_part_bytes;
            const scratch = try router.allocator.alloc(u8, size + 256);
            defer router.allocator.free(scratch);
            var lanes = [_]files.Lane{.{ .part = scratch[0..size], .response = scratch[size..] }};
            var uploaded = try files.uploadFile(router, self.client.io, source, &lanes, .{
                .dc = self.client.key.?.dc,
                .session = transferBinding(self.api_id, account, .self),
                .control = control,
            });
            defer std.crypto.secureZero(u8, std.mem.asBytes(&uploaded));
            try control.check(router);
            const file = try uploaded.inputFile("avatar.jpg").toTl();
            return self.uploadProfilePhoto(file, output, until);
        }

        /// Select a previous profile photo using its current reference.
        pub fn setProfilePhoto(
            self: *Self,
            photo: full.InputPhoto,
            output: []u8,
            until: u64,
        ) !full.PhotosPhoto {
            _ = try self.requireUser();
            const query = try accounts.photoRequest(photo);
            return accounts.decodePhoto(try self.callResult(query, output, until));
        }

        pub fn getPrivacy(
            self: *Self,
            key: full.InputPrivacyKey,
            output: []u8,
            until: u64,
        ) !full.AccountPrivacyRules {
            _ = try self.requireUser();
            const query = full.AccountGetPrivacy{ .key = key };
            return accounts.decodePrivacy(try self.callResult(query, output, until));
        }

        /// Replaces all rules for this key in the supplied order.
        pub fn setPrivacy(
            self: *Self,
            key: full.InputPrivacyKey,
            rules: []const full.InputPrivacyRule,
            output: []u8,
            until: u64,
        ) !full.AccountPrivacyRules {
            const own_id = try self.requireUser();
            const query = try accounts.privacyRequest(key, rules, own_id);
            return accounts.decodePrivacy(try self.callResult(query, output, until));
        }

        /// The returned list borrows output, which may contain private device details.
        pub fn getDevices(self: *Self, output: []u8, until: u64) !full.AccountAuthorizations {
            _ = try self.requireUser();
            const body = try self.callResult(full.AccountGetAuthorizations{}, output, until);
            return accounts.decodeDevices(body);
        }

        /// Supply the hash of one non-current authorization from getDevices.
        pub fn revokeDevice(self: *Self, hash: i64, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try accounts.revokeRequest(hash), until);
        }

        /// Resolve the sender ID of a private Bot update, including short updates
        /// without a users table. Only the lookup uses Telegram's Bot zero hash.
        pub fn resolveBotSender(self: *Self, id: i64, until: u64) !InputPeer {
            const account = try self.ready();
            if (account != .bot) return error.BotAccountRequired;
            if (id <= 0 or id == account.bot) return error.InvalidUser;
            const inputs = [_]full.InputUser{.{ .inputUser = .{ .user_id = id, .access_hash = 0 } }};
            const query: full.UsersGetUsers = .{
                .id = try full.Vector(full.InputUser).fromSlice(&inputs, .{}),
            };
            defer std.crypto.secureZero(u8, &self.scratch);
            const body = try self.callResult(query, &self.scratch, until);
            return peers.botSender(body, id);
        }
        /// Accepts a bare username or @handle. The returned peer owns its hash;
        /// reuse output immediately, but never reuse the peer across accounts.
        pub fn resolveUsername(
            self: *Self,
            username: []const u8,
            output: []u8,
            until: u64,
        ) !messages.InputPeer {
            const account = try self.ready();
            const query = try peers.usernameRequest(username);
            const body = try self.callResult(query, output, until);
            const result = try full.ContactsResolvedPeer.decode(body, .{});
            const peer = try peers.inputPeer(result.peer, result.users, result.chats);
            if (result.peer == .peerUser and
                (result.peer.peerUser.user_id == account.id()) != (peer == .self))
                return error.UnexpectedAccountIdentity;
            return peer;
        }

        fn requireUser(self: *Self) !i64 {
            const account = try self.ready();
            return if (account == .user) account.user else error.UserAccountRequired;
        }

        fn requireBot(self: *Self) !void {
            if (try self.ready() != .bot) return error.BotAccountRequired;
        }

        /// Answer after the callback returns, using its copied query ID.
        pub fn answerCallback(self: *Self, answer: bot.AnswerCallback, until: u64) !bool {
            try self.requireBot();
            return self.boolResult(try answer.request(), until);
        }

        pub fn answerInline(self: *Self, answer: bot.AnswerInline, until: u64) !bool {
            try self.requireBot();
            return self.boolResult(answer, until);
        }

        pub fn setBotCommands(self: *Self, menu: bot.SetCommands, until: u64) !bool {
            try self.requireBot();
            return self.boolResult(try menu.request(), until);
        }

        /// The returned commands and their strings borrow output.
        pub fn getBotCommands(
            self: *Self,
            menu: bot.GetCommands,
            output: []u8,
            until: u64,
        ) !full.Vector(full.BotCommand) {
            try self.requireBot();
            const body = try self.callResult(try menu.request(), output, until);
            return full.Vector(full.BotCommand).decode(body, .{ .max_vector_items = 100 });
        }

        pub fn resetBotCommands(self: *Self, menu: bot.ResetCommands, until: u64) !bool {
            try self.requireBot();
            return self.boolResult(try menu.request(), until);
        }

        /// Uncached address book. Results and their iterators borrow output.
        pub fn getContacts(self: *Self, output: []u8, until: u64) !contacts.List {
            _ = try self.requireUser();
            const query: full.ContactsGetContacts = .{ .hash = 0 };
            return contacts.decodeList(try self.callResult(query, output, until));
        }

        /// Telegram's server search is not a local address-book filter.
        pub fn searchContacts(
            self: *Self,
            options: contacts.Search,
            output: []u8,
            until: u64,
        ) !full.ContactsFound {
            _ = try self.requireUser();
            const query = try options.request();
            return contacts.decodeSearch(try self.callResult(query, output, until));
        }

        pub fn addContact(self: *Self, options: contacts.Add, until: u64) !void {
            const own_id = try self.requireUser();
            _ = try self.updateResult(try options.request(own_id), until);
        }

        /// Removes only the specified contact entries, not their conversations.
        pub fn deleteContacts(self: *Self, users: []const InputPeer, until: u64) !void {
            const own_id = try self.requireUser();
            var storage: [100]full.InputUser = undefined;
            const query = try contacts.deleteRequest(users, own_id, &storage);
            _ = try self.updateResult(query, until);
        }

        /// Basic groups include their participant list here when visible. For
        /// supergroups and channels use getMembers for separate pages.
        pub fn getChatInfo(
            self: *Self,
            peer: InputPeer,
            output: []u8,
            until: u64,
        ) !full.MessagesChatFull {
            _ = try self.ready();
            const body = switch (peer) {
                .chat => |id| blk: {
                    try peers.validate(peer);
                    const query: full.MessagesGetFullChat = .{ .chat_id = id };
                    break :blk try self.callResult(query, output, until);
                },
                .channel => blk: {
                    const query: full.ChannelsGetFullChannel = .{
                        .channel = try peers.inputChannel(peer),
                    };
                    break :blk try self.callResult(query, output, until);
                },
                else => return error.InvalidPeer,
            };
            return groups.decodeInfo(body, peer);
        }

        pub fn getMembers(
            self: *Self,
            options: groups.Members,
            output: []u8,
            until: u64,
        ) !groups.Page {
            _ = try self.ready();
            const body = try self.callResult(try options.request(), output, until);
            return groups.Page.decode(body, options);
        }

        pub fn getMember(
            self: *Self,
            channel: InputPeer,
            participant: InputPeer,
            output: []u8,
            until: u64,
        ) !full.ChannelsChannelParticipant {
            const account = try self.ready();
            const query = try groups.memberRequest(channel, participant);
            const body = try self.callResult(query, output, until);
            return groups.decodeMember(body, participant, account.id());
        }

        /// Inspect an invitation without requesting membership. Never fetches URLs.
        pub fn checkInvite(
            self: *Self,
            link: []const u8,
            output: []u8,
            until: u64,
        ) !full.ChatInvite {
            _ = try self.requireUser();
            const query: full.MessagesCheckChatInvite = .{ .hash = try invites.hash(link) };
            return full.ChatInvite.decode(try self.callResult(query, output, until), .{});
        }

        /// Creates a new private link. Do not log output or retry an ambiguous RPC.
        pub fn exportInvite(
            self: *Self,
            options: invites.Export,
            output: []u8,
            until: u64,
        ) !@FieldType(full.ExportedChatInvite, "chatInviteExported") {
            _ = try self.ready();
            const query = try options.request();
            if (options.expire_date) |expiry| {
                if (expiry <= try self.serverSeconds()) return error.InvalidExpireDate;
            }
            return invites.decodeExport(try self.callResult(query, output, until));
        }

        pub fn joinChannel(self: *Self, channel: InputPeer, until: u64) !driver.JoinOutcome {
            _ = try self.requireUser();
            const query = try invites.joinRequest(channel);
            return self.client.callJoin(query, until) catch |err| return self.rpcFailed(err);
        }

        pub fn joinInvite(self: *Self, link: []const u8, until: u64) !driver.JoinOutcome {
            _ = try self.requireUser();
            const query: full.MessagesImportChatInvite = .{ .hash = try invites.hash(link) };
            return self.client.callJoin(query, until) catch |err| return self.rpcFailed(err);
        }

        /// Leave as the authenticated account, without revoking chat history.
        pub fn leaveChat(self: *Self, peer: InputPeer, until: u64) !void {
            _ = try self.ready();
            switch (peer) {
                .chat => |id| {
                    try peers.validate(peer);
                    _ = try self.updateResult(full.MessagesDeleteChatUser{
                        .flags = 0,
                        .chat_id = id,
                        .user_id = .{ .inputUserSelf = .{} },
                    }, until);
                },
                .channel => {
                    const channel = try peers.inputChannel(peer);
                    const query: full.ChannelsLeaveChannel = .{ .channel = channel };
                    _ = try self.updateResult(query, until);
                },
                else => return error.InvalidPeer,
            }
        }

        /// Replace, not patch, a channel or supergroup administrator's rights.
        pub fn editAdmin(self: *Self, options: permissions.Admin, until: u64) !void {
            const account = try self.ready();
            _ = try self.updateResult(try options.request(account.id()), until);
        }

        fn serverSeconds(self: *Self) !i64 {
            const rpc = if (self.client.rpc) |*rpc| rpc else return error.ConnectionNotReady;
            const local = try driver.wallTime(self.client.io);
            return (try rpc.session.serverNow(local)).unix_seconds;
        }

        /// Temporary restrictions use Unix seconds, not the monotonic RPC deadline.
        pub fn restrictMember(self: *Self, options: permissions.Restriction, until: u64) !void {
            const account = try self.ready();
            const query = try options.request(account.id(), try self.serverSeconds());
            _ = try self.updateResult(query, until);
        }

        /// Read one topic page. Returned vectors borrow output.
        pub fn getForumTopics(
            self: *Self,
            options: community.Topics,
            output: []u8,
            until: u64,
        ) !full.MessagesForumTopics {
            _ = try self.requireUser();
            const query = try options.request();
            return options.decode(try self.callResult(query, output, until));
        }

        /// Require a topic ID correlated with the caller's random ID.
        pub fn createForumTopic(self: *Self, options: community.CreateTopic, until: u64) !i32 {
            _ = try self.ready();
            const updates = try self.updateResult(try options.request(), until);
            // Short text receipts do not carry a random ID or identify a topic.
            if (updates == .short_sent_message) return error.SendOutcomeUnknown;
            return confirmedId(updates, options.random_id);
        }

        pub fn editForumTopic(self: *Self, options: community.EditTopic, until: u64) !void {
            _ = try self.ready();
            _ = try self.updateResult(try options.request(), until);
        }

        /// Delete a non-General topic and its history. Return the server's offset
        /// to the caller without automatically repeating a destructive request.
        pub fn deleteForumTopic(
            self: *Self,
            peer: InputPeer,
            topic_id: i32,
            until: u64,
        ) !full.MessagesAffectedHistory {
            _ = try self.ready();
            const query = try community.deleteTopicRequest(peer, topic_id);
            var result: [16]u8 = undefined;
            const body = try self.callResult(query, &result, until);
            return @import("receipts.zig").affectedHistory(body);
        }

        /// Pending applicants only. Keep output alive while reading the page.
        pub fn getJoinRequests(
            self: *Self,
            options: community.JoinRequests,
            output: []u8,
            until: u64,
        ) !full.MessagesChatInviteImporters {
            _ = try self.requireUser();
            const query = try options.request();
            return options.decode(try self.callResult(query, output, until));
        }

        pub fn decideJoinRequest(self: *Self, decision: community.JoinDecision, until: u64) !void {
            const identity_value = try self.ready();
            _ = try self.updateResult(try decision.request(identity_value.id()), until);
        }

        /// Newest events first. Returned events and side tables borrow output.
        pub fn getAdminLog(
            self: *Self,
            options: community.AdminLog,
            output: []u8,
            until: u64,
        ) !full.ChannelsAdminLogResults {
            _ = try self.requireUser();
            const query = try options.request();
            return options.decode(try self.callResult(query, output, until));
        }

        /// Replace group restrictions for ordinary members. True forbids an action.
        pub fn setDefaultPermissions(
            self: *Self,
            options: community.DefaultPermissions,
            until: u64,
        ) !void {
            _ = try self.ready();
            _ = try self.updateResult(try options.request(), until);
        }

        /// User-only, one page per call. Keep output unchanged while using its vectors.
        pub fn getDialogs(
            self: *Self,
            options: dialogs.Options,
            output: []u8,
            until: u64,
        ) !dialogs.Page {
            _ = try self.requireUser();
            const body = try self.callResult(try options.request(), output, until);
            return dialogs.Page.decode(body, options);
        }

        /// Move 1..100 distinct chats to the archive or back to the main list.
        pub fn archiveDialogs(
            self: *Self,
            targets: []const InputPeer,
            archived: bool,
            until: u64,
        ) !void {
            const own_id = try self.requireUser();
            var storage: [dialogs.max_batch]full.InputFolderPeer = undefined;
            const query = try dialogs.archiveRequest(targets, archived, own_id, &storage);
            _ = try self.updateResult(query, until);
        }

        /// Pin or unpin a conversation in its current list.
        pub fn toggleDialogPin(self: *Self, peer: InputPeer, pinned: bool, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try dialogs.pinRequest(peer, pinned), until);
        }

        /// All vectors borrow output. The returned state does not advance follow().
        pub fn getPinnedDialogs(
            self: *Self,
            folder: dialogs.Folder,
            output: []u8,
            until: u64,
        ) !full.MessagesPeerDialogs {
            _ = try self.requireUser();
            const query: full.MessagesGetPinnedDialogs = .{ .folder_id = @backingInt(folder) };
            const body = try self.callResult(query, output, until);
            return full.MessagesPeerDialogs.decode(body, zmt.api.messages.response_limits);
        }

        /// Order existing pins without forcing omitted conversations to be unpinned.
        pub fn reorderPinnedDialogs(
            self: *Self,
            folder: dialogs.Folder,
            ordered: []const InputPeer,
            until: u64,
        ) !bool {
            const own_id = try self.requireUser();
            var storage: [dialogs.max_batch]full.InputDialogPeer = undefined;
            const query = try dialogs.orderRequest(folder, ordered, own_id, &storage);
            return self.boolResult(query, until);
        }

        /// Includes ordinary, default and shared folders. Keep output unchanged.
        pub fn getDialogFilters(self: *Self, output: []u8, until: u64) !full.MessagesDialogFilters {
            _ = try self.requireUser();
            const query: full.MessagesGetDialogFilters = .{};
            return filters.decode(try self.callResult(query, output, until));
        }

        /// Create or fully replace an ordinary folder. No implicit fetch or merge.
        pub fn updateDialogFilter(self: *Self, filter: filters.Filter, until: u64) !bool {
            const query: filters.Update = .{ .filter = filter, .own_id = try self.requireUser() };
            return self.boolResult(query, until);
        }

        /// Pass the ID of an ordinary folder obtained with filters.customId.
        pub fn deleteDialogFilter(self: *Self, id: i32, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try filters.deleteRequest(id), until);
        }

        /// Submit the desired folder order in a single request.
        pub fn reorderDialogFilters(self: *Self, ids: []const i32, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(filters.Order{ .ids = ids }, until);
        }

        /// Save a nonempty text draft. Clearing requires a separate explicit call.
        pub fn saveDraft(self: *Self, draft: drafts.Save, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try draft.request(), until);
        }

        pub fn clearDraft(self: *Self, peer: InputPeer, top_msg_id: ?i32, until: u64) !bool {
            _ = try self.requireUser();
            return self.boolResult(try drafts.clearRequest(peer, top_msg_id), until);
        }

        /// Deliver the returned drafts through on_updates and on_draft before ACK.
        pub fn getAllDrafts(self: *Self, until: u64) !void {
            _ = try self.requireUser();
            _ = try self.updateResult(full.MessagesGetAllDrafts{}, until);
        }

        /// Mark incoming messages through a positive, inclusive message ID as read.
        /// A user account receives account pts or a channel Bool, never a cursor commit.
        pub fn readHistory(
            self: *Self,
            peer: InputPeer,
            max_id: i32,
            until: u64,
        ) !read_state.HistoryResult {
            _ = try self.requireUser();
            const request: read_state.History = .{ .peer = peer, .max_id = max_id };
            var output: [12]u8 = undefined;
            const body = try self.callResult(request, &output, until);
            return request.decode(body);
        }

        /// Read a single thread through max_id. For channel comments use the
        /// linked discussion group and the thread root ID in that group.
        pub fn readDiscussion(
            self: *Self,
            peer: InputPeer,
            root_id: i32,
            max_id: i32,
            until: u64,
        ) !bool {
            _ = try self.requireUser();
            const query = try read_state.discussionRequest(peer, root_id, max_id);
            return self.boolResult(query, until);
        }

        /// Set or clear the manual unread marker independently of the read boundary.
        pub fn markDialogUnread(
            self: *Self,
            peer: InputPeer,
            unread: bool,
            until: u64,
        ) !bool {
            _ = try self.requireUser();
            return self.boolResult(try read_state.unreadRequest(peer, unread), until);
        }

        fn affectedHistory(self: *Self, query: anytype, until: u64) !full.MessagesAffectedHistory {
            var output: [16]u8 = undefined;
            const body = try self.callResult(query, &output, until);
            return read_state.decodeAffected(body);
        }

        /// Mark mentions in one dialog or forum topic. A positive offset means work remains.
        pub fn readMentions(
            self: *Self,
            scope: read_state.Scope,
            until: u64,
        ) !full.MessagesAffectedHistory {
            _ = try self.requireUser();
            return self.affectedHistory(try scope.mentions(), until);
        }

        /// Mark reactions as seen without changing the selection. One RPC per call.
        pub fn readReactions(
            self: *Self,
            scope: read_state.Scope,
            until: u64,
        ) !full.MessagesAffectedHistory {
            _ = try self.requireUser();
            return self.affectedHistory(try scope.reactions(), until);
        }

        /// Read notification overrides for a dialog or forum topic. Sound strings borrow output.
        pub fn getNotifySettings(
            self: *Self,
            target: notifications.Target,
            output: []u8,
            until: u64,
        ) !full.PeerNotifySettings {
            _ = try self.requireUser();
            const body = try self.callResult(try target.request(), output, until);
            return notifications.decode(body);
        }

        /// Send one settings object. No implicit fetch, merge or retry.
        pub fn updateNotifySettings(
            self: *Self,
            target: notifications.Target,
            settings: notifications.Settings,
            until: u64,
        ) !bool {
            _ = try self.requireUser();
            const query = try notifications.updateRequest(target, settings);
            return self.boolResult(query, until);
        }

        /// Fetch older messages without changing the live update cursor. The
        /// returned vectors borrow output; page.next is independent of it.
        pub fn getHistory(
            self: *Self,
            options: history.Options,
            output: []u8,
            until: u64,
        ) !history.Page {
            const user_id = try self.requireUser();
            const body = try self.callResult(try options.request(), output, until);
            return history.Page.decode(body, options, user_id);
        }

        /// Read 1..100 distinct IDs as a Bot or user. The server can return a
        /// subset in any order. Keep IDs disjoint from the borrowed result buffer.
        pub fn getMessages(
            self: *Self,
            request: lookup.Request,
            output: []u8,
            until: u64,
        ) !lookup.Result {
            _ = try self.ready();
            if (zmt.mtproto.incoming.overlaps(std.mem.sliceAsBytes(request.ids), output))
                return error.AliasedBuffers;
            const body = try self.callResult(request, output, until);
            return lookup.decode(body, request);
        }

        /// User-only dialog search. Keep the original query alive across pages
        /// and separate from output, which backs the returned vectors.
        pub fn searchMessages(
            self: *Self,
            options: history.Search,
            output: []u8,
            until: u64,
        ) !history.SearchPage {
            const user_id = try self.requireUser();
            if (zmt.mtproto.incoming.overlaps(options.query, output)) return error.AliasedBuffers;
            const body = try self.callResult(try options.request(), output, until);
            return history.SearchPage.decode(body, options, user_id);
        }

        /// User-only thread pagination. Set discussion_id for comments stored
        /// in a linked group. The returned vectors borrow output.
        pub fn getReplies(
            self: *Self,
            options: history.Replies,
            output: []u8,
            until: u64,
        ) !history.RepliesPage {
            const user_id = try self.requireUser();
            const body = try self.callResult(try options.request(), output, until);
            return history.RepliesPage.decode(body, options, user_id);
        }

        /// Start live delivery on this connection. The baseline is not a cursor
        /// commit; recovering missed updates is the application's responsibility.
        pub fn startUpdates(self: *Self, until: u64) !messages.State {
            _ = try self.ready();
            defer std.crypto.secureZero(u8, &self.scratch);
            const result = try self.callResult(messages.GetState{}, &self.scratch, until);
            const baseline = try messages.State.decode(result, .{});
            self.subscribed = true;
            return baseline;
        }

        /// Drive global and configured channel recovery on the owning thread. No business
        /// operation is retried. After a stream error, close before reusing the session.
        pub fn follow(self: *Self, options: follower.Options, until: u64) !messages.State {
            // A nested call must not reset the active listener's counters.
            if (self.client.notification_active) return error.NotificationReentry;
            if (options.stats) |stats| stats.* = .{};
            const account = try self.ready();
            try options.validate(self.api_id, account == .bot);
            // Competing writers must fail before cursor reads or stream I/O.
            // Reconnects replace the transport, so own the lock here.
            const store: cursors.Store = .{ .io = self.client.io, .dir = options.dir };
            const writer = try store.lockWriter();
            defer writer.close(store.io);
            errdefer self.phase = .closing;
            var local_stats: follower.Stats = .{};
            var active = options;
            if (active.progress != null and active.stats == null) active.stats = &local_stats;
            return follower.run(self, active, until, resumeBot);
        }

        /// Consume one frame; null means no frame arrived by the deadline.
        pub fn poll(self: *Self, until: u64) !?usize {
            _ = try self.ready();
            if (!self.subscribed) return error.UpdatesNotStarted;
            return self.client.pollUpdates(until) catch |err| return self.rpcFailed(err);
        }

        /// Returns the confirmed Telegram message ID. No automatic retries.
        /// A transport or callback failure does not prove the send was rejected.
        pub fn sendText(self: *Self, message: messages.SendMessage, until: u64) !i32 {
            return self.send(message, null, until);
        }

        /// Reply to a message in the destination dialog. No quoting or cross-peer fallback.
        pub fn replyText(
            self: *Self,
            reply_to_id: i32,
            message: messages.SendMessage,
            until: u64,
        ) !i32 {
            return self.send(message, reply_to_id, until);
        }

        fn send(
            self: *Self,
            message: messages.SendMessage,
            reply_to_id: ?i32,
            until: u64,
        ) !i32 {
            _ = try self.ready();
            try peers.validate(message.peer);
            if (reply_to_id) |id| {
                if (id <= 0) return error.InvalidMessageId;
            }
            if (message.random_id == 0) return error.InvalidRandomId;
            try peers.validateText(message.message);
            const value = try self.updateResult(try message.query(reply_to_id), until);
            return confirmedId(value, message.random_id);
        }

        /// Send formatted text or a reply. Only bots can attach an inline keyboard.
        pub fn sendRichText(self: *Self, message: rich.Send, until: u64) !i32 {
            const account = try self.ready();
            if (message.keyboard.len != 0 and account != .bot) return error.BotAccountRequired;
            var storage: rich.Storage = .{};
            const value = try self.updateResult(try message.query(&storage), until);
            return confirmedId(value, message.random_id);
        }

        /// Schedule against server Unix seconds. The returned ID belongs to
        /// the scheduled queue and can change when Telegram publishes the message.
        pub fn scheduleText(self: *Self, message: rich.Send, date: i32, until: u64) !i32 {
            _ = try self.requireUser();
            if (message.keyboard.len != 0) return error.BotAccountRequired;
            var storage: rich.Storage = .{};
            var query = try message.query(&storage);
            try rich.validateSchedule(date, try self.serverSeconds());
            query.flags |= 1 << 10;
            query.schedule_date = date;
            return confirmedId(try self.updateResult(query, until), message.random_id);
        }

        /// The queue is ordered by publication date, not by descending ID.
        pub fn getScheduledHistory(
            self: *Self,
            peer: InputPeer,
            output: []u8,
            until: u64,
        ) !history.Result {
            const own_id = try self.requireUser();
            try peers.validate(peer);
            const query: full.MessagesGetScheduledHistory = .{ .peer = peer.toTl(), .hash = 0 };
            const body = try self.callResult(query, output, until);
            return history.scheduled(body, peer, own_id);
        }

        pub fn sendScheduledMessages(
            self: *Self,
            peer: InputPeer,
            ids: []const i32,
            until: u64,
        ) !void {
            _ = try self.requireUser();
            const query: full.MessagesSendScheduledMessages = .{
                .peer = peer.toTl(),
                .id = try scheduledIds(peer, ids),
            };
            _ = try self.updateResult(query, until);
        }

        pub fn deleteScheduledMessages(
            self: *Self,
            peer: InputPeer,
            ids: []const i32,
            until: u64,
        ) !void {
            _ = try self.requireUser();
            const query: full.MessagesDeleteScheduledMessages = .{
                .peer = peer.toTl(),
                .id = try scheduledIds(peer, ids),
            };
            _ = try self.updateResult(query, until);
        }

        fn scheduledIds(peer: InputPeer, ids: []const i32) !full.Vector(i32) {
            try peers.validate(peer);
            try (lookup.Request{ .ids = ids }).validate();
            return full.Vector(i32).fromSlice(ids, .{});
        }

        pub fn sendPoll(self: *Self, request: polls.Send, until: u64) !i32 {
            _ = try self.ready();
            return confirmedId(try self.updateResult(request, until), request.random_id);
        }

        /// Pass the server's opaque option bytes. An empty list withdraws a vote.
        pub fn sendVote(self: *Self, vote: zmt.interactions.Vote, until: u64) !void {
            _ = try self.requireUser();
            try peers.validate(vote.peer);
            if (vote.options.len > 12) return error.LengthLimit;
            for (vote.options, 0..) |option, i| {
                for (vote.options[0..i]) |prior| {
                    if (std.mem.eql(u8, option, prior)) return error.DuplicatePollOption;
                }
            }
            _ = try self.updateResult(vote, until);
        }

        /// Results arrive through on_poll and on_updates.
        pub fn refreshPoll(
            self: *Self,
            query: zmt.interactions.GetPollResults,
            until: u64,
        ) !void {
            _ = try self.requireUser();
            try peers.validate(query.peer);
            _ = try self.updateResult(query, until);
        }

        pub fn closePoll(self: *Self, query: zmt.interactions.ClosePoll, until: u64) !void {
            _ = try self.ready();
            try peers.validate(query.peer);
            if (query.poll.id == 0 or query.poll.closed) return error.InvalidPoll;
            _ = try self.updateResult(query, until);
        }

        /// Replace the account's ordinary reactions. An empty selection clears them.
        /// RPC updates reach the handlers before ACK. Never replay an uncertain write.
        pub fn sendReaction(self: *Self, request: reactions.Send, until: u64) !void {
            _ = try self.ready();
            _ = try self.updateResult(request, until);
        }

        /// Request snapshots for one dialog. Consume them in on_reaction or on_updates.
        /// The server can omit IDs, and unrelated updates can arrive during the call.
        pub fn refreshReactions(self: *Self, peer: InputPeer, ids: []const i32, until: u64) !void {
            _ = try self.requireUser();
            _ = try self.updateResult(try reactions.refreshRequest(peer, ids), until);
        }

        /// Read visible reactions as a user. The page and next offset borrow output.
        /// Pass next directly to reuse output. Keep the emoji filter separate and alive.
        pub fn getMessageReactions(
            self: *Self,
            options: reactions.List,
            output: []u8,
            until: u64,
        ) !reactions.Page {
            _ = try self.requireUser();
            const query = try options.request();
            if (options.filter) |filter| {
                if (filter == .emoji and zmt.mtproto.incoming.overlaps(filter.emoji, output))
                    return error.AliasedBuffers;
            }

            // The request is encoded before the first receive. The progress check
            // after that receive still needs the original cursor.
            var saved: [reactions.max_offset_bytes]u8 = undefined;
            var previous = options;
            if (zmt.mtproto.incoming.overlaps(options.offset, output)) {
                const offset = saved[0..options.offset.len];
                @memcpy(offset, options.offset);
                previous.offset = offset;
            }
            const body = try self.callResult(query, output, until);
            return reactions.Page.decode(body, previous);
        }

        /// Pin a single message. Only a user can pin privately in a one-to-one dialog.
        pub fn pinMessage(self: *Self, options: activity.Pin, until: u64) !void {
            const account = try self.ready();
            if (options.local_only) {
                if (account == .bot) return error.UserAccountRequired;
                if (options.peer == .user and options.peer.user.id == account.user)
                    return error.InvalidPeer;
            }
            _ = try self.updateResult(try options.request(), until);
        }

        /// Unpin only the specified message, leaving other pins untouched.
        pub fn unpinMessage(self: *Self, peer: InputPeer, message_id: i32, until: u64) !void {
            _ = try self.ready();
            _ = try self.updateResult(try activity.unpinRequest(peer, message_id), until);
        }

        /// Send one transient status and return Telegram's Bool. No automatic refresh.
        pub fn sendChatAction(self: *Self, options: activity.ChatAction, until: u64) !bool {
            _ = try self.ready();
            return self.boolResult(try options.request(), until);
        }

        /// Confirm the edit by dialog and message ID, not just RPC success.
        pub fn editMessage(self: *Self, request: edit.Request, until: u64) !i32 {
            const account = try self.ready();
            if (request.keyboard != null and account != .bot) return error.BotAccountRequired;
            var storage: rich.Storage = .{};
            const query = try request.withMarkup(&storage);
            const value = try self.updateResult(query, until);
            return request.confirm(value, account.id());
        }

        /// Supply one stable random ID per message. Input slices must remain
        /// unchanged through callbacks. An ambiguous result is never retried.
        pub fn forwardMessages(
            self: *Self,
            request: forward.Request,
            until: u64,
        ) !forward.Receipt {
            _ = try self.ready();
            const value = try self.updateResult(try request.query(), until);
            return forward.confirm(value, request.random_ids);
        }

        /// Account deletion is not scoped to a chat. Channel and supergroup deletion
        /// requires a channel reference. The receipt does not commit a cursor.
        pub fn deleteMessages(
            self: *Self,
            request: delete.Request,
            until: u64,
        ) !full.MessagesAffectedMessages {
            _ = try self.ready();
            var output: [12]u8 = undefined;
            const body = try self.callResult(request, &output, until);
            return delete.decode(body);
        }

        /// Lazily pool auxiliary DC connections until close. The verified main
        /// connection stays in place for callbacks, snapshots and other RPCs.
        fn transferRouter(self: *Self, account: Identity, control: files.Control) !*MediaRouter {
            try control.check(self);
            if (self.media_router) |router| {
                router.failure = null;
                self.media_operation = true;
                return router;
            }
            const allocator = std.heap.page_allocator;
            const router = try allocator.create(MediaRouter);
            errdefer allocator.destroy(router);
            router.* = try MediaRouter.init(allocator, &self.client, .{
                .api_id = self.api_id,
                .account_id = account.id(),
                .session_bound = true,
                .stop = self.client.stop,
            });
            self.media_router = router;
            self.media_operation = true;
            return router;
        }

        fn finishTransfer(self: *Self, router: *MediaRouter) void {
            if (router.notifications_pending) {
                self.client.notifications_pending = true;
                router.notifications_pending = false;
            }
            // The durable journal intentionally masks an ambiguous send error.
            // A terminal control failure must still invalidate this session.
            if (self.client.broken or self.client.last_rpc_error == 401) self.phase = .closing;
        }

        fn sendItems(
            self: *Self,
            account: Identity,
            options: media.Options,
            items: []const media.Item,
            until: u64,
        ) !forward.Receipt {
            const control: files.Control = .{ .deadline = until, .cancel = self.client.stop };
            const router = try self.transferRouter(account, control);
            defer self.finishTransfer(router);
            return media.send(
                router,
                self.client.io,
                router.allocator,
                self.client.key.?.dc,
                transferBinding(self.api_id, account, options.peer),
                options,
                items,
                control,
            );
        }

        /// Keep the source open and the state directory private. Use a fresh
        /// directory for each new send; reuse it only to resume the same intent.
        pub fn sendPhoto(
            self: *Self,
            options: media.Options,
            item: media.Item,
            until: u64,
        ) !i32 {
            const account = try self.ready();
            if (item.kind != .photo) return error.InvalidMedia;
            const receipt = try self.sendItems(account, options, &.{item}, until);
            return receipt.ids()[0];
        }

        pub fn sendDocument(
            self: *Self,
            options: media.Options,
            item: media.Item,
            until: u64,
        ) !i32 {
            const account = try self.ready();
            if (item.kind != .document) return error.InvalidMedia;
            const receipt = try self.sendItems(account, options, &.{item}, until);
            return receipt.ids()[0];
        }

        pub fn sendVoice(
            self: *Self,
            options: media.Options,
            item: media.Item,
            until: u64,
        ) !i32 {
            const account = try self.ready();
            if (item.kind != .voice) return error.InvalidMedia;
            const receipt = try self.sendItems(account, options, &.{item}, until);
            return receipt.ids()[0];
        }

        pub fn sendVideo(
            self: *Self,
            options: media.Options,
            item: media.Item,
            until: u64,
        ) !i32 {
            const account = try self.ready();
            if (item.kind != .video) return error.InvalidMedia;
            const receipt = try self.sendItems(account, options, &.{item}, until);
            return receipt.ids()[0];
        }

        /// All items share one send journal. IDs in the receipt follow input order.
        pub fn sendAlbum(
            self: *Self,
            options: media.Options,
            items: []const media.Item,
            until: u64,
        ) !forward.Receipt {
            const account = try self.ready();
            if (items.len < 2 or items.len > 10) return error.InvalidAlbumSize;
            return self.sendItems(account, options, items, until);
        }

        /// Borrow the source metadata and directory handles until return.
        /// Resume interrupted downloads with the same directories and target.
        pub fn downloadMedia(
            self: *Self,
            options: download.Options,
            until: u64,
        ) !files.DownloadState {
            const account = try self.ready();
            const control: files.Control = .{ .deadline = until, .cancel = self.client.stop };
            const router = try self.transferRouter(account, control);
            defer self.finishTransfer(router);
            return download.download(
                router,
                self.client.io,
                router.allocator,
                transferBinding(self.api_id, account, null),
                options,
                control,
            );
        }

        pub fn heartbeat(self: *Self) !void {
            _ = try self.ready();
            try self.client.heartbeat();
        }

        /// Does not log out. On failure retain both loop and session and retry
        /// close before freeing storage. After success another connect is valid.
        pub fn close(self: *Self) !void {
            if (self.client.notification_active) return error.NotificationReentry;
            self.phase = .closing;
            if (self.media_router) |router| {
                try router.close();
                router.allocator.destroy(router);
                self.media_router = null;
                self.media_operation = false;
            }
            self.api_id = 0;
            self.account = null;
            self.subscribed = false;
            self.login.clear();
            std.crypto.secureZero(u8, &self.scratch);
            self.client.notification_context = null;
            self.client.on_notification = null;
            try self.client.close();
            try self.client.reinitialize();
            self.login = .{};
            self.phase = .idle;
        }
    };
}

test "transfer bindings isolate accounts, methods and destinations, not refreshed hashes" {
    const user: Identity = .{ .user = 9 };
    var peer: messages.InputPeer = .{ .user = .{ .id = 8, .access_hash = -1 } };
    const original = transferBinding(123, user, peer);
    peer.user.access_hash = -2;
    try std.testing.expectEqualSlices(u8, &original, &transferBinding(123, user, peer));
    for ([_][32]u8{
        transferBinding(123, user, null),
        transferBinding(124, user, peer),
        transferBinding(123, .{ .bot = 9 }, peer),
        transferBinding(123, .{ .user = 10 }, peer),
        transferBinding(123, user, .{ .chat = 8 }),
        transferBinding(123, user, .{ .channel = .{ .id = 8, .access_hash = -2 } }),
    }) |other| try std.testing.expect(!std.mem.eql(u8, &original, &other));
}

test "send confirmation requires a matching consistent message id" {
    try std.testing.expectError(error.EntropyUnavailable, newRandomId(std.Io.failing));
    try std.testing.expectError(error.SendOutcomeUnknown, confirmedId(.too_long, 77));
    const update: Updates = .{ .short = .{
        .update = .{ .message_id = .{ .id = 12, .random_id = 77 } },
        .date = 1,
    } };
    try std.testing.expectEqual(@as(i32, 12), try confirmedId(update, 77));
    try std.testing.expectError(error.SendOutcomeUnknown, confirmedId(update, 78));
    var bytes: [128]u8 = undefined;
    var w: zmt.tl.Writer = .{ .output = &bytes };
    try w.writeInt(u32, 0x74ae4240);
    try w.writeVectorHeader(2);
    for ([_]i32{ 11, 12 }) |id| {
        try w.writeInt(u32, 0x4e90bfd6);
        try w.writeInt(i32, id);
        try w.writeInt(i64, 77);
    }
    try w.writeVectorHeader(0);
    try w.writeVectorHeader(0);
    try w.writeInt(i32, 1);
    try w.writeInt(i32, 1);
    const batch = try Updates.decode(try w.written(), .{});
    try std.testing.expectError(error.ConflictingSendResult, confirmedId(batch, 77));
    try std.testing.expectError(error.SendOutcomeUnknown, confirmedId(batch, 78));
}
