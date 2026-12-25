//! One-shot media acceptance check. Only generated files leave the machine.
const std = @import("std");
const zmt = @import("zmtproto");
const sdk = @import("zmtproto_mox");
const samples = @import("media_samples.zig");
const updates = zmt.api.updates;
const second = std.time.ns_per_s;
const Dir = std.Io.Dir;

pub const Scenario = enum { media, album };
const Incoming = struct { sender: i64, id: i32 };

pub const Trigger = struct {
    command: []const u8,
    incoming: ?Incoming = null,

    pub fn receive(context: ?*anyopaque, text: sdk.events.Text) !void {
        const self: *Trigger = @ptrCast(@alignCast(context.?));
        if (self.incoming != null or text.id <= 0 or text.edited or text.outgoing) return;
        if (text.peer != .user) return;
        const sender = text.sender orelse return;
        if (sender != .user or sender.user <= 0 or sender.user != text.peer.user) return;
        if (std.mem.eql(u8, text.text, self.command)) {
            self.incoming = .{ .sender = sender.user, .id = text.id };
        }
    }
};

fn waitForTrigger(session: *sdk.Session, io: std.Io, scenario: Scenario) !Incoming {
    var nonce: [5]u8 = undefined;
    try io.randomSecure(&nonce);
    var buffer: [16]u8 = undefined;
    const command = try std.fmt.bufPrint(&buffer, "{s}-{s}", .{
        @tagName(scenario), std.fmt.bytesToHex(nonce, .lower),
    });
    var trigger: Trigger = .{ .command = command };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{ .context = &trigger, .on_text = Trigger.receive };
    const seconds: u64 = if (scenario == .album) 1800 else 600;
    const until = session.now() +| seconds * second;
    var heartbeat = session.now() +| 30 * second;
    std.debug.print("Media probe ready. Private test command ({d} s): {s}\n", .{ seconds, command });
    while (session.now() < until) {
        _ = try session.poll(@min(until, heartbeat));
        if (trigger.incoming) |incoming| return incoming;
        if (session.now() >= until) break;
        if (session.now() >= heartbeat) {
            try session.heartbeat();
            heartbeat = session.now() +| 30 * second;
        }
    }
    return error.MediaTriggerTimeout;
}

// Update views expire before sendDocument returns its confirmed ID. Own just
// the document location, then require the receipt to match before downloading.
const Capture = struct {
    target: i64,
    id: ?i32 = null,
    source: sdk.download.Source = undefined,
    reference: [4096]u8 = undefined,

    fn receive(context: ?*anyopaque, envelope: updates.Updates) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        switch (envelope) {
            .short_sent_message => |sent| {
                if (sent.out and sent.ttl_period == null) try self.record(sent.id, sent.media);
            },
            .short => |short| try self.observe(short.update),
            .updates, .combined => |container| {
                var it = container.updates.iterator();
                while (try it.next()) |update| try self.observe(update);
            },
            else => {},
        }
    }

    fn observe(self: *Capture, update: updates.Update) !void {
        if (update != .new_message or update.new_message.message != .media) return;
        const message = update.new_message.message.media;
        if (!message.out or message.peer_id != .user or message.peer_id.user != self.target or
            message.noforwards or message.restriction_reason != null or message.ttl_period != null)
            return;
        try self.record(message.id, message.media);
    }

    fn record(self: *Capture, id: i32, media: ?updates.Media) !void {
        const value = try (media orelse return).value();
        if (value != .messageMediaDocument) return;
        var source = try sdk.download.Source.fromMedia(value);
        if (source.size != samples.document_size or id <= 0) return;
        if (self.id != null and self.id != id) return error.ConflictingMediaReceipts;
        const file = &source.location.inputDocumentFileLocation;
        const copy = self.reference[0..file.file_reference.len];
        @memcpy(copy, file.file_reference);
        file.file_reference = copy;
        self.source = source;
        self.id = id;
    }

    fn confirmed(self: *const Capture, id: i32) !sdk.download.Source {
        if (id <= 0 or self.id != id) return error.MissingDocumentReceipt;
        return self.source;
    }
};

pub fn privateDir(io: std.Io, parent: Dir, name: []const u8) !Dir {
    const permissions: Dir.Permissions = if (@import("builtin").os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);
    try parent.createDir(io, name, permissions);
    errdefer parent.deleteDir(io, name) catch {};
    return parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
}

fn exchange(session: *sdk.Session, io: std.Io, root: Dir, id: i64) !void {
    const until = session.now() +| 120 * second;
    const peer = try session.resolveBotSender(id, until);
    const doc = try privateDir(io, root, "document");
    defer doc.close(io);
    const photo = try privateDir(io, root, "photo");
    defer photo.close(io);
    const state = try privateDir(io, root, "download");
    defer state.close(io);

    var capture: Capture = .{ .target = id };
    defer std.crypto.secureZero(u8, &capture.reference);
    const message_id = blk: {
        const previous = session.handlers;
        defer session.handlers = previous;
        session.handlers = .{ .context = &capture, .on_updates = Capture.receive };
        break :blk try samples.sendDocument(session, io, doc, peer, until);
    };
    std.debug.print("Document confirmed.\n", .{});
    const photo_id = try samples.sendPhoto(session, io, photo, peer, until);
    if (photo_id <= 0 or photo_id == message_id) return error.InvalidPhotoReceipt;
    std.debug.print("Photo confirmed.\n", .{});
    const result = try session.downloadMedia(.{
        .source = try capture.confirmed(message_id),
        .state_dir = state,
        .dir = root,
        .name = "roundtrip.txt",
        .expected_sha256 = samples.documentDigest(),
    }, until);
    if (result.done != samples.document_size) return error.IncompleteDownload;
    std.debug.print("Document verified: {d} bytes, SHA-256 matched.\n", .{result.done});
}

const edited_text = "zmtproto: edited test reply";

// Album and edit updates borrow the client's receive buffer. Keep only the
// identifiers needed to cross-check them against the RPC results.
const AlbumCheck = struct {
    command: Incoming,
    group: ?i64 = null,
    photos: [2]i32 = .{ 0, 0 },
    reply: ?i32 = null,
    edited: bool = false,

    fn receive(context: ?*anyopaque, envelope: updates.Updates) !void {
        const self: *AlbumCheck = @ptrCast(@alignCast(context.?));
        switch (envelope) {
            .short => |short| try self.observe(short.update),
            .updates, .combined => |batch| {
                var it = batch.updates.iterator();
                while (try it.next()) |item| try self.observe(item);
            },
            else => {},
        }
    }

    fn observe(self: *AlbumCheck, item: updates.Update) !void {
        const message = switch (item) {
            .new_message, .edit_message => |event| event.message,
            else => return,
        };
        const m = switch (message) {
            .text, .media => |value| value,
            else => return,
        };
        if (!m.out or m.peer_id != .user or m.peer_id.user != self.command.sender) return;
        if (item == .new_message and message == .media and self.reply == null) {
            const group = m.grouped_id orelse return;
            if (try (m.media orelse return).value() == .messageMediaPhoto)
                try self.recordPhoto(group, m.id);
        } else if (item == .edit_message and message == .text and m.id == self.reply) {
            const header = m.reply_to orelse return;
            if (header == .message and header.message.message_id == self.command.id and
                std.mem.eql(u8, m.message, edited_text)) self.edited = true;
        }
    }

    fn recordPhoto(self: *AlbumCheck, group: i64, id: i32) !void {
        if (group == 0 or id <= 0 or id == self.command.id or
            (self.group != null and self.group != group)) return error.InvalidAlbumGroup;
        self.group = group;
        if (std.mem.indexOfScalar(i32, &self.photos, id) != null) return;
        const slot = std.mem.indexOfScalar(i32, &self.photos, 0) orelse return error.InvalidAlbumGroup;
        self.photos[slot] = id;
    }

    fn confirmPhotos(self: AlbumCheck, ids: [2]i32) !void {
        if (self.photos[1] == 0 or ids[0] == ids[1]) return error.MissingAlbumReceipt;
        for (ids) |id| if (std.mem.indexOfScalar(i32, &self.photos, id) == null)
            return error.MissingAlbumReceipt;
    }

    fn setReply(self: *AlbumCheck, id: i32) !void {
        if (id <= 0 or self.reply != null or id == self.command.id or
            std.mem.indexOfScalar(i32, &self.photos, id) != null) return error.InvalidReplyReceipt;
        self.reply = id;
    }
};

fn albumExchange(session: *sdk.Session, io: std.Io, dir: Dir, command: Incoming) !void {
    const until = session.now() +| 120 * second;
    const peer = try session.resolveBotSender(command.sender, until);
    var check: AlbumCheck = .{ .command = command };
    const previous = session.handlers;
    defer session.handlers = previous;
    session.handlers = .{ .context = &check, .on_updates = AlbumCheck.receive };

    const photos = try samples.sendAlbum(session, io, dir, peer, until);
    try check.confirmPhotos(photos);
    std.debug.print("Album confirmed: two photos in one group.\n", .{});
    const reply = try session.replyText(command.id, .{
        .peer = peer,
        .message = "zmtproto: temporary test reply",
        .random_id = try sdk.newRandomId(io),
    }, until);
    try check.setReply(reply);
    std.debug.print("Temporary reply confirmed.\n", .{});
    const edited = try session.editMessage(.{ .peer = peer, .id = reply, .message = edited_text }, until);
    if (edited != reply or !check.edited) return error.UnverifiedReplyEdit;
    std.debug.print("Edit confirmed: reply target and new text verified.\n", .{});
    // Private message deletion has account scope. Never take an ID from the command.
    const result = try session.deleteMessages(.{
        .scope = .{ .account = .{ .revoke = true } },
        .ids = &.{reply},
    }, until);
    if (result.pts_count == 0) return error.DeletionNotConfirmed;
    std.debug.print("Temporary reply deletion acknowledged.\n", .{});
}

/// Run once after identity and baseline verification. Never resume a previous send.
pub fn run(session: *sdk.Session, io: std.Io, parent: Dir, scenario: Scenario) !void {
    const incoming = try waitForTrigger(session, io, scenario);
    std.debug.print("Private command received. Starting media check.\n", .{});
    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const name = "media-probe-" ++ std.fmt.bytesToHex(nonce, .lower);
    const dir = try privateDir(io, parent, name);
    const result = switch (scenario) {
        .media => exchange(session, io, dir, incoming.sender),
        .album => albumExchange(session, io, dir, incoming),
    };
    dir.close(io);
    try parent.deleteTree(io, name);
    try result;
}

test {
    _ = samples;
}

test "only the first matching incoming unedited private text selects a recipient" {
    var trigger: Trigger = .{ .command = "media-test" };
    var event: sdk.events.Text = .{
        .id = 1,
        .peer = .{ .user = 10 },
        .sender = .{ .user = 10 },
        .date = 1,
        .text = "media-old",
        .outgoing = false,
        .edited = false,
    };
    try Trigger.receive(&trigger, event);
    event.text = trigger.command;
    event.peer = .{ .chat = 10 };
    try Trigger.receive(&trigger, event);
    event.peer = .{ .user = 11 };
    try Trigger.receive(&trigger, event);
    event.peer = .{ .user = 10 };
    event.edited = true;
    try Trigger.receive(&trigger, event);
    event.edited = false;
    event.outgoing = true;
    try Trigger.receive(&trigger, event);
    try std.testing.expect(trigger.incoming == null);
    event.outgoing = false;
    try Trigger.receive(&trigger, event);
    event.id = 2;
    event.peer = .{ .user = 20 };
    event.sender = event.peer;
    try Trigger.receive(&trigger, event);
    try std.testing.expectEqualDeep(Incoming{ .sender = 10, .id = 1 }, trigger.incoming.?);
}

test "album receipts must be distinct, grouped and disjoint from the reply and private command" {
    var check: AlbumCheck = .{ .command = .{ .sender = 77, .id = 10 } };
    try std.testing.expectError(error.InvalidAlbumGroup, check.recordPhoto(5, 10));
    try check.recordPhoto(5, 12);
    try check.recordPhoto(5, 12);
    try std.testing.expectError(error.MissingAlbumReceipt, check.confirmPhotos(.{ 11, 12 }));
    try std.testing.expectError(error.InvalidAlbumGroup, check.recordPhoto(6, 11));
    try check.recordPhoto(5, 11);
    try check.confirmPhotos(.{ 11, 12 });
    try std.testing.expectError(error.MissingAlbumReceipt, check.confirmPhotos(.{ 12, 13 }));
    for ([_]i32{ 0, 10, 11, 12 }) |id| try std.testing.expectError(error.InvalidReplyReceipt, check.setReply(id));
    try check.setReply(13);
    try std.testing.expectError(error.InvalidReplyReceipt, check.setReply(14));
    try std.testing.expectEqual(@as(?i32, 13), check.reply);
}

test "only the outgoing edit of the temporary reply to the private challenge allows deletion" {
    const ids = zmt.api.constructor_ids;
    var check: AlbumCheck = .{ .command = .{ .sender = 77, .id = 10 }, .reply = 13 };
    for (0..6) |case| {
        var storage: [256]u8 = undefined;
        var w: zmt.tl.Writer = .{ .output = &storage };
        try w.writeInt(u32, ids.updateShort);
        try w.writeInt(u32, ids.updateEditMessage);
        try w.writeInt(u32, ids.message);
        try w.writeInt(u32, if (case == 0) 8 else 10);
        try w.writeInt(u32, 0);
        try w.writeInt(i32, if (case == 1) 14 else 13);
        try w.writeInt(u32, ids.peerUser);
        try w.writeInt(i64, if (case == 2) 78 else 77);
        try w.writeInt(u32, ids.messageReplyHeader);
        try w.writeInt(u32, 16);
        try w.writeInt(i32, if (case == 3) 9 else 10);
        try w.writeInt(i32, 1);
        try w.writeString(if (case == 4) "old" else edited_text);
        for (0..3) |_| try w.writeInt(i32, 1);
        try AlbumCheck.receive(&check, try updates.Updates.decode(try w.written(), .{}));
        try std.testing.expectEqual(case == 5, check.edited);
    }
}

test "only the matching send receipt exposes an owned document reference" {
    const full = zmt.api.full;
    const media: full.MessageMedia = .{ .messageMediaDocument = .{
        .flags = 1,
        .document = .{ .document = .{
            .flags = 0,
            .id = 22,
            .access_hash = -104,
            .file_reference = "sample",
            .date = 1,
            .mime_type = "text/plain",
            .size = samples.document_size,
            .dc_id = 5,
            .attributes = try full.Vector(full.DocumentAttribute).fromSlice(&.{}, .{}),
        } },
    } };
    var bytes: [256]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &bytes };
    try media.encode(&writer);
    var capture: Capture = .{ .target = 10 };
    const view: updates.Media = .{ .bytes = try writer.written(), .limits = .{} };
    try capture.record(8, view);
    try std.testing.expectError(error.ConflictingMediaReceipts, capture.record(9, view));
    @memset(&bytes, 0);
    try std.testing.expectError(error.MissingDocumentReceipt, capture.confirmed(9));
    const source = try capture.confirmed(8);
    try std.testing.expectEqualStrings("sample", source.location.inputDocumentFileLocation.file_reference);
}
