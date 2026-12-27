//! The next interaction must follow these user requests exactly. A Bot skips
//! every step, so any wire traffic from a locally denied call fails the test.
const std = @import("std");
const testing = std.testing;
const zmt = @import("zmtproto");
const full = zmt.api.full;
const Peer = zmt.api.messages.InputPeer;
const Writer = zmt.tl.Writer;

const user: Peer = .{ .user = .{ .id = 201, .access_hash = -78 } };
const channel: Peer = .{ .channel = .{ .id = 301, .access_hash = -302 } };
const targets = [_]Peer{ user, channel };
const order = [_]Peer{ channel, user };
const topic_id = 33;
const yes: u32 = 0x997275b5;
const no: u32 = 0xbc799737;

const Step = enum {
    archive,
    pin,
    pinned,
    reorder_pins,
    unpin,
    unarchive,
    put_filter,
    filters,
    reorder_filters,
    delete_filter,
    save,
    drafts,
    clear,
};
const steps = std.enums.values(Step);

pub fn count(bot: bool) usize {
    return if (bot) 0 else steps.len;
}

fn updates(writer: *Writer, item: full.Update) !void {
    try (full.Updates{ .updates = .{
        .updates = try full.Vector(full.Update).fromSlice(&.{item}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .date = 1006,
        .seq = 0,
    } }).encode(writer);
}

fn archive(body: []const u8, writer: *Writer, archived: bool) !void {
    const query = try full.FoldersEditPeerFolders.decode(body, .{});
    var it = query.folder_peers.iterator();
    const folder_id: i32 = @intFromBool(archived);
    for (targets) |target| {
        const entry = (try it.next()).?;
        try testing.expectEqualDeep(target.toTl(), entry.peer);
        try testing.expectEqual(folder_id, entry.folder_id);
    }
    try testing.expect(try it.next() == null);
    const peers = [_]full.FolderPeer{
        .{ .peer = .{ .peerUser = .{ .user_id = 201 } }, .folder_id = folder_id },
        .{ .peer = .{ .peerChannel = .{ .channel_id = 301 } }, .folder_id = folder_id },
    };
    try updates(writer, .{ .updateFolderPeers = .{
        .folder_peers = try full.Vector(full.FolderPeer).fromSlice(&peers, .{}),
        .pts = if (archived) 22 else 23,
        .pts_count = 1,
    } });
}

fn pinned(writer: *Writer) !void {
    const dialog: full.Dialog = .{ .dialog = .{
        .flags = 0x14,
        .pinned = true,
        .folder_id = 1,
        .peer = .{ .peerUser = .{ .user_id = 201 } },
        .top_message = 19,
        .read_inbox_max_id = 19,
        .read_outbox_max_id = 0,
        .unread_count = 0,
        .unread_mentions_count = 0,
        .unread_reactions_count = 0,
        .unread_poll_votes_count = 0,
        .notify_settings = .{ .flags = 0 },
    } };
    try (full.MessagesPeerDialogs{
        .flags = 0,
        .dialogs = try full.Vector(full.Dialog).fromSlice(&.{dialog}, .{}),
        .messages = try full.Vector(full.Message).fromSlice(&.{}, .{}),
        .chats = try full.Vector(full.Chat).fromSlice(&.{}, .{}),
        .users = try full.Vector(full.User).fromSlice(&.{}, .{}),
        .state = .{ .pts = 22, .qts = 0, .date = 1006, .seq = 1, .unread_count = 0 },
    }).encode(writer);
}

fn filters(writer: *Writer) !void {
    const empty = try full.Vector(full.InputPeer).fromSlice(&.{}, .{});
    const items = [_]full.DialogFilter{
        .{ .dialogFilterDefault = .{} },
        .{ .dialogFilter = .{
            .flags = 4,
            .groups = true,
            .id = 2,
            .title = .{
                .text = "Work",
                .entities = try full.Vector(full.MessageEntity).fromSlice(&.{}, .{}),
            },
            .pinned_peers = empty,
            .include_peers = empty,
            .exclude_peers = empty,
        } },
    };
    try (full.MessagesDialogFilters{
        .flags = 0,
        .filters = try full.Vector(full.DialogFilter).fromSlice(&items, .{}),
    }).encode(writer);
}

pub fn answer(index: usize, body: []const u8, writer: *Writer) !void {
    const step = steps[index];
    switch (step) {
        .archive, .unarchive => try archive(body, writer, step == .archive),
        .pin, .unpin => {
            const query = try full.MessagesToggleDialogPin.decode(body, .{});
            try testing.expectEqual(step == .pin, query.pinned);
            try testing.expectEqualDeep(user.toTl(), query.peer.inputDialogPeer.peer);
            try writer.writeInt(u32, if (step == .pin) yes else no);
        },
        .pinned => {
            const query = try full.MessagesGetPinnedDialogs.decode(body, .{});
            try testing.expectEqual(1, query.folder_id);
            try pinned(writer);
        },
        .reorder_pins => {
            const query = try full.MessagesReorderPinnedDialogs.decode(body, .{});
            try testing.expect(query.folder_id == 1 and !query.force);
            var it = query.order.iterator();
            for (order) |target| {
                const peer = (try it.next()).?.inputDialogPeer.peer;
                try testing.expectEqualDeep(target.toTl(), peer);
            }
            try testing.expect(try it.next() == null);
            try writer.writeInt(u32, no);
        },
        .put_filter, .delete_filter => {
            const query = try full.MessagesUpdateDialogFilter.decode(body, .{});
            try testing.expectEqual(2, query.id);
            if (step == .put_filter) {
                const item = query.filter.?.dialogFilter;
                try testing.expectEqual(query.id, item.id);
                try testing.expect(item.groups and item.flags == 4);
                try testing.expectEqualStrings("Work", item.title.text);
            } else {
                try testing.expect(query.filter == null);
            }
            try writer.writeInt(u32, if (step == .put_filter) yes else no);
        },
        .filters => {
            _ = try full.MessagesGetDialogFilters.decode(body, .{});
            try filters(writer);
        },
        .reorder_filters => {
            const query = try full.MessagesUpdateDialogFiltersOrder.decode(body, .{});
            var it = query.order.iterator();
            try testing.expectEqual(2, (try it.next()).?);
            try testing.expectEqual(0, (try it.next()).?);
            try testing.expect(try it.next() == null);
            try writer.writeInt(u32, no);
        },
        .save, .clear => {
            const query = try full.MessagesSaveDraft.decode(body, .{});
            try testing.expectEqualDeep(channel.toTl(), query.peer);
            try testing.expectEqualStrings(if (step == .save) "hello" else "", query.message);
            const target = query.reply_to.?.inputReplyToMessage;
            try testing.expectEqual(topic_id, target.top_msg_id.?);
            try testing.expectEqual(0, target.reply_to_msg_id);
            try writer.writeInt(u32, if (step == .save) yes else no);
        },
        .drafts => {
            _ = try full.MessagesGetAllDrafts.decode(body, .{});
            try updates(writer, .{ .updateDraftMessage = .{
                .flags = 1,
                .peer = .{ .peerChannel = .{ .channel_id = 301 } },
                .top_msg_id = topic_id,
                .draft = .{ .draftMessage = .{ .flags = 0, .message = "hello", .date = 1006 } },
            } });
        },
    }
}

pub fn exercise(session: anytype, bot: bool, deadline: u64) !void {
    var output: [256]u8 = undefined;
    if (bot) {
        const denied = error.UserAccountRequired;
        try testing.expectError(denied, session.archiveDialogs(&targets, true, deadline));
        try testing.expectError(denied, session.toggleDialogPin(user, true, deadline));
        try testing.expectError(denied, session.getPinnedDialogs(.main, &output, deadline));
        try testing.expectError(denied, session.reorderPinnedDialogs(.archive, &order, deadline));
        try testing.expectError(denied, session.getDialogFilters(&output, deadline));
        try testing.expectError(denied, session.updateDialogFilter(.{
            .id = 2,
            .title = "Work",
            .groups = true,
        }, deadline));
        try testing.expectError(denied, session.deleteDialogFilter(2, deadline));
        try testing.expectError(denied, session.reorderDialogFilters(&.{ 2, 0 }, deadline));
        try testing.expectError(denied, session.saveDraft(.{
            .peer = channel,
            .message = "hello",
            .top_msg_id = topic_id,
        }, deadline));
        try testing.expectError(denied, session.clearDraft(channel, topic_id, deadline));
        try testing.expectError(denied, session.getAllDrafts(deadline));
        return;
    }

    try testing.expectError(error.DuplicateDialog, session.archiveDialogs(
        &.{ user, user },
        true,
        deadline,
    ));
    try testing.expectError(error.InvalidFilterId, session.deleteDialogFilter(1, deadline));
    try testing.expectError(error.InvalidLength, session.saveDraft(.{
        .peer = user,
        .message = "",
    }, deadline));
    try testing.expectError(error.RpcTimeout, session.clearDraft(channel, topic_id, session.now()));

    try session.archiveDialogs(&targets, true, deadline);
    try testing.expect(try session.toggleDialogPin(user, true, deadline));
    const page = try session.getPinnedDialogs(.archive, &output, deadline);
    try testing.expectEqual(22, page.state.pts);
    try testing.expect(!try session.reorderPinnedDialogs(.archive, &order, deadline));
    try testing.expect(!try session.toggleDialogPin(user, false, deadline));
    try session.archiveDialogs(&targets, false, deadline);
    try testing.expect(zmt.mtproto.incoming.overlaps(page.dialogs.bytes, &output));
    var dialogs = page.dialogs.iterator();
    const row = (try dialogs.next()).?.dialog;
    try testing.expect(row.pinned and row.folder_id.? == 1);
    try testing.expectEqual(201, row.peer.peerUser.user_id);

    try testing.expect(try session.updateDialogFilter(.{
        .id = 2,
        .title = "Work",
        .groups = true,
    }, deadline));
    const result = try session.getDialogFilters(&output, deadline);
    try testing.expect(!try session.reorderDialogFilters(&.{ 2, 0 }, deadline));
    try testing.expect(!try session.deleteDialogFilter(2, deadline));
    var items = result.filters.iterator();
    try testing.expect((try items.next()).? == .dialogFilterDefault);
    const title = (try items.next()).?.dialogFilter.title.text;
    try testing.expect(zmt.mtproto.incoming.overlaps(title, &output));
    try testing.expectEqualStrings("Work", title);

    try testing.expect(try session.saveDraft(.{
        .peer = channel,
        .message = "hello",
        .top_msg_id = topic_id,
    }, deadline));
    try session.getAllDrafts(deadline);
    try testing.expect(!try session.clearDraft(channel, topic_id, deadline));
}
