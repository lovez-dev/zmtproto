//! Rich text, inline keyboards and scheduled text requests for one dialog.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;
const peers = @import("peers.zig");
const Entity = full.MessageEntity;
const InputPeer = zmt.api.messages.InputPeer;
const max_buttons = 100;

pub const Button = struct {
    text: []const u8,
    action: union(enum) {
        callback: []const u8,
        url: []const u8,
        copy: []const u8,
        switch_inline: struct { query: []const u8, same_peer: bool = false },
    },

    fn toTl(self: Button) !full.KeyboardInlineButton {
        try checkString(self.text, 256);
        const action: full.InlineButtonType = switch (self.action) {
            .callback => |data| blk: {
                if (data.len == 0 or data.len > 64) return error.InvalidCallbackData;
                break :blk .{ .inlineButtonTypeCallback = .{ .flags = 0, .data = data } };
            },
            .url => |url| blk: {
                try checkString(url, 2048);
                if (std.mem.indexOfAny(u8, url, " \t\r\n") != null) return error.InvalidButtonUrl;
                const uri = std.Uri.parse(url) catch return error.InvalidButtonUrl;
                if (uri.host == null or uri.host.?.isEmpty()) return error.InvalidButtonUrl;
                for ([_][]const u8{ "https", "http", "tg" }) |scheme| {
                    if (std.ascii.eqlIgnoreCase(uri.scheme, scheme))
                        break :blk .{ .inlineButtonTypeUrl = .{ .url = url } };
                }
                return error.InvalidButtonUrl;
            },
            .copy => |text| blk: {
                try checkString(text, 1024);
                if (try std.unicode.utf8CountCodepoints(text) > 256) return error.InvalidButton;
                break :blk .{ .inlineButtonTypeCopy = .{ .copy_text = text } };
            },
            .switch_inline => |v| blk: {
                if (v.query.len != 0) try checkString(v.query, 256);
                break :blk .{ .inlineButtonTypeSwitchInline = .{
                    .flags = @intFromBool(v.same_peer),
                    .same_peer = v.same_peer,
                    .query = v.query,
                } };
            },
        };
        return .{ .flags = 0, .text = self.text, .type = action };
    }
};

fn checkString(value: []const u8, max_bytes: usize) !void {
    if (value.len == 0 or value.len > max_bytes or std.mem.indexOfScalar(u8, value, 0) != null)
        return error.InvalidButton;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
}

pub const Keyboard = []const []const Button;

/// Keep this storage alive until the generated request has been encoded.
pub const Storage = struct {
    buttons: [max_buttons]full.KeyboardInlineButton = undefined,
    rows: [max_buttons]full.KeyboardInlineButtonRow = undefined,

    pub fn markup(self: *Storage, keyboard: Keyboard) !full.ReplyMarkup {
        if (keyboard.len > self.rows.len) return error.InvalidKeyboard;
        var used: usize = 0;
        for (keyboard, 0..) |row, i| {
            if (row.len == 0 or row.len > 8 or row.len > max_buttons - used)
                return error.InvalidKeyboard;
            const buttons = self.buttons[used..][0..row.len];
            for (buttons, row) |*out, item| out.* = try item.toTl();
            self.rows[i] = .{
                .buttons = try full.Vector(full.KeyboardInlineButton).fromSlice(buttons, .{}),
            };
            used += row.len;
        }
        const Rows = full.Vector(full.KeyboardInlineButtonRow);
        return .{ .replyInlineMarkup = .{
            .flags = 0,
            .rows = try Rows.fromSlice(self.rows[0..keyboard.len], .{}),
        } };
    }
};

/// Telegram measures offsets and lengths in UTF-16 code units. Mark the
/// middle of each surrogate pair so no entity can select half an emoji.
pub fn entitiesFor(text: []const u8, items: []const Entity) !?full.Vector(Entity) {
    if (items.len == 0) return null;
    if (items.len > 100) return error.TooManyEntities;
    if (text.len > 16384) return error.InvalidLength;
    var middle: [2048]u8 = @splat(0);
    var units: usize = 0;
    var it = (try std.unicode.Utf8View.init(text)).iterator();
    while (it.nextCodepoint()) |cp| {
        units += 1;
        if (cp > 0xffff) {
            middle[units / 8] |= @as(u8, 1) << @intCast(units % 8);
            units += 1;
        }
    }
    for (items) |item| {
        const start, const length = switch (item) {
            inline else => |v| .{ v.offset, v.length },
        };
        if (start < 0 or length <= 0) return error.InvalidEntityRange;
        const end = @as(u32, @intCast(start)) + @as(u32, @intCast(length));
        if (end > units) return error.InvalidEntityRange;
        for ([_]usize{ @intCast(start), end }) |pos| {
            if (pos < units and middle[pos / 8] & (@as(u8, 1) << @intCast(pos % 8)) != 0)
                return error.InvalidEntityRange;
        }
    }
    return try full.Vector(Entity).fromSlice(items, .{});
}

pub const Send = struct {
    peer: InputPeer,
    random_id: i64,
    message: []const u8,
    entities: []const Entity = &.{},
    keyboard: Keyboard = &.{},
    reply_to_id: ?i32 = null,
    silent: bool = false,
    no_webpage: bool = false,

    pub fn query(self: Send, storage: *Storage) !full.MessagesSendMessage {
        try peers.validate(self.peer);
        if (self.random_id == 0) return error.InvalidRandomId;
        if (self.reply_to_id) |id| {
            if (id <= 0) return error.InvalidMessageId;
        }
        try peers.validateText(self.message);
        const plain: zmt.api.messages.SendMessage = .{
            .peer = self.peer,
            .random_id = self.random_id,
            .message = self.message,
            .silent = self.silent,
            .no_webpage = self.no_webpage,
        };
        var request = try plain.query(self.reply_to_id);
        request.entities = try entitiesFor(self.message, self.entities);
        if (request.entities != null) request.flags |= 1 << 3;
        if (self.keyboard.len != 0) {
            request.reply_markup = try storage.markup(self.keyboard);
            request.flags |= 1 << 2;
        }
        return request;
    }
};

/// Telegram can publish near-term schedules immediately. Reject those dates
/// before encoding and leave a margin above the server's ten-second window.
pub fn validateSchedule(date: i32, now: i64) !void {
    if (date <= 0 or date == std.math.maxInt(i32) or @as(i64, date) - 15 < now)
        return error.InvalidScheduleDate;
}

const testing = std.testing;

test "formatting offsets count surrogate pairs and reject invalid or overflowing ranges" {
    const text = "字😀a";
    const bold = full.MessageEntity{ .messageEntityBold = .{ .offset = 1, .length = 2 } };
    const italic = full.MessageEntity{ .messageEntityItalic = .{ .offset = 3, .length = 1 } };
    try testing.expectEqual(2, (try entitiesFor(text, &.{ bold, italic })).?.count);
    for ([_][2]i32{ .{ 2, 1 }, .{ 1, 1 }, .{ 3, 2 }, .{ 0, 0 }, .{ -1, 2 }, .{ 0x7fffffff, 0x7fffffff } }) |pair| {
        const item: Entity = .{ .messageEntityCode = .{ .offset = pair[0], .length = pair[1] } };
        try testing.expectError(error.InvalidEntityRange, entitiesFor(text, &.{item}));
    }
}

test "inline keyboard limits apply to raw bytes and preserve binary callback data" {
    var storage: Storage = .{};
    const binary: Button = .{ .text = "Go", .action = .{ .callback = "\x00\xff" } };
    const copy: Button = .{ .text = "Copy", .action = .{ .copy = "value" } };
    const link: Button = .{ .text = "Web", .action = .{ .url = "https://example.org" } };
    const markup = try storage.markup(&.{ &.{ binary, copy }, &.{link} });
    var rows = markup.replyInlineMarkup.rows.iterator();
    var buttons = (try rows.next()).?.buttons.iterator();
    const data = (try buttons.next()).?.type.inlineButtonTypeCallback.data;
    try testing.expectEqualSlices(u8, "\x00\xff", data);
    try testing.expect((try buttons.next()).?.type == .inlineButtonTypeCopy);
    try testing.expectEqual(1, (try rows.next()).?.buttons.count);
    const long: [65]u8 = @splat(0);
    var bad = binary;
    bad.action = .{ .callback = &long };
    try testing.expectError(error.InvalidCallbackData, bad.toTl());
    bad.action = .{ .url = "javascript:alert(1)" };
    try testing.expectError(error.InvalidButtonUrl, bad.toTl());
    const wide: [9]Button = @splat(binary);
    try testing.expectError(error.InvalidKeyboard, storage.markup(&.{&wide}));
    try testing.expectError(error.InvalidKeyboard, storage.markup(&.{&.{}}));
}

test "scheduling excludes near-term dates and send-when-online sentinel" {
    try validateSchedule(115, 100);
    try testing.expectError(error.InvalidScheduleDate, validateSchedule(114, 100));
    try testing.expectError(error.InvalidScheduleDate, validateSchedule(99, 100));
    try testing.expectError(error.InvalidScheduleDate, validateSchedule(0x7fffffff, 100));
}
