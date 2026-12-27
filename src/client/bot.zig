//! Bot requests borrow all inputs through encoding. Keep the command slice and
//! its strings unchanged while the generated request is in use.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;

fn text(value: []const u8, max_chars: usize) !void {
    if (value.len == 0 or value.len > 4 * max_chars) return error.InvalidLength;
    const chars = std.unicode.utf8CountCodepoints(value) catch return error.InvalidUtf8;
    if (chars > max_chars) return error.InvalidLength;
}

/// Omit both message and URL to acknowledge the callback silently.
pub const AnswerCallback = struct {
    query_id: i64,
    message: ?[]const u8 = null,
    url: ?[]const u8 = null,
    alert: bool = false,
    cache_time: i32 = 0,

    pub fn request(self: AnswerCallback) !full.MessagesSetBotCallbackAnswer {
        if (self.query_id == 0 or self.cache_time < 0) return error.InvalidLength;
        if (self.message) |value| try text(value, 200);
        if (self.url) |value| {
            if (value.len == 0 or value.len > 2048) return error.InvalidLength;
            if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
            for (value) |byte| {
                if (byte <= ' ' or byte == 0x7f) return error.InvalidUrl;
            }
        }
        return .{
            .flags = (if (self.message != null) @as(u32, 1) else 0) |
                (if (self.alert) @as(u32, 2) else 0) |
                (if (self.url != null) @as(u32, 4) else 0),
            .alert = self.alert,
            .query_id = self.query_id,
            .message = self.message,
            .url = self.url,
            .cache_time = self.cache_time,
        };
    }
};

const default_scope: full.BotCommandScope = .{ .botCommandScopeDefault = .{} };

fn validateLanguage(value: []const u8) !void {
    if (value.len == 0) return;
    if (value.len != 2 or !std.ascii.isLower(value[0]) or !std.ascii.isLower(value[1]))
        return error.InvalidLanguage;
}

fn validateCommand(command: full.BotCommand) !void {
    if (command.flags != @as(u32, @intFromBool(command.ephemeral))) return error.InvalidFlags;
    if (command.command.len == 0 or command.command.len > 32) return error.InvalidCommand;
    for (command.command) |byte| {
        if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and byte != '_')
            return error.InvalidCommand;
    }
    try text(command.description, 256);
}

/// Replace the default-scope menu for a two-letter language code or the fallback
/// language (""). Use ResetCommands to explicitly remove a menu.
pub const SetCommands = struct {
    commands: []const full.BotCommand,
    lang_code: []const u8 = "",

    pub fn request(self: SetCommands) !full.BotsSetBotCommands {
        try validateLanguage(self.lang_code);
        if (self.commands.len == 0 or self.commands.len > 100) return error.InvalidLength;
        for (self.commands, 0..) |command, index| {
            try validateCommand(command);
            for (self.commands[0..index]) |previous| {
                if (std.mem.eql(u8, command.command, previous.command))
                    return error.DuplicateCommand;
            }
        }
        return .{
            .scope = default_scope,
            .lang_code = self.lang_code,
            .commands = try full.Vector(full.BotCommand).fromSlice(self.commands, .{}),
        };
    }
};

pub const GetCommands = struct {
    lang_code: []const u8 = "",

    pub fn request(self: GetCommands) !full.BotsGetBotCommands {
        try validateLanguage(self.lang_code);
        return .{ .scope = default_scope, .lang_code = self.lang_code };
    }
};

pub const ResetCommands = struct {
    lang_code: []const u8 = "",

    pub fn request(self: ResetCommands) !full.BotsResetBotCommands {
        try validateLanguage(self.lang_code);
        return .{ .scope = default_scope, .lang_code = self.lang_code };
    }
};

pub const Article = struct {
    id: []const u8,
    title: []const u8,
    message: []const u8,
    description: ?[]const u8 = null,
    no_webpage: bool = false,

    fn result(self: Article) !full.InputBotInlineResult {
        if (self.id.len == 0 or self.id.len > 64) return error.InvalidLength;
        if (!std.unicode.utf8ValidateSlice(self.id)) return error.InvalidUtf8;
        try text(self.title, 256);
        if (self.description) |value| try text(value, 256);
        try text(self.message, 4096);

        return .{ .inputBotInlineResult = .{
            .flags = if (self.description != null) 6 else 2,
            .id = self.id,
            .type = "article",
            .title = self.title,
            .description = self.description,
            .send_message = .{ .inputBotInlineMessageText = .{
                .flags = @intFromBool(self.no_webpage),
                .no_webpage = self.no_webpage,
                .message = self.message,
            } },
        } };
    }
};

/// Return zero to fifty plain-text articles. Results are personal by default.
/// An explicit empty next_offset ends pagination.
pub const AnswerInline = struct {
    query_id: i64,
    results: []const Article = &.{},
    private: bool = true,
    cache_time: i32 = 0,
    next_offset: ?[]const u8 = null,

    pub fn encode(self: AnswerInline, writer: *zmt.tl.Writer) !void {
        var values: [50]full.InputBotInlineResult = undefined;
        if (self.results.len > values.len) return error.LengthLimit;
        if (self.next_offset) |offset| {
            if (offset.len > 64) return error.InvalidOffset;
            if (!std.unicode.utf8ValidateSlice(offset)) return error.InvalidUtf8;
        }
        for (self.results, 0..) |article, index| {
            values[index] = try article.result();
            for (self.results[0..index]) |previous| {
                if (std.mem.eql(u8, article.id, previous.id)) return error.DuplicateResultId;
            }
        }

        // Encode here so the borrowed vector never outlives its local elements.
        try (zmt.interactions.AnswerInline{
            .private = self.private,
            .query_id = self.query_id,
            .results = values[0..self.results.len],
            .cache_time = self.cache_time,
            .next_offset = self.next_offset,
        }).encode(writer);
    }
};

const testing = std.testing;

fn roundTrip(comptime T: type, query: anytype, storage: []u8) !T {
    var writer: zmt.tl.Writer = .{ .output = storage };
    try query.encode(&writer);
    return T.decode(try writer.written(), .{ .max_string_bytes = 16384 });
}

test "bot command menus share default scope and preserve language and ephemeral flags" {
    const items = [_]full.BotCommand{
        .{ .flags = 0, .command = "start", .description = "Start" },
        .{ .flags = 1, .ephemeral = true, .command = "help_2", .description = "Help" },
    };
    var storage: [256]u8 = undefined;
    const query = try (SetCommands{ .commands = &items, .lang_code = "en" }).request();
    const set = try roundTrip(full.BotsSetBotCommands, query, &storage);
    try testing.expect(set.scope == .botCommandScopeDefault);
    try testing.expectEqualStrings("en", set.lang_code);
    var it = set.commands.iterator();
    for (items) |item| {
        const decoded = (try it.next()).?;
        try testing.expectEqualStrings(item.command, decoded.command);
        try testing.expectEqualStrings(item.description, decoded.description);
        try testing.expectEqual(item.ephemeral, decoded.ephemeral);
    }
    try testing.expect(try it.next() == null);
    const get = try (GetCommands{}).request();
    try testing.expect(get.scope == .botCommandScopeDefault);
    try testing.expectEqualStrings("", get.lang_code);
    const reset = try (ResetCommands{ .lang_code = "de" }).request();
    try testing.expect(reset.scope == .botCommandScopeDefault);
    try testing.expectEqualStrings("de", reset.lang_code);
}

test "bot command menus reject invalid names, flags, languages, descriptions and duplicates" {
    var items: [101]full.BotCommand = @splat(.{
        .flags = 0,
        .command = "start",
        .description = "Start",
    });
    var set: SetCommands = .{ .commands = &items };
    try testing.expectError(error.InvalidLength, set.request());
    set.commands = &.{};
    try testing.expectError(error.InvalidLength, set.request());
    set.commands = items[0..2];
    try testing.expectError(error.DuplicateCommand, set.request());
    set.commands = items[0..1];
    for ([_][]const u8{ "", "Start", "bad-name", "/start" }) |name| {
        items[0].command = name;
        try testing.expectError(error.InvalidCommand, set.request());
    }
    items[0].command = "start";
    items[0].flags = 1;
    try testing.expectError(error.InvalidFlags, set.request());
    items[0].flags = 0;
    items[0].description = "\xff";
    try testing.expectError(error.InvalidUtf8, set.request());
    items[0].description = "Start";
    for ([_][]const u8{ "e", "EN", "zh-CN", "22", "a_", "aZ" }) |lang| {
        set.lang_code = lang;
        const get: GetCommands = .{ .lang_code = lang };
        const reset: ResetCommands = .{ .lang_code = lang };
        try testing.expectError(error.InvalidLanguage, set.request());
        try testing.expectError(error.InvalidLanguage, get.request());
        try testing.expectError(error.InvalidLanguage, reset.request());
    }
}

test "bot callbacks preserve signed query IDs and count characters separately from bytes" {
    var callback: AnswerCallback = .{ .query_id = -7 };
    try testing.expectEqual(0, (try callback.request()).flags);
    var storage: [1024]u8 = undefined;
    const message: [201][2]u8 = @splat(.{ 0xc3, 0xa9 });
    callback.message = std.mem.asBytes(message[0..200]);
    callback.alert = true;
    callback.cache_time = 60;
    const query = try callback.request();
    const answer = try roundTrip(full.MessagesSetBotCallbackAnswer, query, &storage);
    try testing.expectEqual(-7, answer.query_id);
    try testing.expectEqual(3, answer.flags);
    try testing.expectEqualStrings(callback.message.?, answer.message.?);
    try testing.expectEqual(60, answer.cache_time);
    callback.message = std.mem.asBytes(&message);
    try testing.expectError(error.InvalidLength, callback.request());
    callback.message = null;
    callback.alert = false;
    callback.url = "https://example.org";
    try testing.expectEqual(4, (try callback.request()).flags);
    callback.url = "\xff";
    try testing.expectError(error.InvalidUtf8, callback.request());
    callback.url = null;
    callback.cache_time = -1;
    try testing.expectError(error.InvalidLength, callback.request());
    callback.cache_time = 0;
    callback.query_id = 0;
    try testing.expectError(error.InvalidLength, callback.request());
}

test "inline answers encode empty and paginated plain-text articles with exact flags" {
    var storage: [1024]u8 = undefined;
    var answer: AnswerInline = .{ .query_id = 8 };
    const T = full.MessagesSetInlineBotResults;
    const empty = try roundTrip(T, answer, &storage);
    try testing.expectEqual(2, empty.flags);
    try testing.expectEqual(0, empty.results.count);
    try testing.expect(empty.next_offset == null);
    answer.results = &.{
        .{ .id = "a", .title = "First", .message = "One" },
        .{ .id = "b", .title = "Second", .message = "Two", .description = "2", .no_webpage = true },
    };
    answer.private = false;
    answer.next_offset = "next";
    answer.cache_time = 12;
    const page = try roundTrip(T, answer, &storage);
    try testing.expectEqual(4, page.flags);
    try testing.expectEqual(12, page.cache_time);
    try testing.expectEqualStrings("next", page.next_offset.?);
    var it = page.results.iterator();
    for (answer.results) |article| {
        const result = (try it.next()).?.inputBotInlineResult;
        try testing.expectEqualStrings("article", result.type);
        try testing.expectEqualStrings(article.id, result.id);
        try testing.expectEqualStrings(article.title, result.title.?);
        try testing.expectEqualDeep(article.description, result.description);
        const body = result.send_message.inputBotInlineMessageText;
        try testing.expectEqualStrings(article.message, body.message);
        try testing.expectEqual(article.no_webpage, body.no_webpage);
    }
    try testing.expect(try it.next() == null);
}

test "inline answer errors leave the writer position unchanged" {
    var storage: [8]u8 = undefined;
    var writer: zmt.tl.Writer = .{ .output = &storage };
    const article: Article = .{ .id = "a", .title = "A", .message = "One" };
    var items: [51]Article = @splat(article);
    var answer: AnswerInline = .{ .query_id = 8, .results = &items };
    try testing.expectError(error.LengthLimit, answer.encode(&writer));
    answer.results = items[0..2];
    try testing.expectError(error.DuplicateResultId, answer.encode(&writer));
    answer.results = items[0..1];
    items[0].message = "\xff";
    try testing.expectError(error.InvalidUtf8, answer.encode(&writer));
    items[0] = article;
    const long: [65]u8 = @splat('x');
    answer.next_offset = &long;
    try testing.expectError(error.InvalidOffset, answer.encode(&writer));
    answer.next_offset = "";
    try testing.expectError(error.NoSpace, answer.encode(&writer));
    answer.query_id = 0;
    try testing.expectError(error.InvalidLength, answer.encode(&writer));
    try testing.expectEqual(0, writer.position);
}

test "bot command descriptions count Unicode codepoints through the 256 character limit" {
    const chars: [257][4]u8 = @splat(.{ 0xf0, 0x90, 0x80, 0x80 });
    var items = [_]full.BotCommand{.{
        .flags = 0,
        .command = "start",
        .description = std.mem.asBytes(chars[0..256]),
    }};
    const set: SetCommands = .{ .commands = &items };
    const request = try set.request();
    var it = request.commands.iterator();
    try testing.expectEqualStrings(items[0].description, (try it.next()).?.description);

    items[0].description = std.mem.asBytes(&chars);
    try testing.expectError(error.InvalidLength, set.request());
}

test "inline article text counts codepoints while IDs and offsets count bytes" {
    const chars: [4097][2]u8 = @splat(.{ 0xc3, 0xa9 });
    const id = std.mem.asBytes(chars[0..32]);
    const title = std.mem.asBytes(chars[0..256]);
    var items = [_]Article{.{
        .id = id,
        .title = title,
        .description = title,
        .message = std.mem.asBytes(chars[0..4096]),
    }};
    var answer: AnswerInline = .{ .query_id = 9, .results = &items, .next_offset = id };
    var storage: [10240]u8 = undefined;
    const page = try roundTrip(full.MessagesSetInlineBotResults, answer, &storage);
    try testing.expectEqualStrings(id, page.next_offset.?);
    var it = page.results.iterator();
    const result = (try it.next()).?.inputBotInlineResult;
    try testing.expectEqualStrings(id, result.id);
    try testing.expectEqualStrings(title, result.title.?);
    try testing.expectEqualStrings(title, result.description.?);
    const body = result.send_message.inputBotInlineMessageText;
    try testing.expectEqualStrings(items[0].message, body.message);

    var writer: zmt.tl.Writer = .{ .output = &storage };
    const original = items[0];
    items[0].message = std.mem.asBytes(&chars);
    try testing.expectError(error.InvalidLength, answer.encode(&writer));
    items[0] = original;
    items[0].title = std.mem.asBytes(chars[0..257]);
    try testing.expectError(error.InvalidLength, answer.encode(&writer));
    items[0] = original;
    items[0].description = std.mem.asBytes(chars[0..257]);
    try testing.expectError(error.InvalidLength, answer.encode(&writer));
    items[0] = original;
    items[0].id = std.mem.asBytes(chars[0..33]);
    try testing.expectError(error.InvalidLength, answer.encode(&writer));
    items[0] = original;
    answer.next_offset = std.mem.asBytes(chars[0..33]);
    try testing.expectError(error.InvalidOffset, answer.encode(&writer));
    try testing.expectEqual(0, writer.position);
}
