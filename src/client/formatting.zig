//! Strict inline formatting for Telegram messages. Each span must be nonempty
//! and disjoint. Unsupported HTML tags and unbalanced markers are errors.
const std = @import("std");
const zmt = @import("zmtproto");
const full = zmt.api.full;

pub const Format = enum {
    /// **bold**, _italic_ or *italic*, ~~strike~~, `code` and [label](url).
    /// Escape punctuation with a backslash. In code only ` and \ need escaping.
    /// Escape a closing parenthesis in a URL as \).
    markdown,
    /// Lowercase b/strong, i/em, s/strike/del, code and a href="url" tags.
    /// Use single or double quotes around the URL. Supported escapes are
    /// &amp; &lt; &gt; &quot; &apos; and &#39; in text and attributes.
    html,
};

/// The message and every link URL borrow output. Entity offsets and lengths
/// count UTF-16 code units in the rendered message. Keep both buffers alive.
pub const Text = struct {
    message: []const u8,
    entities: []const full.MessageEntity,
};

/// Supply disjoint input, output and entity slices. An output buffer as long as
/// input always fits the text and decoded URLs. Errors may leave partial output.
/// Limits are 64 KiB of input, 16 KiB of rendered text, 100 spans and 2 KiB per
/// HTTP(S) or tg:// link. Telegram may enforce tighter per-method limits.
pub fn parse(
    format: Format,
    input: []const u8,
    output: []u8,
    entities: []full.MessageEntity,
) !Text {
    const overlaps = zmt.mtproto.incoming.overlaps;
    const storage = std.mem.sliceAsBytes(entities);
    if (overlaps(input, output) or overlaps(input, storage) or overlaps(output, storage))
        return error.AliasedBuffers;
    if (input.len == 0 or input.len > 64 * 1024 or std.mem.indexOfScalar(u8, input, 0) != null)
        return error.InvalidLength;
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;

    var parser: Parser = .{ .format = format, .rest = input, .output = output };
    var count: usize = 0;
    while (parser.rest.len != 0) {
        if (parser.open()) |marker| {
            if (count == 100) return error.TooManyEntities;
            if (count == entities.len) return error.BufferTooSmall;
            entities[count] = try parser.span(marker);
            count += 1;
        } else {
            try parser.textByte(false);
        }
    }
    return .{ .message = output[0..parser.written], .entities = entities[0..count] };
}

const Kind = enum { bold, italic, strike, code, link };
const Marker = struct {
    kind: Kind,
    start: []const u8,
    end: []const u8,
};

const markdown = [_]Marker{
    .{ .kind = .bold, .start = "**", .end = "**" },
    .{ .kind = .italic, .start = "*", .end = "*" },
    .{ .kind = .italic, .start = "_", .end = "_" },
    .{ .kind = .strike, .start = "~~", .end = "~~" },
    .{ .kind = .code, .start = "`", .end = "`" },
    .{ .kind = .link, .start = "[", .end = "](" },
};

const html = [_]Marker{
    .{ .kind = .bold, .start = "<b>", .end = "</b>" },
    .{ .kind = .bold, .start = "<strong>", .end = "</strong>" },
    .{ .kind = .italic, .start = "<i>", .end = "</i>" },
    .{ .kind = .italic, .start = "<em>", .end = "</em>" },
    .{ .kind = .strike, .start = "<s>", .end = "</s>" },
    .{ .kind = .strike, .start = "<strike>", .end = "</strike>" },
    .{ .kind = .strike, .start = "<del>", .end = "</del>" },
    .{ .kind = .code, .start = "<code>", .end = "</code>" },
    .{ .kind = .link, .start = "<a href=", .end = "</a>" },
};

const Parser = struct {
    format: Format,
    rest: []const u8,
    output: []u8,
    written: usize = 0,
    units: i32 = 0,

    fn take(self: *Parser, token: []const u8) bool {
        if (!std.mem.startsWith(u8, self.rest, token)) return false;
        self.rest = self.rest[token.len..];
        return true;
    }

    fn open(self: *Parser) ?Marker {
        const markers: []const Marker = switch (self.format) {
            .markdown => &markdown,
            .html => &html,
        };
        for (markers) |marker| {
            if (self.rest[0] == marker.start[0] and self.take(marker.start)) return marker;
        }
        return null;
    }

    fn span(self: *Parser, marker: Marker) !full.MessageEntity {
        var url: []const u8 = &.{};
        if (marker.kind == .link and self.format == .html) {
            if (self.take("\"")) {
                url = try self.link("\"");
            } else if (self.take("'")) {
                url = try self.link("'");
            } else return error.InvalidMarkup;
            if (!self.take(">")) return error.InvalidMarkup;
        }

        const offset = self.units;
        while (!self.take(marker.end)) {
            if (self.rest.len == 0) return error.InvalidMarkup;
            try self.textByte(marker.kind == .code);
        }
        const length = self.units - offset;
        if (length == 0) return error.InvalidMarkup;
        if (marker.kind == .link and self.format == .markdown) url = try self.link(")");

        return switch (marker.kind) {
            .bold => .{ .messageEntityBold = .{ .offset = offset, .length = length } },
            .italic => .{ .messageEntityItalic = .{ .offset = offset, .length = length } },
            .strike => .{ .messageEntityStrike = .{ .offset = offset, .length = length } },
            .code => .{ .messageEntityCode = .{ .offset = offset, .length = length } },
            .link => .{ .messageEntityTextUrl = .{
                .offset = offset,
                .length = length,
                .url = url,
            } },
        };
    }

    fn textByte(self: *Parser, code: bool) !void {
        if (self.written == 16 * 1024) return error.InvalidLength;
        if (self.written == self.output.len) return error.BufferTooSmall;
        const byte = switch (self.format) {
            .markdown => switch (self.rest[0]) {
                '*', '_', '[', ']', '`' => if (code) self.pop() else return error.InvalidMarkup,
                '~' => if (!code and std.mem.startsWith(u8, self.rest, "~~"))
                    return error.InvalidMarkup
                else
                    self.pop(),
                '\\' => if (code and self.rest.len > 1 and
                    self.rest[1] != '`' and self.rest[1] != '\\')
                    self.pop()
                else
                    try self.escaped(),
                else => self.pop(),
            },
            .html => try self.htmlByte(),
        };
        self.output[self.written] = byte;
        self.written += 1;
        // Escapes only produce ASCII. In validated UTF-8 a four-byte leading
        // byte starts a surrogate pair, and continuation bytes add no units.
        if (byte & 0xc0 != 0x80) self.units += if (byte >= 0xf0) @as(i32, 2) else 1;
    }

    fn pop(self: *Parser) u8 {
        const byte = self.rest[0];
        self.rest = self.rest[1..];
        return byte;
    }

    fn escaped(self: *Parser) !u8 {
        self.rest = self.rest[1..];
        if (self.rest.len == 0 or !std.ascii.isPunctuation(self.rest[0]))
            return error.InvalidMarkup;
        return self.pop();
    }

    fn htmlByte(self: *Parser) !u8 {
        if (self.rest[0] == '<') return error.InvalidMarkup;
        if (!self.take("&")) return self.pop();
        if (self.take("amp;")) return '&';
        if (self.take("lt;")) return '<';
        if (self.take("gt;")) return '>';
        if (self.take("quot;")) return '"';
        if (self.take("apos;") or self.take("#39;")) return '\'';
        return error.InvalidMarkup;
    }

    fn link(self: *Parser, end: []const u8) ![]const u8 {
        // Decode into the unused middle, then pack backwards so later text
        // stays contiguous and previous link slices remain stable.
        const space = self.output[self.written..];
        var len: usize = 0;
        while (!self.take(end)) {
            if (self.rest.len == 0) return error.InvalidMarkup;
            if (len == 2048) return error.InvalidUrl;
            if (len == space.len) return error.BufferTooSmall;
            const byte = switch (self.format) {
                .html => try self.htmlByte(),
                .markdown => if (self.rest[0] == '\\') try self.escaped() else self.pop(),
            };
            if (byte <= ' ' or byte == 0x7f or std.mem.indexOfScalar(u8, "<>\"\\", byte) != null)
                return error.InvalidUrl;
            space[len] = byte;
            len += 1;
        }

        const url = space[0..len];
        const uri = std.Uri.parse(url) catch return error.InvalidUrl;
        if (uri.host == null or uri.host.?.isEmpty()) return error.InvalidUrl;
        if (!std.ascii.eqlIgnoreCase(uri.scheme, "https") and
            !std.ascii.eqlIgnoreCase(uri.scheme, "http") and
            !std.ascii.eqlIgnoreCase(uri.scheme, "tg"))
            return error.InvalidUrl;

        const dest = space[space.len - len ..];
        std.mem.copyBackwards(u8, dest, url);
        self.output = self.output[0 .. self.output.len - len];
        return dest;
    }
};

const testing = std.testing;

test "inline styles use rendered UTF-16 offsets for both markup formats" {
    var output: [128]u8 = undefined;
    var entities: [5]full.MessageEntity = undefined;
    const examples = [_]struct { Format, []const u8 }{
        .{ .markdown, "\u{1f680}**中\u{1f600}**_文_~~x~~`*y*`[z](https://example.org)" },
        .{
            .html,
            "\u{1f680}<strong>中\u{1f600}</strong><em>文</em><del>x</del>" ++
                "<code>*y*</code><a href='https://example.org'>z</a>",
        },
    };

    for (examples) |example| {
        const result = try parse(example[0], example[1], &output, &entities);
        try testing.expectEqualStrings("\u{1f680}中\u{1f600}文x*y*z", result.message);
        try testing.expectEqualDeep(@as([]const full.MessageEntity, &.{
            .{ .messageEntityBold = .{ .offset = 2, .length = 3 } },
            .{ .messageEntityItalic = .{ .offset = 5, .length = 1 } },
            .{ .messageEntityStrike = .{ .offset = 6, .length = 1 } },
            .{ .messageEntityCode = .{ .offset = 7, .length = 3 } },
            .{ .messageEntityTextUrl = .{
                .offset = 10,
                .length = 1,
                .url = "https://example.org",
            } },
        }), result.entities);
    }
}

test "Markdown escapes and literal code do not open nested spans" {
    var output: [64]u8 = undefined;
    var entities: [3]full.MessageEntity = undefined;
    const input = "\\*\\_\\[\\]\\\\*x*`\\`_a_\\b`[a\\]b](http://a/b\\))";
    const result = try parse(.markdown, input, &output, &entities);

    try testing.expectEqualStrings("*_[]\\x`_a_\\ba]b", result.message);
    try testing.expectEqual(5, result.entities[0].messageEntityItalic.offset);
    try testing.expectEqual(6, result.entities[1].messageEntityCode.length);
    try testing.expectEqualStrings("http://a/b)", result.entities[2].messageEntityTextUrl.url);
}

test "HTML escapes and multiple links fit exact caller storage without borrowing input" {
    const first = "https://a/?a=1&b=2";
    const second = "tg://resolve?domain=example";
    const message = "<&>\"''A和B";
    var output: [message.len + first.len + second.len]u8 = undefined;
    var entities: [2]full.MessageEntity = undefined;
    const html_input = "&lt;&amp;&gt;&quot;&apos;&#39;<a href=\"https://a/?a=1&amp;b=2\">A</a>" ++
        "和<a href='tg://resolve?domain=example'>B</a>";
    var input = html_input.*;
    const result = try parse(.html, &input, &output, &entities);
    @memset(&input, 0);

    try testing.expectEqualStrings(message, result.message);
    try testing.expectEqualStrings(first, result.entities[0].messageEntityTextUrl.url);
    try testing.expectEqualStrings(second, result.entities[1].messageEntityTextUrl.url);
    try testing.expectEqual(8, result.entities[1].messageEntityTextUrl.offset);
    try testing.expectError(
        error.BufferTooSmall,
        parse(.html, html_input, output[0 .. output.len - 1], &entities),
    );
}

test "link length is checked after unescaping" {
    var output: [2049]u8 = undefined;
    var entities: [1]full.MessageEntity = undefined;
    const header = "[x](https://a/";
    const tail = "[x](".len + 2047;
    var input: [tail + 3]u8 = @splat('a');
    @memcpy(input[0..header.len], header);
    @memcpy(input[tail..], "\\))");
    const result = try parse(.markdown, &input, &output, &entities);
    try testing.expectEqual(2048, result.entities[0].messageEntityTextUrl.url.len);

    @memcpy(input[tail..], "aa)");
    try testing.expectError(error.InvalidUrl, parse(.markdown, &input, &output, &entities));
}

test "reject malformed, empty, nested and crossing markup" {
    var output: [128]u8 = undefined;
    var entities: [4]full.MessageEntity = undefined;
    for ([_][]const u8{
        "**abc", "a\\", "\\a", "****", "``", "_a**b_**", "**_x_**", "[x]", "[x](https://a",
    }) |input| {
        try testing.expectError(error.InvalidMarkup, parse(.markdown, input, &output, &entities));
    }
    for ([_][]const u8{
        "<s>x", "<b></b>", "<b>x</i>", "<i><s>xy</s></i>", "<a href=>", "</b>", "&bad;", "<br>",
    }) |input| {
        try testing.expectError(error.InvalidMarkup, parse(.html, input, &output, &entities));
    }
    for ([_][]const u8{
        "[a]()", "[x](https:///path)", "[x](http://a b)", "[x](file://a)", "[x](http://a:bad)",
    }) |input| {
        try testing.expectError(error.InvalidUrl, parse(.markdown, input, &output, &entities));
    }
}

test "parse checks overlap before writing either buffer" {
    var entities: [1]full.MessageEntity = undefined;
    var input = "**abc**".*;
    const bytes = std.mem.asBytes(&entities);
    try testing.expectError(error.AliasedBuffers, parse(.markdown, &input, input[2..], &entities));
    try testing.expectError(error.AliasedBuffers, parse(.markdown, &input, bytes, &entities));
    try testing.expectError(error.AliasedBuffers, parse(.markdown, bytes, &input, &entities));
    try testing.expectEqualStrings("**abc**", &input);
}

test "parse bounds text, entities and input independently" {
    var output: [16 * 1024 + 1]u8 = undefined;
    var entities: [101]full.MessageEntity = undefined;
    try testing.expectError(error.InvalidUtf8, parse(.html, "\xf0", &output, &entities));
    try testing.expectError(error.InvalidLength, parse(.markdown, "a\x00", &output, &entities));
    try testing.expectError(error.InvalidLength, parse(.markdown, "", &output, &entities));
    try testing.expectError(error.BufferTooSmall, parse(.html, "<s>x</s>", &output, &.{}));

    var spans: [303]u8 = undefined;
    for (0..101) |i| @memcpy(spans[i * 3 ..][0..3], "_x_");
    const result = try parse(.markdown, spans[0..300], &output, &entities);
    try testing.expectEqual(100, result.entities.len);
    try testing.expectError(error.TooManyEntities, parse(.markdown, &spans, &output, &entities));
    const text: [output.len]u8 = @splat('a');
    try testing.expectError(error.InvalidLength, parse(.html, &text, &output, &entities));
}
