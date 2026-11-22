//! Emits borrowed decoders for the response families in the pinned API subset.

const std = @import("std");
const Writer = std.ArrayList(u8).Writer;
const eql = std.mem.eql;
const marker = "// Response constructors\n";
const families = [_][]const u8{
    "User",          "UserProfilePhoto", "UserStatus",        "auth.Authorization", "help.TermsOfService",
    "MessageEntity", "DataJSON",         "RestrictionReason", "EmojiStatus",        "Username",
    "PeerColor",     "RecentStory",
};

const Definition = struct {
    name: []const u8,
    id: u32,
    fields: []const u8,
    result: []const u8,
};
const Condition = struct { flags: []const u8, bit: u5 };
const Field = struct {
    name: []const u8,
    kind: []const u8,
    condition: ?Condition = null,
};

fn identifier(name: []const u8) bool {
    if (name.len == 0 or !std.ascii.isAlphabetic(name[0])) return false;
    for (name) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '_') return false;
    return true;
}

fn localName(name: []const u8) []const u8 {
    return if (std.mem.indexOfScalar(u8, name, '.')) |dot| name[dot + 1 ..] else name;
}

fn parseDefinition(line: []const u8) !Definition {
    const separator = std.mem.indexOf(u8, line, " = ") orelse return error.InvalidResponseDefinition;
    if (!std.mem.endsWith(u8, line, ";")) return error.InvalidResponseDefinition;
    const lhs = line[0..separator];
    const result = line[separator + 3 .. line.len - 1];
    for (families) |family| {
        if (eql(u8, result, family)) break;
    } else return error.UnsupportedResponseType;
    const head_end = std.mem.indexOfScalar(u8, lhs, ' ') orelse lhs.len;
    const head = lhs[0..head_end];
    const hash = std.mem.indexOfScalar(u8, head, '#') orelse return error.InvalidResponseDefinition;
    const name = localName(head[0..hash]);
    if (!identifier(name)) return error.InvalidResponseDefinition;
    return .{
        .name = name,
        .id = try std.fmt.parseInt(u32, head[hash + 1 ..], 16),
        .fields = lhs[head_end..],
        .result = result,
    };
}

fn parseField(token: []const u8) !Field {
    const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidResponseDefinition;
    const name = token[0..colon];
    if (!identifier(name)) return error.InvalidResponseDefinition;
    const spec = token[colon + 1 ..];
    if (std.mem.indexOfScalar(u8, spec, '?')) |question| {
        const dot = std.mem.indexOfScalar(u8, spec[0..question], '.') orelse return error.InvalidResponseDefinition;
        const flags = spec[0..dot];
        if (!identifier(flags)) return error.InvalidResponseDefinition;
        return .{
            .name = name,
            .kind = spec[question + 1 ..],
            .condition = .{ .flags = flags, .bit = try std.fmt.parseInt(u5, spec[dot + 1 .. question], 10) },
        };
    }
    return .{ .name = name, .kind = spec };
}

fn vectorItem(kind: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, kind, "Vector<") and std.mem.endsWith(u8, kind, ">")) return kind[7 .. kind.len - 1];
    return null;
}

fn emitType(out: *Writer, kind: []const u8) !void {
    if (eql(u8, kind, "int")) return out.writeAll("i32");
    if (eql(u8, kind, "long")) return out.writeAll("i64");
    if (eql(u8, kind, "string") or eql(u8, kind, "bytes")) return out.writeAll("[]const u8");
    if (eql(u8, kind, "true")) return out.writeAll("bool");
    for (families) |family| if (eql(u8, kind, family)) return out.writeAll(localName(family));
    return error.UnsupportedResponseType;
}

fn emitFieldType(out: *Writer, field: Field) !void {
    if (field.condition != null and !eql(u8, field.kind, "true")) try out.writeByte('?');
    if (vectorItem(field.kind)) |item| {
        try out.writeAll("response.Vector(");
        try emitType(out, item);
        try out.writeByte(')');
    } else try emitType(out, field.kind);
}

fn usesLimits(field: Field) bool {
    return !eql(u8, field.kind, "#") and !eql(u8, field.kind, "int") and !eql(u8, field.kind, "long") and !eql(u8, field.kind, "true");
}

fn emitRead(out: *Writer, field: Field) !void {
    const kind = field.kind;
    if (field.condition) |cond| {
        const mask = @as(u32, 1) << cond.bit;
        if (eql(u8, kind, "true")) return out.print("{s} & 0x{x} != 0", .{ cond.flags, mask });
        try out.print("if ({s} & 0x{x} != 0) ", .{ cond.flags, mask });
    } else if (eql(u8, kind, "true")) return error.InvalidResponseDefinition;
    if (eql(u8, kind, "int")) {
        try out.writeAll("try next.readInt(i32)");
    } else if (eql(u8, kind, "long")) {
        try out.writeAll("try next.readInt(i64)");
    } else if (eql(u8, kind, "string")) {
        try out.writeAll("try next.readString(limits.max_string_bytes)");
    } else if (eql(u8, kind, "bytes")) {
        try out.writeAll("try next.readBytes(limits.max_blob_bytes)");
    } else if (vectorItem(kind)) |item| {
        try out.writeAll("try response.Vector(");
        try emitType(out, item);
        try out.writeAll(").decodePrefix(&next, limits)");
    } else {
        try out.writeAll("try ");
        try emitType(out, kind);
        try out.writeAll(".decodePrefix(&next, limits)");
    }
    if (field.condition != null) try out.writeAll(" else null");
}

fn emitTag(out: *Writer, name: []const u8) !void {
    for (name, 0..) |ch, i| {
        if (i != 0 and std.ascii.isUpper(ch) and (!std.ascii.isUpper(name[i - 1]) or (i + 1 < name.len and std.ascii.isLower(name[i + 1])))) try out.writeByte('_');
        try out.writeByte(std.ascii.toLower(ch));
    }
}

fn emitCase(out: *Writer, def: Definition) !void {
    try out.print("            0x{x:0>8} => ", .{def.id});
    if (def.fields.len == 0) {
        try out.writeByte('.');
        try emitTag(out, def.name);
        return out.writeAll(",\n");
    }
    try out.writeAll("blk: {\n");
    var fields = std.mem.tokenizeScalar(u8, def.fields, ' ');
    while (fields.next()) |token| {
        const field = try parseField(token);
        if (eql(u8, field.kind, "#")) {
            if (field.condition != null) return error.InvalidResponseDefinition;
            var later_fields = fields;
            var mask: u32 = 0;
            while (later_fields.next()) |later| {
                const item = try parseField(later);
                if (item.condition) |cond| if (eql(u8, cond.flags, field.name)) {
                    mask |= @as(u32, 1) << cond.bit;
                };
            }
            try out.print("                const {s} = try next.readInt(u32);\n                if ({s} & ~@as(u32, 0x{x}) != 0) return error.UnknownFlags;\n", .{ field.name, field.name, mask });
        } else {
            try out.print("                const {s}: ", .{field.name});
            try emitFieldType(out, field);
            try out.writeAll(" = ");
            try emitRead(out, field);
            try out.writeAll(";\n");
        }
    }
    try out.writeAll("                break :blk .{ .");
    try emitTag(out, def.name);
    try out.writeAll(" = .{\n");
    fields = std.mem.tokenizeScalar(u8, def.fields, ' ');
    while (fields.next()) |token| {
        const field = try parseField(token);
        if (!eql(u8, field.kind, "#")) try out.print("                    .{s} = {s},\n", .{ field.name, field.name });
    }
    try out.writeAll("                } };\n            },\n");
}

pub fn emit(out: *Writer, schema: []const u8) !void {
    const start = std.mem.indexOf(u8, schema, marker) orelse return error.MissingResponseDefinitions;
    var lines = std.mem.splitScalar(u8, schema[start + marker.len ..], '\n');
    var definitions: [64]Definition = undefined;
    var count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (count == definitions.len) return error.TooManyResponseDefinitions;
        const def = try parseDefinition(line);
        for (definitions[0..count]) |existing| if (def.id == existing.id or (eql(u8, def.result, existing.result) and eql(u8, def.name, existing.name))) return error.DuplicateResponseDefinition;
        definitions[count] = def;
        count += 1;
    }
    try out.writeAll("\npub const ResponseLimits = response.Limits;\npub const ResponseError = response.Error;\npub const UsersGetUsersResult = response.Vector(User);\n");
    for (families) |family| {
        const name = localName(family);
        try out.print("\npub const {s} = union(enum) {{\n", .{name});
        var family_count: usize = 0;
        var uses_limits = false;
        for (definitions[0..count]) |def| {
            if (!eql(u8, def.result, family)) continue;
            family_count += 1;
            try out.writeAll("    ");
            try emitTag(out, def.name);
            if (def.fields.len == 0) {
                try out.writeAll(",\n");
                continue;
            }
            try out.writeAll(": struct {\n");
            var fields = std.mem.tokenizeScalar(u8, def.fields, ' ');
            while (fields.next()) |token| {
                const field = try parseField(token);
                if (eql(u8, field.kind, "#")) continue;
                uses_limits = uses_limits or usesLimits(field);
                try out.print("        {s}: ", .{field.name});
                try emitFieldType(out, field);
                try out.writeAll(",\n");
            }
            try out.writeAll("    },\n");
        }
        if (family_count == 0) return error.MissingResponseDefinitions;
        try out.writeAll(
            "\n    pub fn decode(body: []const u8, limits: ResponseLimits) ResponseError!@This() {\n" ++
                "        var reader: tl.Reader = .{ .input = body };\n" ++
                "        const value = try decodePrefix(&reader, limits);\n" ++
                "        try reader.finish();\n" ++
                "        return value;\n" ++
                "    }\n\n" ++
                "    pub fn decodePrefix(reader: *tl.Reader, limits: ResponseLimits) ResponseError!@This() {\n",
        );
        if (!uses_limits) try out.writeAll("        _ = limits;\n");
        try out.writeAll("        var next = reader.*;\n        const value: @This() = switch (try next.readInt(u32)) {\n");
        for (definitions[0..count]) |def| if (eql(u8, def.result, family)) try emitCase(out, def);
        try out.writeAll("            else => return error.UnexpectedConstructor,\n        };\n        reader.* = next;\n        return value;\n    }\n};\n");
    }
}
