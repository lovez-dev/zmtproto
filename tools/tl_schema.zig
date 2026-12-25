const std = @import("std");

pub const Section = enum { types, functions };

pub const Field = struct {
    name: []const u8,
    kind: []const u8,
    condition: ?Condition = null,

    pub const Condition = struct { group: []const u8, bit: u5 };
};

pub const Declaration = struct {
    name: []const u8,
    id: u32,
    section: Section,
    fields: []const Field,
    result: []const u8,
};

/// Source and parsed storage must share the caller's arena lifetime.
pub fn parse(arena: std.mem.Allocator, source: []const u8) ![]const Declaration {
    var body: std.array_list.Managed(u8) = .init(arena);
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |line| {
        const end = std.mem.indexOf(u8, line, "//") orelse line.len;
        const text = std.mem.trim(u8, line[0..end], " \t\r");
        try body.appendSlice(text);
        if (std.mem.eql(u8, text, "---types---") or std.mem.eql(u8, text, "---functions---")) try body.append(';');
        try body.append('\n');
    }

    var declarations: std.array_list.Managed(Declaration) = .init(arena);
    var section: Section = .types;
    var statements = std.mem.splitScalar(u8, body.items, ';');
    while (statements.next()) |statement| {
        const text = std.mem.trim(u8, statement, " \t\r\n");
        if (text.len == 0) continue;
        if (std.mem.eql(u8, text, "---types---")) {
            section = .types;
            continue;
        }
        if (std.mem.eql(u8, text, "---functions---")) {
            section = .functions;
            continue;
        }
        var tokens = std.mem.tokenizeAny(u8, text, " \t\r\n");
        const head = tokens.next() orelse unreachable;
        const hash = std.mem.indexOfScalar(u8, head, '#') orelse continue;
        const name = head[0..hash];
        const id = try std.fmt.parseInt(u32, head[hash + 1 ..], 16);
        if (std.mem.indexOfScalar(u8, text, '{') != null) continue;
        if (std.mem.eql(u8, name, "boolTrue") or std.mem.eql(u8, name, "boolFalse") or std.mem.eql(u8, name, "true")) continue;

        var fields: std.array_list.Managed(Field) = .init(arena);
        while (tokens.next()) |token| {
            if (std.mem.eql(u8, token, "=")) break;
            const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidField;
            var field: Field = .{ .name = token[0..colon], .kind = token[colon + 1 ..] };
            if (std.mem.indexOfScalar(u8, field.kind, '?')) |question| {
                const condition = field.kind[0..question];
                const dot = std.mem.indexOfScalar(u8, condition, '.') orelse return error.InvalidCondition;
                const group = condition[0..dot];
                const bit = try std.fmt.parseInt(u5, condition[dot + 1 ..], 10);
                for (fields.items) |prior| {
                    if (std.mem.eql(u8, prior.name, group) and std.mem.eql(u8, prior.kind, "#")) break;
                } else return error.InvalidCondition;
                field.condition = .{ .group = group, .bit = bit };
                field.kind = field.kind[question + 1 ..];
            }
            if (field.kind.len == 0) return error.InvalidField;
            try fields.append(field);
        }
        const result = tokens.next() orelse return error.MissingResult;
        if (tokens.next() != null) return error.InvalidResult;
        try declarations.append(.{ .name = name, .id = id, .section = section, .fields = fields.items, .result = result });
    }
    return declarations.items;
}

test "parse pinned API with separate flag groups" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const source = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "schema/api.tl",
        allocator,
        .limited(1024 * 1024),
    );
    const declarations = try parse(allocator, source);
    try std.testing.expectEqual(@as(usize, 2693), declarations.len);
    var found = false;
    for (declarations) |decl| {
        if (!std.mem.eql(u8, decl.name, "message")) continue;
        for (decl.fields) |field| {
            if (field.condition) |condition| {
                if (std.mem.eql(u8, condition.group, "flags2")) found = true;
            }
        }
    }
    try std.testing.expect(found);
}

/// Emit stable wire identifiers keyed by their original TL names.
pub fn emitCatalog(arena: std.mem.Allocator, writer: anytype, api: []const u8, pfs: []const u8) !void {
    var ids: std.StringHashMap(u32) = .init(arena);
    try writer.writeAll("\npub const constructor_ids = struct {\n");
    for ([_][]const u8{ api, pfs }) |source| {
        for (try parse(arena, source)) |decl| {
            const entry = try ids.getOrPut(decl.name);
            if (entry.found_existing) {
                if (entry.value_ptr.* != decl.id) return error.ConflictingConstructorId;
                continue;
            }
            entry.value_ptr.* = decl.id;
            try writer.print("    pub const @\"{s}\": u32 = 0x{x:0>8};\n", .{ decl.name, decl.id });
        }
    }
    try writer.writeAll("};\n");
}

test "catalog deduplicates PFS and rejects conflicting wire IDs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var output: std.Io.Writer.Allocating = .init(arena.allocator());
    const declaration = "auth.bindTempAuthKey#cdd42a05 perm_auth_key_id:long = Bool;";
    try emitCatalog(arena.allocator(), &output.writer, declaration, declaration);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, output.written(), "auth.bindTempAuthKey"));
    output.writer.end = 0;
    try std.testing.expectError(
        error.ConflictingConstructorId,
        emitCatalog(
            arena.allocator(),
            &output.writer,
            declaration,
            "auth.bindTempAuthKey#1 perm_auth_key_id:long = Bool;",
        ),
    );
}

test "parser handles comments, short IDs, bare vectors and flag bits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const declarations = try parse(arena.allocator(),
        \\// Header
        \\---types---
        \\entry#f flags:# flags2:# active:flags.0?true items:flags2.31?vector<IpPort> = Entry;
        \\---functions---
        \\sample.get#12 id:long = Vector<Entry>; // Tail
        \\invoke#13 {X:Type} query:!X = X;
    );
    try std.testing.expectEqual(@as(usize, 2), declarations.len);
    try std.testing.expectEqual(@as(u32, 15), declarations[0].id);
    try std.testing.expectEqualStrings("vector<IpPort>", declarations[0].fields[3].kind);
    try std.testing.expectEqual(@as(u5, 31), declarations[0].fields[3].condition.?.bit);
    try std.testing.expectEqual(Section.functions, declarations[1].section);
    try std.testing.expectEqualStrings("Vector<Entry>", declarations[1].result);
    try std.testing.expectError(error.InvalidCondition, parse(arena.allocator(), "bad#1 value:flags.0?int = Bad;"));
}
