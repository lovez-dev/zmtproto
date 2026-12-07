const std = @import("std");
const schema = @import("tl_schema.zig");

/// Indented source builder. Failures are reported once, at `finish`.
const Emitter = struct {
    buffer: std.array_list.Managed(u8),
    failed: bool = false,
    level: usize = 0,

    fn indent(self: *Emitter) void {
        self.buffer.appendNTimes(' ', self.level * 4) catch {
            self.failed = true;
        };
    }

    fn newline(self: *Emitter) void {
        self.buffer.append('\n') catch {
            self.failed = true;
        };
        self.indent();
    }

    fn write(self: *Emitter, text: []const u8) void {
        self.buffer.appendSlice(text) catch {
            self.failed = true;
        };
    }

    fn print(self: *Emitter, comptime format: []const u8, args: anytype) void {
        self.buffer.print(format, args) catch {
            self.failed = true;
        };
    }

    /// Start a block: emits `text {`, indents, and leaves the body open.
    fn open(self: *Emitter, comptime format: []const u8, args: anytype) void {
        self.print(format, args);
        self.write(" {");
        self.level += 1;
        self.newline();
    }

    /// Close the current block, then emit `suffix` and a newline.
    fn close(self: *Emitter, suffix: []const u8) void {
        self.level -= 1;
        self.newline();
        self.write("}");
        self.write(suffix);
        self.newline();
    }
};

/// Family name of a result type, or null for primitives and vectors.
fn familyName(text: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, text, "Vector<") or std.mem.startsWith(u8, text, "vector<")) return null;
    const primitives = [_][]const u8{ "int", "long", "double", "string", "bytes", "Bool", "true", "#", "int128", "int256" };
    for (primitives) |primitive| {
        if (std.mem.eql(u8, text, primitive)) return null;
    }
    return text;
}

/// Whether a direct (non-vector) reference from `from` to `to` closes a cycle.
/// Only those references are indirected, so every acyclic type stays directly
/// constructible while recursive ones keep a finite Zig representation.
const Cycles = struct {
    index: std.StringHashMap(usize),
    reaches: []std.DynamicBitSet,

    fn init(
        allocator: std.mem.Allocator,
        groups: *std.array_hash_map.String(std.array_list.Managed(schema.Declaration)),
    ) !Cycles {
        const names = groups.keys();
        var index = std.StringHashMap(usize).init(allocator);
        for (names, 0..) |key, position| try index.put(key, position);
        var reaches = try allocator.alloc(std.DynamicBitSet, names.len);
        for (reaches) |*set| set.* = try std.DynamicBitSet.initEmpty(allocator, names.len);
        for (names, 0..) |key, position| {
            const members = groups.get(key).?;
            for (members.items) |declaration| {
                for (declaration.fields) |field| {
                    const target = familyName(field.kind) orelse continue;
                    const other = index.get(target) orelse continue;
                    reaches[position].set(other);
                }
            }
        }
        // Bitset closure avoids repeating a graph search for every field.
        var changed = true;
        while (changed) {
            changed = false;
            for (reaches) |*row| {
                var other = row.iterator(.{});
                while (other.next()) |target| {
                    var incoming = reaches[target].iterator(.{});
                    while (incoming.next()) |next_target| {
                        if (row.isSet(next_target)) continue;
                        row.set(next_target);
                        changed = true;
                    }
                }
            }
        }
        return .{ .index = index, .reaches = reaches };
    }

    /// A field reference to `target` needs indirection when the target reaches back.
    fn needsIndirection(self: *const Cycles, owner: []const u8, target: []const u8) bool {
        const from = self.index.get(owner) orelse return false;
        const to = self.index.get(target) orelse return false;
        return self.reaches[to].isSet(from);
    }
};
fn pascal(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    var result = std.array_list.Managed(u8).init(allocator);
    var upper = true;
    for (text) |byte| {
        if (byte == '.' or byte == '_') {
            upper = true;
            continue;
        }
        try result.append(if (upper) std.ascii.toUpper(byte) else byte);
        upper = false;
    }
    return result.items;
}

/// Map a TL field type to its generated Zig spelling.
fn fieldType(allocator: std.mem.Allocator, text: []const u8, owner: ?[]const u8, cycles: ?*const Cycles) ![]const u8 {
    const primitives = .{
        .{ "int", "i32" },       .{ "long", "i64" },          .{ "#", "u32" },
        .{ "double", "f64" },    .{ "string", "[]const u8" }, .{ "bytes", "[]const u8" },
        .{ "Bool", "bool" },     .{ "true", "bool" },         .{ "int128", "[16]u8" },
        .{ "int256", "[32]u8" },
    };
    inline for (primitives) |pair| {
        if (std.mem.eql(u8, text, pair[0])) return pair[1];
    }
    if (std.mem.startsWith(u8, text, "Vector<") or std.mem.startsWith(u8, text, "vector<")) {
        // Vectors borrow their bytes or typed elements, so their layout stays finite.
        const item = try fieldType(allocator, text[7 .. text.len - 1], "", cycles);
        const kind = if (text[0] == 'V') "Vector" else "BareVector";
        return std.fmt.allocPrint(allocator, "response.{s}({s})", .{ kind, item });
    }
    const type_name = try pascal(allocator, text);
    const indirect = if (owner != null and cycles != null) cycles.?.needsIndirection(owner.?, text) else false;
    if (indirect or owner == null) return std.fmt.allocPrint(allocator, "response.Object(full.{s})", .{type_name});
    return std.fmt.allocPrint(allocator, "full.{s}", .{type_name});
}

fn isOptional(field: schema.Field) bool {
    return field.condition != null and !std.mem.eql(u8, field.kind, "true");
}

fn flagsMask(declaration: schema.Declaration, group: []const u8) u32 {
    var mask: u32 = 0;
    for (declaration.fields) |field| {
        if (field.condition) |condition| {
            if (std.mem.eql(u8, condition.group, group)) mask |= @as(u32, 1) << condition.bit;
        }
    }
    return mask;
}

fn emitFields(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration, owner: []const u8, cycles: *const Cycles) !void {
    for (declaration.fields) |field| {
        emitter.print("@\"{s}\": {s}{s}{s},", .{
            field.name,
            if (isOptional(field)) "?" else "",
            try fieldType(allocator, field.kind, owner, cycles),
            if (isOptional(field)) " = null" else if (std.mem.eql(u8, field.kind, "true")) " = false" else "",
        });
        emitter.newline();
    }
}

/// Emit statements that decode one constructor payload into a `payload` binding.
fn emitReadBody(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration, variant: ?[]const u8, owner: []const u8, cycles: *const Cycles) !void {
    for (declaration.fields) |field| {
        const kind = try fieldType(allocator, field.kind, owner, cycles);
        emitter.print("const @\"value_{s}\": {s}{s} = ", .{
            field.name,
            if (isOptional(field)) "?" else "",
            kind,
        });
        if (field.condition) |condition| {
            if (std.mem.eql(u8, field.kind, "true")) {
                emitter.print("(@\"value_{s}\" & (@as(u32, 1) << {d})) != 0;", .{ condition.group, condition.bit });
                emitter.newline();
                continue;
            }
            emitter.print("if ((@\"value_{s}\" & (@as(u32, 1) << {d})) != 0) ", .{ condition.group, condition.bit });
        }
        if (std.mem.eql(u8, field.kind, "string")) {
            emitter.write("try next.readString(limits.max_string_bytes)");
        } else {
            emitter.print("try readValue({s}, &next, limits)", .{kind});
        }
        if (field.condition != null) emitter.write(" else null");
        emitter.write(";");
        emitter.newline();

        if (!std.mem.eql(u8, field.kind, "#")) continue;
        const mask = flagsMask(declaration, field.name);
        if (mask == 0) continue;
        emitter.print("if (@\"value_{s}\" & ~@as(u32, 0x{x}) != 0) return error.UnknownFlags;", .{ field.name, mask });
        emitter.newline();
    }

    if (variant) |name| {
        emitter.print("const Payload = @TypeOf(@field(@as(@This(), undefined), \"{s}\"));", .{name});
        emitter.newline();
        emitter.write("const payload: Payload = .{");
    } else {
        emitter.write("const payload: @This() = .{");
    }
    emitter.level += 1;
    emitter.newline();
    for (declaration.fields) |field| {
        emitter.print(".@\"{s}\" = @\"value_{s}\",", .{ field.name, field.name });
        emitter.newline();
    }
    emitter.level -= 1;
    emitter.write("};");
}

/// Emit statements that encode `subject` for one constructor.
fn emitEncodeBody(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration, subject: []const u8, owner: []const u8, cycles: *const Cycles) !void {
    emitter.print("try next.writeInt(u32, 0x{x:0>8});", .{declaration.id});
    emitter.newline();
    for (declaration.fields) |field| {
        if (std.mem.eql(u8, field.kind, "#")) {
            const mask = flagsMask(declaration, field.name);
            if (mask != 0) {
                emitter.print("if ({s}.@\"{s}\" & ~@as(u32, 0x{x}) != 0) return error.UnknownFlags;", .{ subject, field.name, mask });
                emitter.newline();
            }
        }
        if (field.condition) |condition| {
            emitter.print("if ((({s}.@\"{s}\" & (@as(u32, 1) << {d})) != 0) != ", .{ subject, condition.group, condition.bit });
            if (std.mem.eql(u8, field.kind, "true")) {
                emitter.print("{s}.@\"{s}\") return error.InvalidFlags;", .{ subject, field.name });
                emitter.newline();
                continue;
            }
            emitter.print("({s}.@\"{s}\" != null)) return error.InvalidFlags;", .{ subject, field.name });
            emitter.newline();
            emitter.print("if ({s}.@\"{s}\") |value| {{", .{ subject, field.name });
            emitter.level += 1;
            emitter.newline();
        }
        const value = if (field.condition != null) "value" else try std.fmt.allocPrint(allocator, "{s}.@\"{s}\"", .{ subject, field.name });
        emitter.print("try writeValue({s}, &next, {s}, limits);", .{ try fieldType(allocator, field.kind, owner, cycles), value });
        emitter.newline();
        if (field.condition != null) {
            emitter.level -= 1;
            emitter.newline();
            emitter.write("}");
            emitter.newline();
        }
    }
}

fn localName(text: []const u8) []const u8 {
    const dot = std.mem.lastIndexOfScalar(u8, text, '.') orelse return text;
    return text[dot + 1 ..];
}

/// Local variant name, disambiguated with the namespace only when siblings collide.
fn variantName(allocator: std.mem.Allocator, group: []const schema.Declaration, declaration: schema.Declaration) ![]const u8 {
    const local = localName(declaration.name);
    var count: usize = 0;
    var owner: usize = 0;
    for (group, 0..) |other, index| {
        if (std.mem.eql(u8, localName(other.name), local)) count += 1;
        if (std.mem.eql(u8, other.name, declaration.name)) owner = index;
    }
    if (count == 1) return local;
    return try std.fmt.allocPrint(allocator, "{s}_{d}", .{ local, owner });
}
fn emitGroup(allocator: std.mem.Allocator, emitter: *Emitter, key: []const u8, group: []const schema.Declaration, cycles: *const Cycles) !void {
    const initial_level = emitter.level;
    const type_name = try pascal(allocator, key);
    const polymorphic = group.len > 1;

    if (polymorphic) {
        emitter.open("pub const {s} = union(enum)", .{type_name});
        for (group) |declaration| {
            emitter.open("@\"{s}\": struct", .{try variantName(allocator, group, declaration)});
            try emitFields(allocator, emitter, declaration, key, cycles);
            emitter.close(",");
        }
    } else {
        emitter.open("pub const {s} = struct", .{type_name});
        try emitFields(allocator, emitter, group[0], key, cycles);
        emitter.print("pub const constructor_id: u32 = 0x{x:0>8};", .{group[0].id});
        emitter.newline();
        if (group[0].section == .functions) {
            const result = try fieldType(allocator, group[0].result, key, cycles);
            emitter.print("pub const Result = {s};", .{result});
            emitter.newline();
        }
    }
    emitter.write("pub const tl_object = true;");
    emitter.newline();

    emitter.open("pub fn decode(body: []const u8, limits: response.Limits) response.Error!@This()", .{});
    emitter.write("var reader: tl.Reader = .{ .input = body };");
    emitter.newline();
    emitter.write("const value = try decodePrefix(&reader, limits);");
    emitter.newline();
    emitter.write("try reader.finish();");
    emitter.newline();
    emitter.write("return value;");
    emitter.close("");

    emitter.open("pub fn decodePrefix(reader: *tl.Reader, limits: response.Limits) response.Error!@This()", .{});
    emitter.write("var next = reader.*;");
    emitter.newline();
    var uses_limits = false;
    for (group) |declaration| for (declaration.fields) |field| {
        if (!std.mem.eql(u8, field.kind, "true")) uses_limits = true;
    };
    if (!uses_limits) {
        emitter.write("_ = limits;");
        emitter.newline();
    }
    emitter.write("const tag = try next.readInt(u32);");
    emitter.newline();
    emitter.write("const value: @This() = switch (tag) {");
    emitter.level += 1;
    emitter.newline();
    for (group) |declaration| {
        emitter.print("0x{x:0>8} => blk: {{", .{declaration.id});
        emitter.level += 1;
        emitter.newline();
        try emitReadBody(allocator, emitter, declaration, if (polymorphic) try variantName(allocator, group, declaration) else null, key, cycles);
        emitter.newline();
        if (polymorphic) {
            emitter.print("break :blk .{{ .@\"{s}\" = payload }};", .{try variantName(allocator, group, declaration)});
        } else {
            emitter.write("break :blk payload;");
        }
        emitter.level -= 1;
        emitter.newline();
        emitter.write("},");
        emitter.newline();
    }
    emitter.write("else => return error.UnexpectedConstructor,");
    emitter.level -= 1;
    emitter.newline();
    emitter.write("};");
    emitter.newline();
    emitter.write("reader.* = next;");
    emitter.newline();
    emitter.write("return value;");
    emitter.close("");
    emitter.open("pub fn encode(self: @This(), writer: *tl.Writer) response.Error!void", .{});
    emitter.write("return self.encodeWithLimits(writer, .{});");
    emitter.close("");
    emitter.open("pub fn encodeWithLimits(self: @This(), writer: *tl.Writer, limits: response.Limits) response.Error!void", .{});
    if (!uses_limits) {
        emitter.write("_ = limits;");
        emitter.newline();
    }
    emitter.write("var next = writer.*;");
    emitter.newline();
    if (polymorphic) {
        emitter.write("switch (self) {");
        emitter.level += 1;
        emitter.newline();
        for (group) |declaration| {
            if (declaration.fields.len == 0) {
                emitter.print(".@\"{s}\" => {{", .{try variantName(allocator, group, declaration)});
            } else {
                emitter.print(".@\"{s}\" => |payload| {{", .{try variantName(allocator, group, declaration)});
            }
            emitter.level += 1;
            emitter.newline();
            try emitEncodeBody(allocator, emitter, declaration, "payload", key, cycles);
            emitter.level -= 1;
            emitter.newline();
            emitter.write("},");
            emitter.newline();
        }
        emitter.level -= 1;
        emitter.newline();
        emitter.write("}");
    } else {
        const self_used = group[0].fields.len > 0;
        if (!self_used) {
            emitter.write("_ = self;");
            emitter.newline();
        }
        try emitEncodeBody(allocator, emitter, group[0], "self", key, cycles);
    }
    emitter.newline();
    emitter.write("writer.* = next;");
    emitter.close("");

    emitter.close(";");
    if (emitter.level != initial_level) return error.UnbalancedGeneratedBlock;
}

pub fn emit(allocator: std.mem.Allocator, writer: anytype, api: []const u8, pfs: []const u8) !void {
    var groups = std.array_hash_map.String(std.array_list.Managed(schema.Declaration)){};
    var seen = std.StringHashMap(u32).init(allocator);
    for ([_][]const u8{ api, pfs }) |source| {
        for (try schema.parse(allocator, source)) |declaration| {
            const entry = try seen.getOrPut(declaration.name);
            if (entry.found_existing) {
                if (entry.value_ptr.* != declaration.id) return error.ConflictingConstructorId;
                continue;
            }
            entry.value_ptr.* = declaration.id;
            const key = if (declaration.section == .types) declaration.result else declaration.name;
            const group = try groups.getOrPut(allocator, key);
            if (!group.found_existing) group.value_ptr.* = std.array_list.Managed(schema.Declaration).init(allocator);
            try group.value_ptr.append(declaration);
        }
    }

    var emitter: Emitter = .{ .buffer = .init(allocator) };
    emitter.write("/// Full-schema codecs. Decoded values borrow input storage, which must stay");
    emitter.newline();
    emitter.write("/// alive and unchanged while the value, its iterators or slices are used.");
    emitter.newline();
    emitter.open("pub const full = struct", .{});
    emitter.write("pub const Vector = response.Vector;");
    emitter.newline();
    emitter.write("pub const BareVector = response.BareVector;");
    emitter.newline();
    emitter.write("pub const Object = response.Object;");
    emitter.newline();
    emitter.open("pub fn readValue(comptime T: type, reader: *tl.Reader, limits: response.Limits) response.Error!T", .{});
    emitter.write("return response.readItem(T, reader, limits);");
    emitter.close("");
    emitter.open("pub fn writeValue(comptime T: type, writer: *tl.Writer, value: T, limits: response.Limits) response.Error!void", .{});
    emitter.write("return response.writeItemWithLimits(T, writer, value, limits);");
    emitter.close("");
    const cycles = try Cycles.init(allocator, &groups);
    for (groups.keys(), groups.values()) |key, group| try emitGroup(allocator, &emitter, key, group.items, &cycles);
    emitter.close(";");

    // Drop indentation trailing headings so the generated file has no whitespace-only lines.
    var clean = std.array_list.Managed(u8).init(allocator);
    var lines = std.mem.splitScalar(u8, emitter.buffer.items, '\n');
    while (lines.next()) |line| {
        try clean.appendSlice(std.mem.trimEnd(u8, line, " \t"));
        if (lines.peek() != null) try clean.append('\n');
    }
    if (emitter.failed) return error.OutOfMemory;
    try writer.writeAll("\n");
    try writer.writeAll(clean.items);
}

test "recursive edges are indirect while acyclic objects and vectors remain constructible" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const source =
        "node#01 child:Node = Node;\n" ++
        "leaf#02 value:int = Leaf;\n" ++
        "box#03 leaf:Leaf children:Vector<Node> = Box;\n" ++
        "pair#04 other:Other = Pair;\n" ++
        "other#05 pair:Pair = Other;\n";
    var groups = std.array_hash_map.String(std.array_list.Managed(schema.Declaration)){};
    for (try schema.parse(allocator, source)) |declaration| {
        const group = try groups.getOrPut(allocator, declaration.result);
        if (!group.found_existing) group.value_ptr.* = std.array_list.Managed(schema.Declaration).init(allocator);
        try group.value_ptr.append(declaration);
    }
    const cycles = try Cycles.init(allocator, &groups);
    try std.testing.expect(cycles.needsIndirection("Node", "Node"));
    try std.testing.expect(cycles.needsIndirection("Pair", "Other"));
    try std.testing.expect(!cycles.needsIndirection("Box", "Leaf"));
    try std.testing.expectEqualStrings("response.Object(full.Node)", try fieldType(allocator, "Node", "Node", &cycles));
    try std.testing.expectEqualStrings("full.Leaf", try fieldType(allocator, "Leaf", "Box", &cycles));
    try std.testing.expectEqualStrings("response.Vector(full.Node)", try fieldType(allocator, "Vector<Node>", "Box", &cycles));
}
