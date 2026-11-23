const std = @import("std");
const schema = @import("tl_schema.zig");

/// Indented source builder. Failures are reported once, at `finish`.
const Emitter = struct {
    buffer: std.ArrayList(u8),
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
        self.buffer.writer().print(format, args) catch {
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

fn pascal(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    var result = std.ArrayList(u8).init(allocator);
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
fn fieldType(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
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
        const item = try fieldType(allocator, text[7 .. text.len - 1]);
        const kind = if (text[0] == 'V') "Vector" else "BareVector";
        return std.fmt.allocPrint(allocator, "response.{s}({s})", .{ kind, item });
    }
    return std.fmt.allocPrint(allocator, "response.Object(full.{s})", .{try pascal(allocator, text)});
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

fn emitFields(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration) !void {
    for (declaration.fields) |field| {
        emitter.print("@\"{s}\": {s}{s},", .{
            field.name,
            if (isOptional(field)) "?" else "",
            try fieldType(allocator, field.kind),
        });
        emitter.newline();
    }
}

/// Emit statements that decode one constructor payload into a `payload` binding.
fn emitReadBody(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration, variant: ?[]const u8) !void {
    for (declaration.fields) |field| {
        const kind = try fieldType(allocator, field.kind);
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
fn emitEncodeBody(allocator: std.mem.Allocator, emitter: *Emitter, declaration: schema.Declaration, subject: []const u8) !void {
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
        if (std.mem.eql(u8, field.kind, "string") or std.mem.eql(u8, field.kind, "bytes")) {
            emitter.print("if ({s}.len > 4096) return error.LengthLimit;", .{value});
            emitter.newline();
        }
        emitter.print("try writeValue({s}, &next, {s});", .{ try fieldType(allocator, field.kind), value });
        emitter.newline();
        if (field.condition != null) {
            emitter.level -= 1;
            emitter.newline();
            emitter.write("}");
            emitter.newline();
        }
    }
}

fn emitGroup(allocator: std.mem.Allocator, emitter: *Emitter, key: []const u8, group: []const schema.Declaration) !void {
    const type_name = try pascal(allocator, key);
    const polymorphic = group.len > 1;

    if (polymorphic) {
        emitter.open("pub const {s} = union(enum)", .{type_name});
        for (group) |declaration| {
            emitter.open("@\"{s}\": struct", .{declaration.name});
            try emitFields(allocator, emitter, declaration);
            emitter.close(",");
        }
    } else {
        emitter.open("pub const {s} = struct", .{type_name});
        try emitFields(allocator, emitter, group[0]);
        emitter.print("pub const constructor_id: u32 = 0x{x:0>8};", .{group[0].id});
        emitter.newline();
        if (group[0].section == .functions) {
            const result = try fieldType(allocator, group[0].result);
            const bare = if (std.mem.startsWith(u8, result, "response.Object(")) result[16 .. result.len - 1] else result;
            emitter.print("pub const Result = {s};", .{bare});
            emitter.newline();
        }
    }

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
        try emitReadBody(allocator, emitter, declaration, if (polymorphic) declaration.name else null);
        emitter.newline();
        if (polymorphic) {
            emitter.print("break :blk .{{ .@\"{s}\" = payload }};", .{declaration.name});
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
    emitter.write("var next = writer.*;");
    emitter.newline();
    if (polymorphic) {
        emitter.write("switch (self) {");
        emitter.level += 1;
        emitter.newline();
        for (group) |declaration| {
            if (declaration.fields.len == 0) {
                emitter.print(".@\"{s}\" => {{", .{declaration.name});
            } else {
                emitter.print(".@\"{s}\" => |payload| {{", .{declaration.name});
            }
            emitter.level += 1;
            emitter.newline();
            try emitEncodeBody(allocator, emitter, declaration, "payload");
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
        try emitEncodeBody(allocator, emitter, group[0], "self");
    }
    emitter.newline();
    emitter.write("writer.* = next;");
    emitter.close("");

    emitter.close(";");
}

pub fn emit(allocator: std.mem.Allocator, writer: anytype, api: []const u8, pfs: []const u8) !void {
    var groups = std.StringArrayHashMap(std.ArrayList(schema.Declaration)).init(allocator);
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
            const group = try groups.getOrPut(key);
            if (!group.found_existing) group.value_ptr.* = std.ArrayList(schema.Declaration).init(allocator);
            try group.value_ptr.append(declaration);
        }
    }

    var emitter: Emitter = .{ .buffer = .init(allocator) };
    emitter.write("/// Full-schema codecs. Decoded values borrow input storage, which must stay");
    emitter.newline();
    emitter.write("/// alive and unchanged while the value, its iterators or slices are used.");
    emitter.newline();
    emitter.open("pub const full = struct", .{});
    emitter.open("pub fn readValue(comptime T: type, reader: *tl.Reader, limits: response.Limits) response.Error!T", .{});
    emitter.write("return response.readItem(T, reader, limits);");
    emitter.close("");
    emitter.open("pub fn writeValue(comptime T: type, writer: *tl.Writer, value: T) response.Error!void", .{});
    emitter.write("return response.writeItem(T, writer, value);");
    emitter.close("");
    for (groups.keys(), groups.values()) |key, group| try emitGroup(allocator, &emitter, key, group.items);
    emitter.close(";");

    // Drop indentation trailing headings so the generated file has no whitespace-only lines.
    var clean = std.ArrayList(u8).init(allocator);
    var lines = std.mem.splitScalar(u8, emitter.buffer.items, '\n');
    while (lines.next()) |line| {
        try clean.appendSlice(std.mem.trimRight(u8, line, " \t"));
        if (lines.peek() != null) try clean.append('\n');
    }
    if (emitter.failed) return error.OutOfMemory;
    try writer.writeAll("\n");
    try writer.writeAll(clean.items);
}
