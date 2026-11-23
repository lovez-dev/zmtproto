const std = @import("std");
const schema = @import("tl_schema.zig");

fn name(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    var result = std.ArrayList(u8).init(allocator);
    var upper = true;
    for (text) |byte| {
        if (byte == '.' or byte == '_') {
            upper = true;
        } else {
            try result.append(if (upper) std.ascii.toUpper(byte) else byte);
            upper = false;
        }
    }
    return result.items;
}

fn fieldType(allocator: std.mem.Allocator, text: []const u8) anyerror![]const u8 {
    const primitives = .{ .{ "int", "i32" }, .{ "long", "i64" }, .{ "#", "u32" }, .{ "double", "f64" }, .{ "string", "[]const u8" }, .{ "bytes", "[]const u8" }, .{ "Bool", "bool" }, .{ "true", "bool" }, .{ "int128", "[16]u8" }, .{ "int256", "[32]u8" } };
    inline for (primitives) |pair| if (std.mem.eql(u8, text, pair[0])) return pair[1];
    if (std.mem.startsWith(u8, text, "Vector<") or std.mem.startsWith(u8, text, "vector<")) {
        const item = try fieldType(allocator, text[7 .. text.len - 1]);
        return std.fmt.allocPrint(allocator, "response.{s}({s})", .{ if (text[0] == 'V') "Vector" else "BareVector", item });
    }
    return std.fmt.allocPrint(allocator, "response.Object(full.{s})", .{try name(allocator, text)});
}

fn fields(allocator: std.mem.Allocator, writer: anytype, declaration: schema.Declaration) !void {
    for (declaration.fields) |field| {
        try writer.print("@\"{s}\": {s}{s},\n", .{ field.name, if (field.condition != null and !std.mem.eql(u8, field.kind, "true")) "?" else "", try fieldType(allocator, field.kind) });
    }
}

fn readFields(allocator: std.mem.Allocator, writer: anytype, declaration: schema.Declaration) !void {
    for (declaration.fields) |field| {
        try writer.print("const @\"field_{s}\": {s}{s} = ", .{ field.name, if (field.condition != null and !std.mem.eql(u8, field.kind, "true")) "?" else "", try fieldType(allocator, field.kind) });
        if (field.condition) |condition| {
            if (std.mem.eql(u8, field.kind, "true")) {
                try writer.print("(@\"field_{s}\" & (@as(u32, 1) << {d})) != 0;\n", .{ condition.group, condition.bit });
                continue;
            }
            try writer.print("if ((@\"field_{s}\" & (@as(u32, 1) << {d})) != 0) ", .{ condition.group, condition.bit });
        }
        if (std.mem.eql(u8, field.kind, "string")) {
            try writer.writeAll("try inner.readString(local_limits.max_string_bytes)");
        } else {
            try writer.print("try response.readItem({s}, &inner, local_limits)", .{try fieldType(allocator, field.kind)});
        }
        if (field.condition != null) try writer.writeAll(" else null");
        try writer.writeAll(";\n");
        if (std.mem.eql(u8, field.kind, "#")) {
            var mask: u32 = 0;
            for (declaration.fields) |other| {
                if (other.condition) |condition| {
                    if (std.mem.eql(u8, condition.group, field.name)) mask |= @as(u32, 1) << condition.bit;
                }
            }
            if (mask != 0) try writer.print("if (@\"field_{s}\" & ~@as(u32, 0x{x}) != 0) return error.UnknownFlags;\n", .{ field.name, mask });
        }
    }
    try writer.writeAll("return .{\n");
    for (declaration.fields) |field| try writer.print(".@\"{s}\" = @\"field_{s}\",\n", .{ field.name, field.name });
    try writer.writeAll("};\n");
}

fn writeFields(allocator: std.mem.Allocator, writer: anytype, declaration: schema.Declaration) !void {
    try writer.print("try next.writeInt(u32, 0x{x:0>8});\n", .{declaration.id});
    for (declaration.fields) |field| {
        if (std.mem.eql(u8, field.kind, "#")) {
            var mask: u32 = 0;
            for (declaration.fields) |other| if (other.condition) |condition| {
                if (std.mem.eql(u8, condition.group, field.name)) mask |= @as(u32, 1) << condition.bit;
            };
            if (mask != 0) try writer.print("if (payload.@\"{s}\" & ~@as(u32, 0x{x}) != 0) return error.UnknownFlags;\n", .{ field.name, mask });
        }
        if (field.condition) |condition| {
            try writer.print("if (((payload.@\"{s}\" & (@as(u32, 1) << {d})) != 0) != ", .{ condition.group, condition.bit });
            if (std.mem.eql(u8, field.kind, "true")) {
                try writer.print("payload.@\"{s}\") return error.InvalidFlags;\n", .{field.name});
                continue;
            }
            try writer.print("(payload.@\"{s}\" != null)) return error.InvalidFlags;\nif (payload.@\"{s}\") |item| {{\n", .{ field.name, field.name });
        }
        const expression = if (field.condition != null) "item" else try std.fmt.allocPrint(allocator, "payload.@\"{s}\"", .{field.name});
        if (std.mem.eql(u8, field.kind, "string") or std.mem.eql(u8, field.kind, "bytes")) {
            try writer.print("if ({s}.len > 4096) return error.LengthLimit;\n", .{expression});
        }
        try writer.print("try response.writeItem({s}, &next, {s});\n", .{ try fieldType(allocator, field.kind), expression });
        if (field.condition != null) try writer.writeAll("}\n");
    }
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
    try writer.writeAll("\n/// Full-schema borrowed decoders. Input storage must remain alive and unchanged.\npub const full = struct {\n");
    for (groups.keys(), groups.values()) |key, group| {
        const type_name = try name(allocator, key);
        const union_type = group.items.len > 1;
        try writer.print("pub const {s} = {s} {{\n", .{ type_name, if (union_type) "union(enum)" else "struct" });
        if (union_type) {
            for (group.items) |declaration| {
                try writer.print("@\"{s}\": struct {{\n", .{declaration.name});
                try fields(allocator, writer, declaration);
                try writer.writeAll("},\n");
            }
        } else try fields(allocator, writer, group.items[0]);
        if (!union_type) {
            const declaration = group.items[0];
            try writer.print("pub const constructor_id: u32 = 0x{x:0>8};\n", .{declaration.id});
            if (declaration.section == .functions) {
                const result = try fieldType(allocator, declaration.result);
                const result_type = if (std.mem.startsWith(u8, result, "response.Object(")) result[16 .. result.len - 1] else result;
                try writer.print("pub const Result = {s};\n", .{result_type});
            }
        }
        try writer.writeAll("pub fn decode(body: []const u8, limits: response.Limits) response.Error!@This() {\nvar reader: tl.Reader = .{ .input = body };\nconst value = try decodePrefix(&reader, limits);\ntry reader.finish();\nreturn value;\n}\n");
        try writer.writeAll("pub fn decodePrefix(reader: *tl.Reader, limits: response.Limits) response.Error!@This() {\nvar next = reader.*;\nconst tag = try next.readInt(u32);\nconst value: @This() = switch(tag) {\n");
        for (group.items) |declaration| {
            try writer.print("0x{x:0>8} => blk: {{\n", .{declaration.id});
            // Decode flags and values in wire order through a local helper.
            try writer.writeAll("const Payload = ");
            if (union_type) try writer.print("@TypeOf(@field(@as(@This(), undefined), \"{s}\"));\n", .{declaration.name}) else try writer.writeAll("@This();\n");
            try writer.writeAll("const Helper = struct { fn read(input: *tl.Reader, bounds: response.Limits) response.Error!Payload {\nvar inner = input.*;\n_ = &inner;\nconst local_limits = bounds;\n_ = &local_limits;\ndefer input.* = inner;\n");
            try readFields(allocator, writer, declaration);
            try writer.writeAll("} };\n");
            if (union_type) try writer.print("break :blk .{{ .@\"{s}\" = try Helper.read(&next, limits) }};\n", .{declaration.name}) else try writer.writeAll("break :blk try Helper.read(&next, limits);\n");
            try writer.writeAll("},\n");
        }
        try writer.writeAll("else => return error.UnexpectedConstructor,\n};\nreader.* = next;\nreturn value;\n}\n");
        try writer.writeAll("pub fn encode(self: @This(), writer: *tl.Writer) response.Error!void {\nvar next = writer.*;\n");
        if (union_type) {
            try writer.writeAll("switch (self) {\n");
            for (group.items) |declaration| {
                try writer.print(".@\"{s}\" => |payload| {{\n_ = &payload;\n", .{declaration.name});
                try writeFields(allocator, writer, declaration);
                try writer.writeAll("},\n");
            }
            try writer.writeAll("}\n");
        } else {
            try writer.writeAll("const payload = self;\n_ = &payload;\n");
            try writeFields(allocator, writer, group.items[0]);
        }
        try writer.writeAll("writer.* = next;\n}\n};\n");
    }
    try writer.writeAll("};\n");
}
