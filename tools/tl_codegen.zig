const std = @import("std");
const response_codegen = @import("tl_response_codegen.zig");

const Allocator = std.mem.Allocator;
const max_schema_bytes = 64 * 1024;
const pinned_schema_sha256 = "bcf6d13b0279f12461a1f7630306fc5243059b810a802fa5af4ac4cde5b68800";
const pinned_updates_schema_sha256 = "88d6a399ef22486c48e1020702b6235c024d7a45ec15ec49c8ebbe29ff65c3c8";
const max_definitions = 16;
const max_fields = 16;

const Field = struct { name: []const u8, tl_type: []const u8 };
const Definition = struct {
    name: []const u8,
    id: u32,
    result: []const u8,
    fields: [max_fields]Field = undefined,
    field_count: usize = 0,
};
const ParseError = error{ InvalidDefinition, TooManyDefinitions, TooManyFields, UnsupportedSelectedSyntax, MissingSelectedDefinition };

const selected_names = [_][]const u8{ "inputUserSelf", "inputUser", "users.getUsers", "auth.importBotAuthorization" };

fn isSelected(name: []const u8) bool {
    for (selected_names) |selected| if (std.mem.eql(u8, name, selected)) return true;
    return false;
}

fn parseSchema(allocator: Allocator, source: []const u8) (ParseError || Allocator.Error)![]const Definition {
    if (source.len > max_schema_bytes) return error.InvalidDefinition;
    const definitions = try allocator.alloc(Definition, max_definitions);
    errdefer allocator.free(definitions);
    var count: usize = 0;
    var seen: [selected_names.len]bool = @splat(false);
    var lines = std.mem.splitScalar(u8, source, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '/') continue;
        var tokens = std.mem.tokenizeAny(u8, line, " \t\r");
        const head = tokens.next() orelse continue;
        const hash = std.mem.indexOfScalar(u8, head, '#') orelse continue;
        const name = head[0..hash];
        if (!isSelected(name)) continue;
        if (count == definitions.len) return error.TooManyDefinitions;
        const id_text = head[hash + 1 ..];
        const id = std.fmt.parseInt(u32, id_text, 16) catch return error.InvalidDefinition;
        var definition: Definition = .{ .name = name, .id = id, .result = "" };
        var found_result = false;
        while (tokens.next()) |token| {
            if (std.mem.eql(u8, token, "=")) {
                const result_token = tokens.next() orelse return error.InvalidDefinition;
                definition.result = std.mem.trimRight(u8, result_token, ";");
                found_result = true;
                break;
            }
            if (std.mem.indexOfScalar(u8, token, '#') != null or std.mem.indexOfScalar(u8, token, '?') != null) return error.UnsupportedSelectedSyntax;
            const colon = std.mem.indexOfScalar(u8, token, ':') orelse return error.InvalidDefinition;
            if (definition.field_count == max_fields) return error.TooManyFields;
            const field: Field = .{ .name = token[0..colon], .tl_type = token[colon + 1 ..] };
            if (!supportedType(field.tl_type)) return error.UnsupportedSelectedSyntax;
            definition.fields[definition.field_count] = field;
            definition.field_count += 1;
        }
        if (!found_result or !supportedResult(definition.result)) return error.UnsupportedSelectedSyntax;
        for (selected_names, 0..) |selected, i| if (std.mem.eql(u8, selected, name)) {
            if (seen[i]) return error.InvalidDefinition;
            seen[i] = true;
        };
        definitions[count] = definition;
        count += 1;
    }
    for (seen) |present| if (!present) return error.MissingSelectedDefinition;
    // The source's order is immaterial: stable output uses the configured definition order.
    var ordered: [selected_names.len]Definition = undefined;
    for (selected_names, 0..) |name, index| {
        var found: ?Definition = null;
        for (definitions[0..count]) |definition| if (std.mem.eql(u8, definition.name, name)) {
            found = definition;
            break;
        };
        ordered[index] = found orelse return error.MissingSelectedDefinition;
    }
    @memcpy(definitions[0..ordered.len], &ordered);
    return definitions[0..selected_names.len];
}

fn supportedType(t: []const u8) bool {
    return std.mem.eql(u8, t, "int") or std.mem.eql(u8, t, "long") or std.mem.eql(u8, t, "string") or std.mem.eql(u8, t, "Vector<InputUser>");
}
fn supportedResult(t: []const u8) bool {
    return std.mem.eql(u8, t, "InputUser") or std.mem.eql(u8, t, "Vector<User>") or std.mem.eql(u8, t, "auth.Authorization");
}

fn appendf(out: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) !void {
    try out.writer().print(fmt, args);
}
fn appendFieldType(out: *std.ArrayList(u8), field: Field) !void {
    if (std.mem.eql(u8, field.tl_type, "int")) try out.writer().writeAll("i32") else if (std.mem.eql(u8, field.tl_type, "long")) try out.writer().writeAll("i64") else if (std.mem.eql(u8, field.tl_type, "string")) try out.writer().writeAll("[]const u8") else if (std.mem.eql(u8, field.tl_type, "Vector<InputUser>")) try out.writer().writeAll("[]const InputUser") else return error.UnsupportedSelectedSyntax;
}
fn emit(out: *std.ArrayList(u8), defs: []const Definition) !void {
    const self_def = defs[0];
    const user_def = defs[1];
    const get_users = defs[2];
    const bot_auth = defs[3];
    try out.writer().writeAll("// Generated by tools/tl_codegen.zig from schema/selected_api.tl; do not edit.\n// Source SHA-256: " ++ pinned_schema_sha256 ++ "; TDLib commit 50fe7f080e249c0d5ce58086d9ba6e0e8de26a90.\nconst std = @import(\"std\");\nconst tl = @import(\"../tl/root.zig\");\nconst response = @import(\"response_tl.zig\");\npub const connection = @import(\"connection.zig\");\npub const messages = @import(\"messages.zig\");\npub const updates = @import(\"updates.zig\");\npub const update_sync = @import(\"update_sync.zig\");\npub const channel_sync = @import(\"channel_sync.zig\");\npub const upload = @import(\"upload.zig\");\npub const dc_migration = @import(\"dc_migration.zig\");\npub const default_string_limit: usize = 4096;\n\npub const InputUser = union(enum) {\n");
    for (defs[0..2], 0..) |definition, i| {
        if (i == 0) {
            try appendf(out, "    self,\n", .{});
        } else {
            try out.writer().writeAll("    user: struct {\n");
            for (definition.fields[0..definition.field_count]) |field| {
                try appendf(out, "        {s}: ", .{field.name});
                try appendFieldType(out, field);
                try out.writer().writeAll(",\n");
            }
            try out.writer().writeAll("    },\n");
        }
    }
    try out.writer().writeAll("\n    pub const constructor_id_self: u32 = ");
    try appendf(out, "0x{x:0>8};\n", .{self_def.id});
    try out.writer().writeAll("    pub const constructor_id_user: u32 = ");
    try appendf(out, "0x{x:0>8};\n\n", .{user_def.id});
    try out.writer().writeAll("    pub fn encode(self: InputUser, writer: *tl.Writer) tl.Error!void {\n        switch (self) {\n            .self => try writer.writeInt(u32, constructor_id_self),\n            .user => |value| {\n                try writer.writeInt(u32, constructor_id_user);\n");
    for (user_def.fields[0..user_def.field_count]) |field| try appendFieldWriteValue(out, field, "value", "                ");
    try out.writer().writeAll("            },\n        }\n    }\n\n    pub fn decode(reader: *tl.Reader) tl.Error!InputUser {\n        var next = reader.*;\n        const id = try next.readInt(u32);\n        const value: InputUser = if (id == constructor_id_self) .self else if (id == constructor_id_user) .{ .user = .{\n");
    for (user_def.fields[0..user_def.field_count]) |field| try appendReadFieldValue(out, field, "next", null);
    try out.writer().writeAll("        } } else return error.UnexpectedConstructor;\n        reader.* = next;\n        return value;\n    }\n};\n\n");

    try out.writer().writeAll("pub const UsersGetUsers = struct {\n    id: []const InputUser,\n\n    pub const constructor_id: u32 = ");
    try appendf(out, "0x{x:0>8};\n\n", .{get_users.id});
    try out.writer().writeAll("    pub fn encode(self: UsersGetUsers, writer: *tl.Writer) tl.Error!void {\n        try writer.writeInt(u32, constructor_id);\n        try writer.writeVectorHeader(self.id.len);\n        for (self.id) |value| try value.encode(writer);\n    }\n\n    pub fn decode(reader: *tl.Reader, storage: []InputUser) tl.Error!UsersGetUsers {\n        var next = reader.*;\n        if (try next.readInt(u32) != constructor_id) return error.UnexpectedConstructor;\n        const count = try next.readVectorHeader(@intCast(@min(storage.len, std.math.maxInt(i32))));\n        for (storage[0..count]) |*value| value.* = try InputUser.decode(&next);\n        reader.* = next;\n        return .{ .id = storage[0..count] };\n    }\n};\n\n");

    try out.writer().writeAll("pub const ImportBotAuthorization = struct {\n");
    for (bot_auth.fields[0..bot_auth.field_count]) |field| {
        try appendf(out, "    {s}: ", .{field.name});
        try appendFieldType(out, field);
        try out.writer().writeAll(",\n");
    }
    try out.writer().writeAll("\n    pub const constructor_id: u32 = ");
    try appendf(out, "0x{x:0>8};\n\n", .{bot_auth.id});
    try out.writer().writeAll("    pub fn encode(self: ImportBotAuthorization, writer: *tl.Writer) tl.Error!void {\n        try writer.writeInt(u32, constructor_id);\n");
    try out.writer().writeAll("        if (self.api_hash.len > default_string_limit or self.bot_auth_token.len > default_string_limit) return error.LengthLimit;\n");
    for (bot_auth.fields[0..bot_auth.field_count]) |field| try appendFieldWriteValue(out, field, "self", "        ");
    try out.writer().writeAll("    }\n\n    pub fn decode(reader: *tl.Reader, max_length: usize) tl.Error!ImportBotAuthorization {\n        var next = reader.*;\n        if (try next.readInt(u32) != constructor_id) return error.UnexpectedConstructor;\n        const string_limit = @min(max_length, ");
    try appendf(out, "{d});\n        const value: ImportBotAuthorization = .{{\n", .{4096});
    for (bot_auth.fields[0..bot_auth.field_count]) |field| try appendReadFieldValue(out, field, "next", "string_limit");
    try out.writer().writeAll("        };\n        reader.* = next;\n        return value;\n    }\n};\n");
}

fn appendFieldWriteValue(out: *std.ArrayList(u8), field: Field, base: []const u8, indent: []const u8) !void {
    if (std.mem.eql(u8, field.tl_type, "int")) try appendf(out, "{s}try writer.writeInt(i32, {s}.{s});\n", .{ indent, base, field.name }) else if (std.mem.eql(u8, field.tl_type, "long")) try appendf(out, "{s}try writer.writeInt(i64, {s}.{s});\n", .{ indent, base, field.name }) else if (std.mem.eql(u8, field.tl_type, "string")) try appendf(out, "{s}try writer.writeString({s}.{s});\n", .{ indent, base, field.name }) else return error.UnsupportedSelectedSyntax;
}
fn appendReadFieldValue(out: *std.ArrayList(u8), field: Field, reader: []const u8, string_limit: ?[]const u8) !void {
    if (std.mem.eql(u8, field.tl_type, "int")) try appendf(out, "            .{s} = try {s}.readInt(i32),\n", .{ field.name, reader }) else if (std.mem.eql(u8, field.tl_type, "long")) try appendf(out, "            .{s} = try {s}.readInt(i64),\n", .{ field.name, reader }) else if (std.mem.eql(u8, field.tl_type, "string")) try appendf(out, "            .{s} = try {s}.readString({s}),\n", .{ field.name, reader, string_limit orelse "default_string_limit" }) else return error.UnsupportedSelectedSyntax;
}

fn generate(allocator: Allocator, schema: []const u8) ![]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    if (!std.mem.eql(u8, &std.fmt.bytesToHex(digest, .lower), pinned_schema_sha256)) return error.SchemaHashMismatch;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const definitions = try parseSchema(scratch, schema);
    var out = std.ArrayList(u8).init(scratch);
    defer out.deinit();
    try emit(&out, definitions);
    var response_writer = out.writer();
    try response_codegen.emit(&response_writer, schema);
    const cwd = std.fs.cwd();
    const full_schema = try cwd.readFileAlloc(scratch, "schema/api.tl", 1024 * 1024);
    const pfs_schema = try cwd.readFileAlloc(scratch, "schema/pfs.tl", max_schema_bytes);
    try @import("tl_schema.zig").emitCatalog(scratch, out.writer(), full_schema, pfs_schema);
    try @import("tl_full_codegen.zig").emit(scratch, out.writer(), full_schema, pfs_schema);
    const source = try scratch.dupeZ(u8, out.items);
    var tree = try std.zig.Ast.parse(scratch, source, .zig);
    defer tree.deinit(scratch);
    if (tree.errors.len != 0) return error.InvalidGeneratedSource;
    return tree.render(allocator);
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const schema_path = args.next() orelse return usage();
    const mode_or_path = args.next() orelse return usage();
    if (args.next() != null) return usage();
    const cwd = std.fs.cwd();
    const schema = try cwd.readFileAlloc(allocator, schema_path, max_schema_bytes);
    defer allocator.free(schema);
    const output = try generate(allocator, schema);
    defer allocator.free(output);
    if (std.mem.eql(u8, mode_or_path, "--check")) {
        const actual = cwd.readFileAlloc(allocator, "src/api/generated.zig", 8 * 1024 * 1024) catch return error.GeneratedFileMissing;
        defer allocator.free(actual);
        if (!std.mem.eql(u8, output, actual)) return error.GeneratedFileOutOfDate;
        return;
    }
    try cwd.writeFile(.{ .sub_path = mode_or_path, .data = output });
}
fn usage() error{InvalidArguments} {
    return error.InvalidArguments;
}

test "schema generation is deterministic and matches committed output" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/selected_api.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    const expected = try std.fs.cwd().readFileAlloc(std.testing.allocator, "src/api/generated.zig", 8 * 1024 * 1024);
    defer std.testing.allocator.free(expected);
    const actual = try generate(std.testing.allocator, schema);
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualSlices(u8, expected, actual);
    const repeated = try generate(std.testing.allocator, schema);
    defer std.testing.allocator.free(repeated);
    try std.testing.expectEqualSlices(u8, actual, repeated);
}

test "request grammar still rejects flags and optional fields" {
    const bad = "inputUserSelf#f7c1b13f flags:# = InputUser;\ninputUser#f21158c6 user_id:long access_hash:long = InputUser;\nusers.getUsers#d91a548 id:Vector<InputUser> = Vector<User>;\nauth.importBotAuthorization#67a3ff2c flags:int api_id:int api_hash:string bot_auth_token:string = auth.Authorization;\n";
    try std.testing.expectError(error.UnsupportedSelectedSyntax, parseSchema(std.testing.allocator, bad));
}

test "handwritten text and service update codecs use the pinned schema declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/message_updates.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings(pinned_updates_schema_sha256, &std.fmt.bytesToHex(digest, .lower));
}

test "PFS codecs retain their exact upstream declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/pfs.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings("f92c3ce72b13da59545542fa3697590b57e70c5c4293728ffbe84cd3b214a88e", &std.fmt.bytesToHex(digest, .lower));
}

test "multi-DC codecs retain their exact upstream declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/dc_migration.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings("3673f058b63268df33a895cebbecd8ef29c047ce2fb6bd14ecc29e692097ef50", &std.fmt.bytesToHex(digest, .lower));
}

test "file upload codecs retain their exact upstream declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/file_upload.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings("3791d130a9511581fa9c9c56596d3fade99736c31577ec3f8050f8ba1f109724", &std.fmt.bytesToHex(digest, .lower));
}

test "channel difference codecs retain their exact upstream declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/channel_sync.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings("7f49e56b7efd0b3a541dad9d8c1264a7793836657c4ef7e221c1ba9ce397f660", &std.fmt.bytesToHex(digest, .lower));
}

test "difference codecs retain their exact upstream declarations" {
    const schema = try std.fs.cwd().readFileAlloc(std.testing.allocator, "schema/update_sync.tl", max_schema_bytes);
    defer std.testing.allocator.free(schema);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(schema, &digest, .{});
    try std.testing.expectEqualStrings("61ae505dffa10b43a8781bd871c74f1c6d2a0fbb505cff4bf2efd5c0b48ee162", &std.fmt.bytesToHex(digest, .lower));
}
