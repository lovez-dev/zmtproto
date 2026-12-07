//! Compare the pinned TL declarations under `schema/` with the rolling
//! upstream API sources: TGScheme/main_api.tl, TDLib master telegram_api.tl
//! and TDesktop dev api.tl. The check fails only when every candidate agrees
//! that a pinned declaration changed or disappeared, because that means the
//! hand-written decoders are obsolete everywhere and need review before the
//! next layer bump. Per-candidate differences are layer skew and are only
//! reported. `schema/pfs.tl` holds MTProto handshake types that no API
//! candidate carries, so its absences are expected.
//!
//! The tool reads local files only; the workflow downloads the candidates
//! into `out/upstream/` first. Usage:
//!   zig build check-upstream -- <source.tl>... [<tdlib-Version.h>]

const std = @import("std");

const max_bytes = 4 * 1024 * 1024;
const schema_dir = "schema";
/// Declarations in this pinned file come from mtproto_api.tl, which the API
/// candidates do not carry; their absence is not drift.
const mtproto_pin_file = "schema/pfs.tl";

const Pin = struct { hash: []const u8, file: []const u8 };
const Conflict = struct { name: []const u8, first_file: []const u8, first_hash: []const u8, second_file: []const u8, second_hash: []const u8 };
const Candidate = struct { label: []const u8, layer: ?u32, decls: std.StringHashMap([]const u8) };
const Row = struct { name: []const u8, file: []const u8, pinned: []const u8, cells: []const ?[]const u8 };
const Named = struct { name: []const u8, file: []const u8 };

const Report = struct {
    allocator: std.mem.Allocator,
    conflicts: std.array_list.Managed(Conflict),
    consensus: std.array_list.Managed(Row),
    vanished: std.array_list.Managed(Named),
    expected: std.array_list.Managed(Named),
    skew: std.array_list.Managed(Row),
    partial: std.array_list.Managed(Row),

    fn init(allocator: std.mem.Allocator) Report {
        return .{
            .allocator = allocator,
            .conflicts = .init(allocator),
            .consensus = .init(allocator),
            .vanished = .init(allocator),
            .expected = .init(allocator),
            .skew = .init(allocator),
            .partial = .init(allocator),
        };
    }

    fn deinit(self: *Report) void {
        for ([_]*std.array_list.Managed(Row){ &self.consensus, &self.skew, &self.partial }) |list| {
            for (list.items) |row| self.allocator.free(row.cells);
            list.deinit();
        }
        self.conflicts.deinit();
        self.vanished.deinit();
        self.expected.deinit();
    }

    fn failed(self: *const Report) bool {
        return self.conflicts.items.len != 0 or self.consensus.items.len != 0 or self.vanished.items.len != 0;
    }
};

fn validName(s: []const u8) bool {
    if (s.len == 0) return false;
    if (!std.ascii.isAlphabetic(s[0]) and s[0] != '_') return false;
    for (s[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '.') return false;
    }
    return true;
}

/// Constructor hashes are printed without leading zeros, so accept 1..8 hex
/// digits instead of assuming a fixed width.
fn validHash(s: []const u8) bool {
    if (s.len == 0 or s.len > 8) return false;
    for (s) |c| {
        const hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
        if (!hex) return false;
    }
    return true;
}

/// One declaration per `;`: comments are cut per line first (a `;` inside a
/// comment must not close anything) and a declaration may wrap across lines,
/// so the first word of each piece only replaces one that has no `#` yet.
fn parseDecls(allocator: std.mem.Allocator, text: []const u8) !std.StringHashMap([]const u8) {
    var map = std.StringHashMap([]const u8).init(allocator);
    errdefer map.deinit();
    var token: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const cut = std.mem.indexOf(u8, raw_line, "//") orelse raw_line.len;
        var rest = raw_line[0..cut];
        while (true) {
            const semi = std.mem.indexOfScalar(u8, rest, ';');
            const piece = if (semi) |idx| rest[0..idx] else rest;
            if (token == null or std.mem.indexOfScalar(u8, token.?, '#') == null) {
                var words = std.mem.tokenizeAny(u8, piece, " \t\r");
                if (words.next()) |word| token = word;
            }
            if (semi == null) break;
            rest = rest[semi.? + 1 ..];
            const decl = token;
            token = null;
            const first = decl orelse continue;
            const hash_start = std.mem.indexOfScalar(u8, first, '#') orelse continue;
            const name = first[0..hash_start];
            const hash = first[hash_start + 1 ..];
            if (!validName(name) or !validHash(hash)) continue;
            const gop = try map.getOrPut(name);
            if (!gop.found_existing) gop.value_ptr.* = hash;
        }
    }
    return map;
}

/// First number after `key`, used for `// LAYER ` in a schema file and
/// `MTPROTO_LAYER = ` in tdlib's Version.h, which has no layer comment.
fn findNumber(text: []const u8, key: []const u8) ?u32 {
    const idx = std.mem.indexOf(u8, text, key) orelse return null;
    var end = idx + key.len;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    if (end == idx + key.len) return null;
    return std.fmt.parseInt(u32, text[idx + key.len .. end], 10) catch null;
}

fn insertPin(
    pins: *std.StringHashMap(Pin),
    conflicts: *std.array_list.Managed(Conflict),
    name: []const u8,
    hash: []const u8,
    file: []const u8,
) !void {
    const gop = try pins.getOrPut(name);
    if (!gop.found_existing) {
        gop.value_ptr.* = .{ .hash = hash, .file = file };
        return;
    }
    if (std.mem.eql(u8, gop.value_ptr.hash, hash)) return;
    try conflicts.append(.{
        .name = name,
        .first_file = gop.value_ptr.file,
        .first_hash = gop.value_ptr.hash,
        .second_file = file,
        .second_hash = hash,
    });
}

fn lessThanStrings(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn classify(allocator: std.mem.Allocator, pins: *const std.StringHashMap(Pin), candidates: []const Candidate) !Report {
    var report = Report.init(allocator);
    errdefer report.deinit();

    var names = std.array_list.Managed([]const u8).init(allocator);
    defer names.deinit();
    var pin_it = pins.iterator();
    while (pin_it.next()) |entry| try names.append(entry.key_ptr.*);
    std.mem.sort([]const u8, names.items, {}, lessThanStrings);

    for (names.items) |name| {
        const pin = pins.get(name).?;
        var cells = std.array_list.Managed(?[]const u8).init(allocator);
        defer cells.deinit();
        var containing: usize = 0;
        var changed: usize = 0;
        var absent: usize = 0;
        for (candidates) |candidate| {
            const upstream = candidate.decls.get(name);
            if (upstream) |hash| {
                containing += 1;
                if (std.mem.eql(u8, hash, pin.hash)) {
                    try cells.append(hash);
                } else {
                    changed += 1;
                    try cells.append(hash);
                }
            } else {
                absent += 1;
                try cells.append(null);
            }
        }
        const row: Row = .{
            .name = name,
            .file = pin.file,
            .pinned = pin.hash,
            .cells = try cells.toOwnedSlice(),
        };
        if (containing == 0) {
            const named: Named = .{ .name = name, .file = pin.file };
            report.allocator.free(row.cells);
            if (std.mem.eql(u8, pin.file, mtproto_pin_file)) {
                try report.expected.append(named);
            } else {
                try report.vanished.append(named);
            }
        } else if (changed == containing) {
            try report.consensus.append(row);
        } else if (changed > 0) {
            try report.skew.append(row);
        } else if (absent > 0) {
            try report.partial.append(row);
        } else {
            report.allocator.free(row.cells);
        }
    }
    return report;
}

fn writeRowTable(writer: anytype, rows: []const Row, candidates: []const Candidate) !void {
    try writer.writeAll("| Declaration | Schema file | Pinned |");
    for (candidates) |candidate| try writer.print(" {s} |", .{candidate.label});
    try writer.writeAll("\n| --- | --- | --- |");
    for (candidates) |_| try writer.writeAll(" --- |");
    try writer.writeAll("\n");
    for (rows) |row| {
        try writer.print("| `{s}` | `{s}` | `{s}` |", .{ row.name, row.file, row.pinned });
        for (row.cells) |cell| {
            if (cell) |hash| {
                try writer.print(" `{s}` |", .{hash});
            } else {
                try writer.writeAll(" — |");
            }
        }
        try writer.writeAll("\n");
    }
}

fn writeNamedList(writer: anytype, rows: []const Named) !void {
    for (rows) |row| try writer.print("- `{s}` (`{s}`)\n", .{ row.name, row.file });
}

fn render(allocator: std.mem.Allocator, report: *const Report, candidates: []const Candidate, pin_count: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const writer = &out.writer;

    try writer.writeAll("## Upstream TL source check\n\n");
    if (report.failed()) {
        try writer.writeAll("**FAILED** — every candidate disagrees with a pinned declaration.\n\n");
    } else {
        try writer.writeAll("**OK** — no pinned declaration is obsolete across all candidates.\n\n");
    }
    try writer.print("Pinned declarations: {d} from `schema/*.tl`.\n\n", .{pin_count});

    try writer.writeAll("| Candidate | Layer | Declarations |\n| --- | --- | --- |\n");
    for (candidates) |candidate| {
        try writer.print("| `{s}` | ", .{candidate.label});
        if (candidate.layer) |layer| try writer.print("{d}", .{layer}) else try writer.writeAll("?");
        try writer.print(" | {d} |\n", .{candidate.decls.count()});
    }
    try writer.writeAll("\n");

    try writer.writeAll("### Pinned schema self-conflict (fails the check)\n\n");
    if (report.conflicts.items.len == 0) {
        try writer.writeAll("None.\n\n");
    } else {
        for (report.conflicts.items) |c| {
            try writer.print("- `{s}`: `{s}` `{s}` vs `{s}` `{s}`\n", .{ c.name, c.first_file, c.first_hash, c.second_file, c.second_hash });
        }
        try writer.writeAll("\n");
    }

    try writer.writeAll("### Consensus drift: changed in every candidate (fails the check)\n\n");
    if (report.consensus.items.len == 0) {
        try writer.writeAll("None.\n\n");
    } else {
        try writeRowTable(writer, report.consensus.items, candidates);
        try writer.writeAll("\n");
    }

    try writer.writeAll("### Vanished from every candidate (fails the check)\n\n");
    if (report.vanished.items.len == 0) {
        try writer.writeAll("None.\n\n");
    } else {
        try writeNamedList(writer, report.vanished.items);
        try writer.writeAll("\n");
    }

    try writer.writeAll("### Layer skew: changed in some candidates (reported only)\n\n");
    if (report.skew.items.len == 0) {
        try writer.writeAll("None.\n\n");
    } else {
        try writeRowTable(writer, report.skew.items, candidates);
        try writer.writeAll("\n");
    }

    try writer.writeAll("### Missing from some candidates (reported only)\n\n");
    if (report.partial.items.len == 0) {
        try writer.writeAll("None.\n\n");
    } else {
        try writeRowTable(writer, report.partial.items, candidates);
        try writer.writeAll("\n");
    }

    try writer.print("### Absent from every candidate (expected for `{s}`)\n\n", .{mtproto_pin_file});
    if (report.expected.items.len == 0) {
        try writer.writeAll("None.\n");
    } else {
        try writeNamedList(writer, report.expected.items);
    }

    return out.toOwnedSlice();
}

fn appendSummary(io: std.Io, environ: *const std.process.Environ.Map, markdown: []const u8) !void {
    const path = environ.get("GITHUB_STEP_SUMMARY") orelse return;
    const file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .write_only });
    defer file.close(io);
    const size = (try file.stat(io)).size;
    try file.writePositionalAll(io, markdown, size);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = std.heap.page_allocator;
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, allocator);
    defer args.deinit();
    _ = args.next();

    var paths = std.array_list.Managed([]const u8).init(allocator);
    defer paths.deinit();
    while (args.next()) |arg| try paths.append(arg);
    if (paths.items.len == 0) {
        std.debug.print("usage: zig build check-upstream -- <source.tl>... [<tdlib-Version.h>]\n", .{});
        std.process.exit(2);
    }

    // Keep every read buffer alive: pins and declaration maps borrow from it.
    var owned = std.array_list.Managed([]u8).init(allocator);
    defer {
        for (owned.items) |text| allocator.free(text);
        owned.deinit();
    }

    var fallback_layer: ?u32 = null;
    var tl_paths = std.array_list.Managed([]const u8).init(allocator);
    defer tl_paths.deinit();
    var tl_texts = std.array_list.Managed([]const u8).init(allocator);
    defer tl_texts.deinit();
    for (paths.items) |path| {
        const text = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_bytes)) catch |err| {
            std.debug.print("cannot read {s}: {s}\n", .{ path, @errorName(err) });
            std.process.exit(2);
        };
        try owned.append(text);
        if (std.mem.endsWith(u8, path, ".h")) {
            if (findNumber(text, "MTPROTO_LAYER = ")) |layer| fallback_layer = layer;
        } else {
            try tl_paths.append(path);
            try tl_texts.append(text);
        }
    }
    if (tl_paths.items.len == 0) {
        std.debug.print("no .tl candidate given; usage: zig build check-upstream -- <source.tl>... [<tdlib-Version.h>]\n", .{});
        std.process.exit(2);
    }

    var candidates = std.array_list.Managed(Candidate).init(allocator);
    defer {
        for (candidates.items) |*candidate| candidate.decls.deinit();
        candidates.deinit();
    }
    for (tl_paths.items, tl_texts.items) |path, text| {
        const decls = parseDecls(allocator, text) catch |err| {
            std.debug.print("cannot parse {s}: {s}\n", .{ path, @errorName(err) });
            std.process.exit(2);
        };
        if (decls.count() == 0) {
            std.debug.print("no declarations parsed from {s}; is the download intact?\n", .{path});
            std.process.exit(2);
        }
        const label = try allocator.dupe(u8, std.fs.path.stem(path));
        try owned.append(label);
        try candidates.append(.{
            .label = label,
            .layer = findNumber(text, "// LAYER ") orelse fallback_layer,
            .decls = decls,
        });
    }

    var pins = std.StringHashMap(Pin).init(allocator);
    defer pins.deinit();
    var conflicts = std.array_list.Managed(Conflict).init(allocator);
    defer conflicts.deinit();
    var schema_dir_handle = std.Io.Dir.cwd().openDir(io, schema_dir, .{ .iterate = true }) catch |err| {
        std.debug.print("cannot open {s}/: {s}\n", .{ schema_dir, @errorName(err) });
        std.process.exit(2);
    };
    defer schema_dir_handle.close(io);
    var file_names = std.array_list.Managed([]const u8).init(allocator);
    defer file_names.deinit();
    {
        var it = schema_dir_handle.iterate();
        while (try it.next(io)) |entry| {
            if (!std.mem.endsWith(u8, entry.name, ".tl")) continue;
            const name = try allocator.dupe(u8, entry.name);
            try owned.append(name);
            try file_names.append(name);
        }
    }
    std.mem.sort([]const u8, file_names.items, {}, lessThanStrings);
    for (file_names.items) |file_name| {
        const text = schema_dir_handle.readFileAlloc(io, file_name, allocator, .limited(max_bytes)) catch |err| {
            std.debug.print("cannot read {s}/{s}: {s}\n", .{ schema_dir, file_name, @errorName(err) });
            std.process.exit(2);
        };
        try owned.append(text);
        var decls = parseDecls(allocator, text) catch |err| {
            std.debug.print("cannot parse {s}/{s}: {s}\n", .{ schema_dir, file_name, @errorName(err) });
            std.process.exit(2);
        };
        defer decls.deinit();
        var it = decls.iterator();
        while (it.next()) |entry| {
            const pin_file = try allocator.alloc(u8, schema_dir.len + 1 + file_name.len);
            @memcpy(pin_file[0..schema_dir.len], schema_dir);
            pin_file[schema_dir.len] = '/';
            @memcpy(pin_file[schema_dir.len + 1 ..], file_name);
            try owned.append(pin_file);
            try insertPin(&pins, &conflicts, entry.key_ptr.*, entry.value_ptr.*, pin_file);
        }
    }
    if (pins.count() == 0) {
        std.debug.print("no pinned declarations found under {s}/; run from the repository root\n", .{schema_dir});
        std.process.exit(2);
    }

    var report = classify(allocator, &pins, candidates.items) catch |err| {
        std.debug.print("classification failed: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };
    defer report.deinit();
    // classify owns its own conflicts copy only through the shared allocator;
    // mirror the load-time conflicts so self-conflicts appear in the report.
    for (conflicts.items) |conflict| try report.conflicts.append(conflict);

    const markdown = render(allocator, &report, candidates.items, pins.count()) catch |err| {
        std.debug.print("report failed: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };
    defer allocator.free(markdown);
    std.debug.print("{s}", .{markdown});
    appendSummary(io, init.environ_map, markdown) catch |err| {
        std.debug.print("cannot append GITHUB_STEP_SUMMARY: {s}\n", .{@errorName(err)});
        std.process.exit(2);
    };
    if (report.failed()) std.process.exit(1);
}

test "parseDecls handles wrapped declarations, comments and short hashes" {
    const text =
        \\// LAYER 233
        \\// comment line
        \\boolFalse#bc799737 = Bool;
        \\inputPeerChannelFromMessage#bd2a0840 peer:InputPeer msg_id:int
        \\    user_id:long access_hash:long = InputPeer;
        \\updateChannelTooLong#f4e4e5a channel_id:long pts:flags.0?int = Update;
        \\int ? = Int;
    ;
    var map = try parseDecls(std.testing.allocator, text);
    defer map.deinit();
    try std.testing.expectEqual(@as(usize, 3), map.count());
    try std.testing.expectEqualStrings("bc799737", map.get("boolFalse").?);
    try std.testing.expectEqualStrings("bd2a0840", map.get("inputPeerChannelFromMessage").?);
    try std.testing.expectEqualStrings("f4e4e5a", map.get("updateChannelTooLong").?);
}

test "findNumber reads the layer comment and the Version.h fallback" {
    try std.testing.expectEqual(@as(?u32, 233), findNumber("// LAYER 233\nint ? = Int;\n", "// LAYER "));
    try std.testing.expectEqual(@as(?u32, null), findNumber("no layer here", "// LAYER "));
    try std.testing.expectEqual(@as(?u32, 234), findNumber("constexpr int32 MTPROTO_LAYER = 234;\n", "MTPROTO_LAYER = "));
}

test "insertPin records a hash conflict across schema files" {
    const allocator = std.testing.allocator;
    var pins = std.StringHashMap(Pin).init(allocator);
    defer pins.deinit();
    var conflicts = std.array_list.Managed(Conflict).init(allocator);
    defer conflicts.deinit();
    try insertPin(&pins, &conflicts, "widget#1", "aaaaaaaa", "schema/a.tl");
    try insertPin(&pins, &conflicts, "widget#1", "aaaaaaaa", "schema/b.tl");
    try std.testing.expectEqual(@as(usize, 0), conflicts.items.len);
    try insertPin(&pins, &conflicts, "widget#1", "bbbbbbbb", "schema/c.tl");
    try std.testing.expectEqual(@as(usize, 1), conflicts.items.len);
    try std.testing.expectEqualStrings("aaaaaaaa", conflicts.items[0].first_hash);
    try std.testing.expectEqualStrings("bbbbbbbb", conflicts.items[0].second_hash);
}

test "classify separates consensus drift from layer skew and MTProto absences" {
    const allocator = std.testing.allocator;
    var pins = std.StringHashMap(Pin).init(allocator);
    defer pins.deinit();
    try pins.put("changed.everywhere", .{ .hash = "aaaaaaaa", .file = "schema/x.tl" });
    try pins.put("skewed", .{ .hash = "bbbbbbbb", .file = "schema/x.tl" });
    try pins.put("gone", .{ .hash = "cccccccc", .file = "schema/x.tl" });
    try pins.put("mtproto", .{ .hash = "dddddddd", .file = "schema/pfs.tl" });
    try pins.put("partial", .{ .hash = "eeeeeeee", .file = "schema/x.tl" });

    var first = Candidate{ .label = "first", .layer = 234, .decls = std.StringHashMap([]const u8).init(allocator) };
    defer first.decls.deinit();
    var second = Candidate{ .label = "second", .layer = 234, .decls = std.StringHashMap([]const u8).init(allocator) };
    defer second.decls.deinit();
    var third = Candidate{ .label = "third", .layer = 233, .decls = std.StringHashMap([]const u8).init(allocator) };
    defer third.decls.deinit();
    for ([_]*Candidate{ &first, &second, &third }) |candidate| {
        try candidate.decls.put("changed.everywhere", "11111111");
        // Present and matching in two candidates, missing from the third.
        if (candidate != &third) try candidate.decls.put("partial", "eeeeeeee");
    }
    // Changed in two candidates, still matching in the third: layer skew.
    try first.decls.put("skewed", "22222222");
    try second.decls.put("skewed", "22222222");
    try third.decls.put("skewed", "bbbbbbbb");
    // Absent from every candidate: `gone` never appears in any decls map.

    const candidates = [_]Candidate{ first, second, third };
    var report = try classify(allocator, &pins, &candidates);
    defer report.deinit();
    try std.testing.expect(report.failed());
    try std.testing.expectEqual(@as(usize, 1), report.consensus.items.len);
    try std.testing.expectEqualStrings("changed.everywhere", report.consensus.items[0].name);
    try std.testing.expectEqual(@as(usize, 1), report.vanished.items.len);
    try std.testing.expectEqualStrings("gone", report.vanished.items[0].name);
    try std.testing.expectEqual(@as(usize, 1), report.expected.items.len);
    try std.testing.expectEqualStrings("mtproto", report.expected.items[0].name);
    try std.testing.expectEqual(@as(usize, 1), report.skew.items.len);
    try std.testing.expectEqualStrings("skewed", report.skew.items[0].name);
    try std.testing.expectEqual(@as(usize, 1), report.partial.items.len);
    try std.testing.expectEqualStrings("partial", report.partial.items[0].name);
}
