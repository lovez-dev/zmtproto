const tl = @import("../tl/root.zig");

pub const Error = tl.Error || error{ UnknownFlags, InvalidFlags, DepthLimit };

pub const Limits = struct {
    max_string_bytes: usize = 4096,
    max_blob_bytes: usize = 4096,
    max_vector_items: u32 = 1024,
    max_depth: u16 = 64,
};

pub fn readItem(comptime T: type, reader: *tl.Reader, limits: Limits) Error!T {
    if (T == i32 or T == i64 or T == u32) return reader.readInt(T);
    if (T == f64) return @bitCast(try reader.readInt(u64));
    if (T == bool) return switch (try reader.readInt(u32)) {
        0x997275b5 => true,
        0xbc799737 => false,
        else => error.UnexpectedConstructor,
    };
    if (T == []const u8) return reader.readBytes(limits.max_blob_bytes);
    if (T == [16]u8 or T == [32]u8) {
        var value: T = undefined;
        const integer = try reader.readInt(if (T == [16]u8) u128 else u256);
        @import("std").mem.writeInt(if (T == [16]u8) u128 else u256, &value, integer, .little);
        return value;
    }
    return T.decodePrefix(reader, limits);
}

/// A validated nested object view; the caller keeps its input alive and unchanged.
pub fn Object(comptime T: type) type {
    return struct {
        bytes: []const u8,
        limits: Limits,

        pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!@This() {
            if (limits.max_depth == 0) return error.DepthLimit;
            var nested = limits;
            nested.max_depth -= 1;
            var next = reader.*;
            const start = next.position;
            _ = try T.decodePrefix(&next, nested);
            reader.* = next;
            return .{ .bytes = next.input[start..next.position], .limits = nested };
        }

        pub fn encode(self: @This(), writer: *tl.Writer) Error!void {
            _ = try self.value();
            try writeRaw(writer, self.bytes);
        }

        pub fn value(self: @This()) Error!T {
            var reader: tl.Reader = .{ .input = self.bytes };
            const decoded = try T.decodePrefix(&reader, self.limits);
            try reader.finish();
            return decoded;
        }
    };
}

pub fn writeRaw(writer: *tl.Writer, bytes: []const u8) Error!void {
    if (writer.position > writer.output.len or bytes.len > writer.output.len - writer.position) return error.NoSpace;
    @memcpy(writer.output[writer.position..][0..bytes.len], bytes);
    writer.position += bytes.len;
}

pub fn writeItem(comptime T: type, writer: *tl.Writer, value: T) Error!void {
    if (T == i32 or T == i64 or T == u32) return writer.writeInt(T, value);
    if (T == f64) return writer.writeInt(u64, @bitCast(value));
    if (T == bool) return writer.writeInt(u32, if (value) 0x997275b5 else 0xbc799737);
    if (T == []const u8) return writer.writeBytes(value);
    if (T == [16]u8 or T == [32]u8) return writeRaw(writer, &value);
    return value.encode(writer);
}

/// A validated boxed vector. Keep its input storage unchanged while using this view,
/// its iterators, or any slices decoded from an element.
pub fn Vector(comptime T: type) type {
    return VectorType(T, true);
}

pub fn BareVector(comptime T: type) type {
    return VectorType(T, false);
}

fn VectorType(comptime T: type, comptime boxed: bool) type {
    return struct {
        bytes: []const u8,
        count: u32,
        limits: Limits,

        pub const Iterator = struct {
            reader: tl.Reader,
            remaining: u32,
            limits: Limits,

            pub fn next(self: *Iterator) Error!?T {
                if (self.remaining == 0) return null;
                const item = try readItem(T, &self.reader, self.limits);
                self.remaining -= 1;
                return item;
            }
        };

        pub fn encode(self: @This(), writer: *tl.Writer) Error!void {
            var reader: tl.Reader = .{ .input = self.bytes };
            if (self.count > self.limits.max_vector_items) return error.LengthLimit;
            for (0..self.count) |_| _ = try readItem(T, &reader, self.limits);
            try reader.finish();
            var next = writer.*;
            if (boxed) try next.writeVectorHeader(self.count) else try next.writeInt(i32, @intCast(self.count));
            try writeRaw(&next, self.bytes);
            writer.* = next;
        }

        pub fn iterator(self: @This()) Iterator {
            return .{ .reader = .{ .input = self.bytes }, .remaining = self.count, .limits = self.limits };
        }

        pub fn decode(body: []const u8, limits: Limits) Error!@This() {
            var reader: tl.Reader = .{ .input = body };
            const vector = try decodePrefix(&reader, limits);
            try reader.finish();
            return vector;
        }

        pub fn decodePrefix(reader: *tl.Reader, limits: Limits) Error!@This() {
            var cursor = reader.*;
            const count = if (boxed) try cursor.readVectorHeader(limits.max_vector_items) else blk: {
                const length = try cursor.readInt(i32);
                if (length < 0) return error.InvalidLength;
                if (@as(u32, @intCast(length)) > limits.max_vector_items) return error.LengthLimit;
                break :blk @as(u32, @intCast(length));
            };
            const start = cursor.position;
            for (0..count) |_| _ = try readItem(T, &cursor, limits);
            reader.* = cursor;
            return .{ .bytes = cursor.input[start..cursor.position], .count = count, .limits = limits };
        }
    };
}
