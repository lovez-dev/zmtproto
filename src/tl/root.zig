const std = @import("std");

pub const vector_constructor: u32 = 0x1cb5c415;
pub const Error = error{
    EndOfInput,
    NoSpace,
    InvalidLength,
    LengthLimit,
    InvalidPadding,
    UnexpectedConstructor,
    TrailingData,
};

fn byteExtent(length: usize, header: usize) usize {
    return header + length + (4 - (header + length) % 4) % 4;
}

/// Borrows input. Failed operations leave position unchanged.
pub const Reader = struct {
    input: []const u8,
    position: usize = 0,

    fn take(self: *Reader, count: usize) Error![]const u8 {
        if (self.position > self.input.len or count > self.input.len - self.position) return error.EndOfInput;
        const start = self.position;
        self.position += count;
        return self.input[start..self.position];
    }

    /// Signed and unsigned 32/64/128/256-bit integers use little-endian wire order.
    pub fn readInt(self: *Reader, comptime T: type) Error!T {
        comptime checkInt(T);
        const bytes = try self.take(@sizeOf(T));
        return std.mem.readInt(T, bytes[0..@sizeOf(T)], .little);
    }

    pub fn readBytes(self: *Reader, max_length: usize) Error![]const u8 {
        var next = self.*;
        const prefix = (try next.take(1))[0];
        const header: usize = if (prefix == 254) 4 else 1;
        const length: usize = switch (prefix) {
            0...253 => prefix,
            254 => blk: {
                const raw = try next.take(3);
                const n = std.mem.readInt(u24, raw[0..3], .little);
                if (n < 254) return error.InvalidLength;
                break :blk n;
            },
            255 => return error.InvalidLength,
        };
        if (length > max_length) return error.LengthLimit;
        const data = try next.take(length);
        const padding = try next.take(byteExtent(length, header) - header - length);
        for (padding) |byte| if (byte != 0) return error.InvalidPadding;
        self.* = next;
        return data;
    }

    /// TL strings are byte strings here; UTF-8 validation belongs to the caller.
    pub fn readString(self: *Reader, max_length: usize) Error![]const u8 {
        return self.readBytes(max_length);
    }

    /// Reads a boxed vector header. The caller decodes exactly count elements.
    pub fn readVectorHeader(self: *Reader, max_count: u32) Error!u32 {
        var next = self.*;
        if (try next.readInt(u32) != vector_constructor) return error.UnexpectedConstructor;
        const count = try next.readInt(i32);
        if (count < 0) return error.InvalidLength;
        const unsigned: u32 = @intCast(count);
        if (unsigned > max_count) return error.LengthLimit;
        self.* = next;
        return unsigned;
    }

    /// Decodes a complete boxed vector of integers into caller-owned storage.
    pub fn readIntVector(self: *Reader, comptime T: type, output: []T) Error![]T {
        comptime checkInt(T);
        var next = self.*;
        const count = try next.readVectorHeader(@intCast(@min(output.len, std.math.maxInt(i32))));
        if (next.position > next.input.len or count > (next.input.len - next.position) / @sizeOf(T)) return error.EndOfInput;
        for (output[0..count]) |*value| value.* = try next.readInt(T);
        self.* = next;
        return output[0..count];
    }

    pub fn finish(self: Reader) Error!void {
        if (self.position > self.input.len) return error.EndOfInput;
        if (self.position != self.input.len) return error.TrailingData;
    }
};

/// Borrows output; never allocates. Failed operations preserve position and bytes.
/// Input bytes and vector storage must not overlap the output buffer.
pub const Writer = struct {
    output: []u8,
    position: usize = 0,

    fn reserve(self: *Writer, count: usize) Error![]u8 {
        if (self.position > self.output.len or count > self.output.len - self.position) return error.NoSpace;
        const start = self.position;
        self.position += count;
        return self.output[start..self.position];
    }

    pub fn writeInt(self: *Writer, comptime T: type, value: T) Error!void {
        comptime checkInt(T);
        const bytes = try self.reserve(@sizeOf(T));
        std.mem.writeInt(T, bytes[0..@sizeOf(T)], value, .little);
    }

    pub fn writeBytes(self: *Writer, data: []const u8) Error!void {
        if (data.len > 0xffffff) return error.InvalidLength;
        const header: usize = if (data.len < 254) 1 else 4;
        const bytes = try self.reserve(byteExtent(data.len, header));
        if (header == 1) {
            bytes[0] = @intCast(data.len);
        } else {
            bytes[0] = 254;
            std.mem.writeInt(u24, bytes[1..4], @intCast(data.len), .little);
        }
        @memcpy(bytes[header..][0..data.len], data);
        @memset(bytes[header + data.len ..], 0);
    }

    pub fn writeString(self: *Writer, data: []const u8) Error!void {
        return self.writeBytes(data);
    }

    pub fn writeVectorHeader(self: *Writer, count: usize) Error!void {
        if (count > std.math.maxInt(i32)) return error.InvalidLength;
        const bytes = try self.reserve(8);
        std.mem.writeInt(u32, bytes[0..4], vector_constructor, .little);
        std.mem.writeInt(i32, bytes[4..8], @intCast(count), .little);
    }

    pub fn writeIntVector(self: *Writer, comptime T: type, values: []const T) Error!void {
        comptime checkInt(T);
        if (values.len > std.math.maxInt(i32)) return error.InvalidLength;
        if (self.position > self.output.len) return error.NoSpace;
        const available = self.output.len - self.position;
        if (available < 8 or values.len > (available - 8) / @sizeOf(T)) return error.NoSpace;
        try self.writeVectorHeader(values.len);
        for (values) |value| try self.writeInt(T, value);
    }

    pub fn written(self: Writer) Error![]const u8 {
        if (self.position > self.output.len) return error.NoSpace;
        return self.output[0..self.position];
    }
};

fn checkInt(comptime T: type) void {
    switch (@typeInfo(T)) {
        .int => |info| switch (info.bits) {
            32, 64, 128, 256 => {},
            else => @compileError("TL integers must have 32, 64, 128 or 256 bits"),
        },
        else => @compileError("TL integer type required"),
    }
}

test "integer golden bytes and all supported widths" {
    var buffer: [128]u8 = undefined;
    var writer: Writer = .{ .output = &buffer };
    try writer.writeInt(i32, -2);
    try std.testing.expectEqualSlices(u8, &.{ 0xfe, 0xff, 0xff, 0xff }, buffer[0..4]);
    try writer.writeInt(u64, 0x0807060504030201);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, buffer[4..12]);
    try writer.writeInt(i128, -3);
    try writer.writeInt(u256, (@as(u256, 1) << 248) | 0x42);
    try std.testing.expectEqual(@as(u8, 0x42), buffer[28]);
    try std.testing.expectEqual(@as(u8, 1), buffer[59]);
    var reader: Reader = .{ .input = try writer.written() };
    try std.testing.expectEqual(@as(i32, -2), try reader.readInt(i32));
    try std.testing.expectEqual(@as(u64, 0x0807060504030201), try reader.readInt(u64));
    try std.testing.expectEqual(@as(i128, -3), try reader.readInt(i128));
    try std.testing.expectEqual((@as(u256, 1) << 248) | 0x42, try reader.readInt(u256));
    try reader.finish();
    inline for (.{ i32, u32, i64, u64, i128, u128, i256, u256 }) |T| {
        var w: Writer = .{ .output = &buffer };
        try w.writeInt(T, std.math.maxInt(T));
        var r: Reader = .{ .input = try w.written() };
        try std.testing.expectEqual(std.math.maxInt(T), try r.readInt(T));
    }
}

test "bytes and strings alignment golden fixtures and every truncation" {
    var data: [255]u8 = @splat(0x61);
    var buffer: [264]u8 = undefined;
    for ([_]usize{ 0, 1, 2, 3, 4, 253, 254, 255 }) |length| {
        var writer: Writer = .{ .output = &buffer };
        try writer.writeString(data[0..length]);
        const wire = try writer.written();
        try std.testing.expectEqual(@as(usize, 0), wire.len % 4);
        if (length < 254) {
            try std.testing.expectEqual(@as(u8, @intCast(length)), wire[0]);
        } else {
            try std.testing.expectEqualSlices(u8, &.{ 254, @intCast(length), 0, 0 }, wire[0..4]);
        }
        for (0..wire.len) |end| {
            var truncated: Reader = .{ .input = wire[0..end] };
            try std.testing.expectError(error.EndOfInput, truncated.readBytes(255));
            try std.testing.expectEqual(@as(usize, 0), truncated.position);
        }
        var reader: Reader = .{ .input = wire };
        try std.testing.expectEqualSlices(u8, data[0..length], try reader.readString(255));
        try reader.finish();
    }
    var writer: Writer = .{ .output = &buffer };
    try writer.writeBytes("abc");
    try std.testing.expectEqualSlices(u8, &.{ 3, 'a', 'b', 'c' }, try writer.written());
}

test "malformed bytes lengths padding limits and cursor errors are atomic" {
    const cases = [_]struct { wire: []const u8, err: Error }{
        .{ .wire = &.{255}, .err = error.InvalidLength },
        .{ .wire = &.{ 254, 1, 0, 0 }, .err = error.InvalidLength },
        .{ .wire = &.{ 1, 'x', 0, 1 }, .err = error.InvalidPadding },
        .{ .wire = &.{ 254, 255, 255, 255 }, .err = error.LengthLimit },
    };
    for (cases) |case| {
        var reader: Reader = .{ .input = case.wire };
        try std.testing.expectError(case.err, reader.readBytes(256));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    var reader: Reader = .{ .input = &.{ 1, 2, 3 } };
    try std.testing.expectError(error.EndOfInput, reader.readInt(i32));
    try std.testing.expectEqual(@as(usize, 0), reader.position);
    try std.testing.expectError(error.TrailingData, reader.finish());
    reader.position = 4;
    try std.testing.expectError(error.EndOfInput, reader.readBytes(10));
    var buffer: [3]u8 = @splat(0xaa);
    var writer: Writer = .{ .output = &buffer };
    try std.testing.expectError(error.NoSpace, writer.writeBytes("abc"));
    try std.testing.expectError(error.NoSpace, writer.writeInt(i32, 1));
    try std.testing.expectEqual(@as(usize, 0), writer.position);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xaa, 0xaa }, &buffer);
    writer.position = 4;
    try std.testing.expectError(error.NoSpace, writer.writeBytes(""));
    try std.testing.expectError(error.NoSpace, writer.written());
}

test "boxed integer vectors golden data malformed and truncated" {
    var buffer: [32]u8 = undefined;
    var writer: Writer = .{ .output = &buffer };
    try writer.writeIntVector(i32, &.{ 7, -1 });
    const wire = try writer.written();
    try std.testing.expectEqualSlices(u8, &.{ 0x15, 0xc4, 0xb5, 0x1c, 2, 0, 0, 0, 7, 0, 0, 0, 255, 255, 255, 255 }, wire);
    var values: [2]i32 = undefined;
    for (0..wire.len) |end| {
        var reader: Reader = .{ .input = wire[0..end] };
        try std.testing.expectError(error.EndOfInput, reader.readIntVector(i32, &values));
        try std.testing.expectEqual(@as(usize, 0), reader.position);
    }
    var reader: Reader = .{ .input = wire };
    try std.testing.expectEqualSlices(i32, &.{ 7, -1 }, try reader.readIntVector(i32, &values));
    try reader.finish();
    reader.position = 0;
    try std.testing.expectError(error.LengthLimit, reader.readIntVector(i32, values[0..1]));
    var negative: Reader = .{ .input = &.{ 0x15, 0xc4, 0xb5, 0x1c, 255, 255, 255, 255 } };
    try std.testing.expectError(error.InvalidLength, negative.readVectorHeader(10));
    var wrong: Reader = .{ .input = &.{ 0, 0, 0, 0, 0, 0, 0, 0 } };
    try std.testing.expectError(error.UnexpectedConstructor, wrong.readVectorHeader(10));
    var short: Writer = .{ .output = buffer[0..15] };
    try std.testing.expectError(error.NoSpace, short.writeIntVector(i32, &.{ 7, -1 }));
    try std.testing.expectEqual(@as(usize, 0), short.position);
}
