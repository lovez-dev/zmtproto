const tl = @import("../tl/root.zig");

pub const Error = tl.Error || error{UnknownFlags};

pub const Limits = struct {
    max_string_bytes: usize = 4096,
    max_blob_bytes: usize = 4096,
    max_vector_items: u32 = 1024,
};

fn readItem(comptime T: type, reader: *tl.Reader, limits: Limits) Error!T {
    if (T == i32) return reader.readInt(i32);
    return T.decodePrefix(reader, limits);
}

/// A validated boxed vector. Keep its input storage unchanged while using this view,
/// its iterators, or any slices decoded from an element.
pub fn Vector(comptime T: type) type {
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
            const count = try cursor.readVectorHeader(limits.max_vector_items);
            const start = cursor.position;
            for (0..count) |_| _ = try readItem(T, &cursor, limits);
            reader.* = cursor;
            return .{ .bytes = cursor.input[start..cursor.position], .count = count, .limits = limits };
        }
    };
}
