//! Fixed-capacity, allocation-free tracker for client RPC requests.
//! Successful results are borrowed opaque TL object bytes; this module does not
//! decode results, decompress gzip-packed objects, retry, or depend on transport.

const tl = @import("../tl/root.zig");

/// Maximum TL byte length of a successful rpc_result payload by default.
pub const default_max_result_bytes = 1024 * 1024 + 16 * 1024;
/// Maximum byte length retained in a decoded rpc_error message.
pub const max_error_message_bytes = 256;

pub const Error = error{
    InvalidCapacity,
    InvalidMessageId,
    NonIncreasingMessageId,
    InvalidDeadline,
    Full,
    NotPending,
    MalformedRpcError,
    InvalidBodyLength,
} || tl.Error;

pub const RpcError = struct {
    code: i32,
    message: []const u8,
};

pub const Outcome = union(enum) {
    success: []const u8,
    rpc_error: RpcError,
};

pub const Response = union(enum) {
    completed: Outcome,
    /// The request is unknown, already completed, cancelled, or expired.
    /// Retired IDs are not retained, so their individual reasons are unknown.
    unmatched,
};

const Slot = struct {
    id: u64,
    deadline: u64,
};

/// Serialize calls on one instance. The caller owns result/error payload bytes for
/// as long as it uses a returned Response. Storage passed to expire must be disjoint
/// from tracker state. `now` and deadlines are caller-supplied monotonic ticks.
/// Requests expire at `now >= deadline`. Register IDs must be nonzero, divisible
/// by four, and strictly increasing for the lifetime of this tracker.
/// Creates a tracker with the default maximum successful result size.
pub fn Tracker(comptime capacity: usize) type {
    return TrackerWithLimit(capacity, default_max_result_bytes);
}

/// Creates a tracker with a caller-selected successful result byte bound.
pub fn TrackerWithLimit(comptime capacity: usize, comptime max_result_bytes: usize) type {
    return struct {
        const Self = @This();
        slots: [capacity]Slot = undefined,
        len: usize = 0,
        last_id: ?u64 = null,

        pub fn init() Error!Self {
            if (capacity == 0) return error.InvalidCapacity;
            return .{};
        }

        /// Adds one request. Failed calls leave all tracker state unchanged.
        pub fn register(self: *Self, id: u64, deadline: u64, now: u64) Error!void {
            if (id == 0 or id & 3 != 0) return error.InvalidMessageId;
            if (self.last_id) |last| {
                if (id <= last) return error.NonIncreasingMessageId;
            }
            if (deadline <= now) return error.InvalidDeadline;
            if (self.len == capacity) return error.Full;

            self.slots[self.len] = .{ .id = id, .deadline = deadline };
            self.len += 1;
            self.last_id = id;
        }

        /// Cancels a live, not-yet-expired request.
        pub fn cancel(self: *Self, id: u64, now: u64) Error!void {
            const index = self.find(id) orelse return error.NotPending;
            if (now >= self.slots[index].deadline) return error.NotPending;
            self.remove(index);
        }

        /// Expires requests whose deadline is at or before `now`, returning
        /// their IDs in caller-owned storage. Insufficient output capacity
        /// leaves the tracker unchanged.
        pub fn expire(self: *Self, now: u64, output: []u64) Error![]u64 {
            var count: usize = 0;
            for (self.slots[0..self.len]) |slot| {
                if (now >= slot.deadline) count += 1;
            }
            if (output.len < count) return error.NoSpace;

            var out_index: usize = 0;
            var index: usize = 0;
            while (index < self.len) {
                if (now >= self.slots[index].deadline) {
                    output[out_index] = self.slots[index].id;
                    out_index += 1;
                    self.remove(index);
                } else {
                    index += 1;
                }
            }
            return output[0..count];
        }

        /// Earliest outstanding absolute monotonic deadline, if any.
        pub fn nextDeadline(self: *const Self) ?u64 {
            if (self.len == 0) return null;
            var earliest = self.slots[0].deadline;
            for (self.slots[1..self.len]) |slot| {
                earliest = @min(earliest, slot.deadline);
            }
            return earliest;
        }

        /// Matches an rpc_result request ID and returns its opaque inner TL
        /// object borrowed from `payload`. Unknown/retired replies are unmatched
        /// before payload parsing; expired entries remain pending and unmatched
        /// until `expire` reports them. Malformed matching payloads do not mutate
        /// the tracker.
        pub fn accept(self: *Self, id: u64, payload: []const u8, now: u64) Error!Response {
            const index = self.find(id) orelse return .unmatched;
            if (now >= self.slots[index].deadline) return .unmatched;
            if (payload.len < 4 or payload.len % 4 != 0) return error.InvalidBodyLength;

            const constructor = readU32(payload[0..4]);
            var outcome: Outcome = undefined;
            if (constructor == rpc_error_constructor) {
                outcome = .{ .rpc_error = try decodeRpcError(payload) };
            } else {
                if (payload.len > max_result_bytes) return error.LengthLimit;
                outcome = .{ .success = payload };
            }

            self.remove(index);
            return .{ .completed = outcome };
        }

        pub fn pendingCount(self: *const Self) usize {
            return self.len;
        }

        fn find(self: *const Self, id: u64) ?usize {
            for (self.slots[0..self.len], 0..) |slot, index| {
                if (slot.id == id) return index;
            }
            return null;
        }

        fn remove(self: *Self, index: usize) void {
            self.len -= 1;
            if (index < self.len) self.slots[index] = self.slots[self.len];
        }
    };
}

/// MTProto rpc_error#2144ca19 error_code:int error_message:string.
pub const rpc_error_constructor: u32 = 0x2144ca19;

/// Parses exactly one boxed rpc_error object. The returned message borrows the
/// input. Padding, trailing bytes, and messages over the fixed bound are errors.
pub fn decodeRpcError(payload: []const u8) Error!RpcError {
    var reader: tl.Reader = .{ .input = payload };
    const tag = reader.readInt(u32) catch return error.MalformedRpcError;
    if (tag != rpc_error_constructor) return error.MalformedRpcError;
    const code = reader.readInt(i32) catch return error.MalformedRpcError;
    const message = reader.readString(max_error_message_bytes) catch return error.MalformedRpcError;
    reader.finish() catch return error.MalformedRpcError;
    return .{ .code = code, .message = message };
}

fn readU32(bytes: *const [4]u8) u32 {
    return @import("std").mem.readInt(u32, bytes, .little);
}
