//! Authorization material that may be persisted by a caller. It never contains
//! a reusable session ID, sequence counter, transport or pending RPC state.

const std = @import("std");
const handshake = @import("handshake.zig");
const crypto = @import("../crypto/root.zig");

pub const Authorization = struct {
    key: handshake.AuthKey,
    clock_offset_ns: i64,

    pub fn validate(self: *const Authorization) !void {
        if (self.key.dc < 1 or self.key.dc > 5 or self.key.id == 0 or self.key.id != crypto.kdf.authKeyId(&self.key.bytes)) return error.InvalidSavedAuthorization;
    }

    pub fn clear(self: *Authorization) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};
