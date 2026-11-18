//! Allocation-free protocol foundations. All decoded slices borrow caller storage.
pub const tl = @import("tl/root.zig");
pub const transport = @import("transport/root.zig");
pub const mtproto = @import("mtproto/root.zig");
pub const crypto = @import("crypto/root.zig");
pub const auth = @import("auth/root.zig");

test {
    _ = tl;
    _ = transport;
    _ = mtproto;
    _ = crypto;
    _ = auth;
}
