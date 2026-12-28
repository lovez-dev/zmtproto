//! Allocation-free protocol foundations. All decoded slices borrow caller storage.

/// SDK version used by the bundled clients for initConnection.
pub const version = "0.1.0";

pub const tl = @import("tl/root.zig");
pub const transport = @import("transport/root.zig");
pub const mtproto = @import("mtproto/root.zig");
pub const crypto = @import("crypto/root.zig");
pub const auth = @import("auth/root.zig");
pub const api = @import("api/generated.zig");
pub const interactions = @import("api/interactions.zig");
pub const history = @import("api/history.zig");

test {
    _ = tl;
    _ = transport;
    _ = mtproto;
    _ = crypto;
    _ = auth;
    _ = api;
    _ = @import("api_test.zig");
    _ = @import("api/response_test.zig");
    _ = @import("api/full_test.zig");
    _ = @import("api/messages_test.zig");
    _ = @import("api/updates_test.zig");
    _ = @import("api/channel_sync_test.zig");
    _ = api.update_sync;
    _ = api.channel_sync;
    _ = api.upload;
    _ = api.dc_migration;
    _ = interactions;
    _ = history;
}
