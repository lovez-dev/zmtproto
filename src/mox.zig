//! Optional mox_io integration. The core module remains independent of sockets.

const driver = @import("client/mox.zig");
pub const Connection = driver.Connection;
pub const Kind = driver.Kind;
pub const Error = driver.Error;
pub const Client = driver.Client;
pub const ClientWithLimits = driver.ClientWithLimits;
pub const wallTime = driver.wallTime;
pub const router = @import("client/router.zig");
pub const files = @import("client/files.zig");
pub const key_rotation = @import("client/key_rotation.zig");
pub const Router = router.Router;

test {
    _ = router;
    _ = files;
    _ = key_rotation;
}
