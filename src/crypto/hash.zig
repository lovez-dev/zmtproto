const std = @import("std");

/// SHA-1 is retained only for MTProto's specified identifiers and handshake hashes.
pub fn sha1(parts: []const []const u8) [20]u8 {
    var state = std.crypto.hash.Sha1.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&state));
    for (parts) |part| state.update(part);
    var digest: [20]u8 = undefined;
    state.final(&digest);
    return digest;
}

pub fn sha256(parts: []const []const u8) [32]u8 {
    var state = std.crypto.hash.sha2.Sha256.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&state));
    for (parts) |part| state.update(part);
    var digest: [32]u8 = undefined;
    state.final(&digest);
    return digest;
}

test "SHA known answers and multipart updates" {
    const h1 = sha1(&.{ "a", "bc" });
    const h2 = sha256(&.{ "a", "bc" });
    const hex = @import("test_support.zig").hex;
    try std.testing.expectEqualSlices(u8, &hex("a9993e364706816aba3e25717850c26c9cd0d89d"), &h1);
    try std.testing.expectEqualSlices(u8, &hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), &h2);
}
