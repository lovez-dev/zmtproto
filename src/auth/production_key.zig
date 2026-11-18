const std = @import("std");
const crypto = @import("../crypto/root.zig");

/// Telegram production main-DC RSA key from Telegram Desktop commit
/// https://github.com/telegramdesktop/tdesktop/blob/90c89dcde9aec6974883fd1a270d4ee50d8ba688/Telegram/SourceFiles/mtproto/mtproto_dc_options.cpp (lines 70-78).
/// The independently checked SHA-1 digest is 0e654fa95e8a12079ada852085fd64de851d9dd0.
/// This key is not a CDN key, and its inclusion does not establish trust in other keys.
pub const key: crypto.rsa.PublicKey = .{
    .modulus = blk: {
        var bytes: [256]u8 = undefined;
        _ = std.fmt.hexToBytes(
            &bytes,
            "e8bb3305c0b52c6cf2afdf7637313489e63e05268e5badb601af417786472e5f" ++
                "93b85438968e20e6729a301c0afc121bf7151f834436f7fda680847a66bf64ac" ++
                "cec78ee21c0b316f0edafe2f41908da7bd1f4a5107638eeb67040ace472a14f" ++
                "90d9f7c2b7def99688ba3073adb5750bb02964902a359fe745d8170e36876d4" ++
                "fd8a5d41b2a76cbff9a13267eb9580b2d06d10357448d20d9da2191cb5d8c939" ++
                "82961cdfdeda629e37f1fb09a0722027696032fe61ed663db7a37f6f263d370" ++
                "f69db53a0dc0a1748bdaaff6209d5645485e6e001d1953255757e4b8e428133" ++
                "47b11da6ab500fd0ace7e6dfa3736199ccaf9397ed0745a427dcfa6cd67bcb1acff3",
        ) catch unreachable;
        break :blk bytes;
    },
    .exponent = 65537,
};

pub const fingerprint: u64 = 0xD09D1D85DE64FD85;

test "production main-DC RSA key has the pinned Telegram fingerprint" {
    try @import("std").testing.expectEqual(fingerprint, try key.fingerprint());
}
