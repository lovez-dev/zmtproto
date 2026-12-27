//! Unauthenticated TCP tunnels for numeric MTProto endpoints.
const std = @import("std");
const mox = @import("mox_io");
const Address = mox.types.Address;

pub const Kind = enum { socks5, http_connect };

pub const Config = struct {
    kind: Kind,
    address: Address,

    pub fn validate(self: Config) !void {
        if (!isEndpoint(self.address)) return error.InvalidProxyAddress;
    }
};

fn isEndpoint(address: Address) bool {
    if (address.port == 0) return false;
    const bytes: []const u8 = switch (address.family) {
        .ipv4 => if (address.scope == 0) address.bytes[0..4] else return false,
        .ipv6 => &address.bytes,
    };
    return !std.mem.allEqual(u8, bytes, 0);
}

/// Run after connecting to config.address and before sending a transport selector.
/// Each operation uses the original absolute connection deadline. On any error the
/// caller must close the socket, since either handshake may be partially written.
pub fn negotiate(transport: anytype, config: Config, target: Address, until: u64) !void {
    try config.validate();
    // A zone index belongs to the local host and cannot identify a remote interface.
    if (!isEndpoint(target) or target.scope != 0) return error.InvalidProxyTarget;
    switch (config.kind) {
        .socks5 => try socks5(transport, target, until),
        .http_connect => try httpConnect(transport, target, until),
    }
}

fn readExact(transport: anytype, bytes: []u8, until: u64) !void {
    var remaining = bytes;
    while (remaining.len != 0) {
        const n = try transport.proxyRead(remaining, until);
        if (n == 0) return error.ConnectionClosed;
        remaining = remaining[n..];
    }
}

fn socks5(transport: anytype, target: Address, until: u64) !void {
    try transport.proxySend(&.{ 5, 1, 0 }, until);
    var reply: [257]u8 = undefined;
    try readExact(transport, reply[0..2], until);
    if (reply[0] != 5) return error.InvalidProxyResponse;
    switch (reply[1]) {
        0 => {},
        2, 0xff => return error.ProxyAuthenticationRequired,
        else => return error.InvalidProxyResponse,
    }

    var request: [22]u8 = undefined;
    const ipv4 = target.family == .ipv4;
    const address_len: usize = if (ipv4) 4 else 16;
    request[0..4].* = .{ 5, 1, 0, if (ipv4) 1 else 4 };
    @memcpy(request[4..][0..address_len], target.bytes[0..address_len]);
    std.mem.writeInt(u16, request[4 + address_len ..][0..2], target.port, .big);
    try transport.proxySend(request[0 .. 6 + address_len], until);

    try readExact(transport, reply[0..4], until);
    if (reply[0] != 5 or reply[2] != 0) return error.InvalidProxyResponse;
    if (reply[1] != 0) return error.ProxyRejected;
    // BND.ADDR may use a different family or a domain even for numeric targets.
    const bound_len: usize = switch (reply[3]) {
        1 => 4,
        4 => 16,
        3 => blk: {
            try readExact(transport, reply[0..1], until);
            if (reply[0] == 0) return error.InvalidProxyResponse;
            break :blk reply[0];
        },
        else => return error.InvalidProxyResponse,
    };
    try readExact(transport, reply[0 .. bound_len + 2], until);
}

fn httpConnect(transport: anytype, target: Address, until: u64) !void {
    const authority: std.Io.net.IpAddress = switch (target.family) {
        .ipv4 => .{ .ip4 = .{ .bytes = target.bytes[0..4].*, .port = target.port } },
        .ipv6 => .{ .ip6 = .{ .bytes = target.bytes, .port = target.port } },
    };
    var request: [160]u8 = undefined;
    const bytes = try std.fmt.bufPrint(
        &request,
        "CONNECT {f} HTTP/1.1\r\nHost: {f}\r\n\r\n",
        .{ authority, authority },
    );
    try transport.proxySend(bytes, until);

    // Bound the aggregate size, including any interim responses.
    var response: [8192]u8 = undefined;
    var start: usize = 0;
    var end: usize = 0;
    while (end < response.len) {
        var search = @max(start, end -| 3);
        const n = try transport.proxyRead(response[end..], until);
        if (n == 0) return error.ConnectionClosed;
        end += n;
        while (std.mem.indexOfPos(u8, response[0..end], search, "\r\n\r\n")) |terminator| {
            const status = try parseStatus(response[start..terminator]);
            start = terminator + 4;
            search = start;
            switch (status) {
                101 => return error.ProxyRejected,
                100, 102...199 => continue,
                200...299 => {
                    // Telegram waits for the selector. Never silently drop tunnel bytes.
                    if (start != end) return error.InvalidProxyResponse;
                    return;
                },
                407 => return error.ProxyAuthenticationRequired,
                else => return error.ProxyRejected,
            }
        }
    }
    return error.ProxyResponseTooLarge;
}

fn parseStatus(head: []const u8) !u16 {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const first = lines.first();
    if (first.len < 12 or
        !(std.mem.startsWith(u8, first, "HTTP/1.1 ") or
            std.mem.startsWith(u8, first, "HTTP/1.0 ")) or
        (first.len > 12 and first[12] != ' ')) return error.InvalidProxyResponse;

    var status: u16 = 0;
    for (first[9..12]) |digit| {
        if (!std.ascii.isDigit(digit)) return error.InvalidProxyResponse;
        status = status * 10 + (digit - '0');
    }
    if (status < 100 or status > 599) return error.InvalidProxyResponse;
    try validateText(first[12..]);
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidProxyResponse;
        if (colon == 0) return error.InvalidProxyResponse;
        for (line[0..colon]) |c| {
            if (!std.ascii.isAlphanumeric(c) and
                std.mem.indexOfScalar(u8, "!#$%&'*+-.^_\x60|~", c) == null)
                return error.InvalidProxyResponse;
        }
        try validateText(line[colon + 1 ..]);
    }
    return status;
}

fn validateText(bytes: []const u8) !void {
    for (bytes) |c| {
        if ((c < ' ' and c != '\t') or c == 0x7f) return error.InvalidProxyResponse;
    }
}

const FakeTransport = struct {
    incoming: []const u8,
    outgoing: [160]u8 = undefined,
    sent: usize = 0,
    chunk: usize = 1,
    fail_send: bool = false,
    cancel_read: bool = false,

    fn proxySend(self: *FakeTransport, bytes: []const u8, until: u64) !void {
        try std.testing.expectEqual(deadline, until);
        if (self.fail_send) return error.OperationTimeout;
        if (bytes.len > self.outgoing.len - self.sent) return error.NoSpace;
        @memcpy(self.outgoing[self.sent..][0..bytes.len], bytes);
        self.sent += bytes.len;
    }

    fn proxyRead(self: *FakeTransport, output: []u8, until: u64) !usize {
        try std.testing.expectEqual(deadline, until);
        if (self.cancel_read) return error.Canceled;
        const n = @min(output.len, self.incoming.len, self.chunk);
        @memcpy(output[0..n], self.incoming[0..n]);
        self.incoming = self.incoming[n..];
        return n;
    }
};

const deadline: u64 = 5678;
const ipv4_target = Address.ipv4(.{ 192, 0, 2, 9 }, 443);
const ipv6_target = Address.ipv6(.{ 0x20, 1, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ .{9}, 80, 0);
const socks_config: Config = .{ .kind = .socks5, .address = Address.loopback(1080) };
const http_config: Config = .{ .kind = .http_connect, .address = Address.loopback(3128) };

test "SOCKS5 encodes either IP family and consumes the complete bound endpoint" {
    const prefix = "\x05\x00\x05\x00\x00";
    const replies = [_][]const u8{
        prefix ++ "\x01" ++ @as([6]u8, @splat(0)),
        prefix ++ "\x04" ++ @as([18]u8, @splat(0)),
        prefix ++ "\x03\xff" ++ @as([255]u8, @splat('a')) ++ "\x12\x34",
    };
    for (replies) |reply| {
        var transport: FakeTransport = .{ .incoming = reply };
        try negotiate(&transport, socks_config, ipv4_target, deadline);
        try std.testing.expectEqualSlices(u8, &.{
            5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 9, 1, 187,
        }, transport.outgoing[0..transport.sent]);
        try std.testing.expectEqual(0, transport.incoming.len);
    }

    var transport: FakeTransport = .{ .incoming = replies[0], .chunk = 1024 };
    try negotiate(&transport, socks_config, ipv6_target, deadline);
    const expected = [_]u8{ 5, 1, 0, 5, 1, 0, 4 } ++ ipv6_target.bytes ++ .{ 0, 80 };
    try std.testing.expectEqualSlices(u8, &expected, transport.outgoing[0..transport.sent]);
    try std.testing.expectEqual(0, transport.incoming.len);
}

test "SOCKS5 stops on authentication, refusal, malformed and truncated replies" {
    const cases = [_]struct { reply: []const u8, failure: anyerror }{
        .{ .reply = "\x04\x00", .failure = error.InvalidProxyResponse },
        .{ .reply = "\x05\xff", .failure = error.ProxyAuthenticationRequired },
        .{ .reply = "\x05\x02", .failure = error.ProxyAuthenticationRequired },
        .{ .reply = "\x05\x00\x05\x04\x00\x01", .failure = error.ProxyRejected },
        .{ .reply = "\x05\x00\x05\x00\x01\x01", .failure = error.InvalidProxyResponse },
        .{ .reply = "\x05\x00\x05\x00\x00\x05", .failure = error.InvalidProxyResponse },
        .{ .reply = "\x05\x00\x05\x00\x00\x03\x00", .failure = error.InvalidProxyResponse },
        .{ .reply = "\x05\x00\x05\x00\x00\x01\x00", .failure = error.ConnectionClosed },
    };
    for (cases) |case| {
        var transport: FakeTransport = .{ .incoming = case.reply };
        try std.testing.expectError(
            case.failure,
            negotiate(&transport, socks_config, ipv4_target, deadline),
        );
        if (case.reply.len == 2) try std.testing.expectEqual(3, transport.sent);
    }
}

test "HTTP CONNECT sends numeric authorities and waits for the final response" {
    const replies = "HTTP/1.1 100 Continue\r\n\r\n" ++
        "HTTP/1.1 200 Connection established\r\nX-Proxy: test\r\n\r\n";
    for (1..replies.len + 1) |chunk| {
        var transport: FakeTransport = .{ .incoming = replies, .chunk = chunk };
        try negotiate(&transport, http_config, ipv6_target, deadline);
        try std.testing.expectEqualStrings(
            "CONNECT [2001:db8::9]:80 HTTP/1.1\r\nHost: [2001:db8::9]:80\r\n\r\n",
            transport.outgoing[0..transport.sent],
        );
        try std.testing.expectEqual(0, transport.incoming.len);
    }

    var transport: FakeTransport = .{ .incoming = "HTTP/1.0 204\r\n\r\n" };
    try negotiate(&transport, http_config, ipv4_target, deadline);
    try std.testing.expectEqualStrings(
        "CONNECT 192.0.2.9:443 HTTP/1.1\r\nHost: 192.0.2.9:443\r\n\r\n",
        transport.outgoing[0..transport.sent],
    );
}

test "HTTP CONNECT rejects authentication, redirects, malformed and overlong headers" {
    const cases = [_]struct { reply: []const u8, failure: anyerror }{
        .{ .reply = "HTTP/1.1 407\r\n\r\n", .failure = error.ProxyAuthenticationRequired },
        .{ .reply = "HTTP/1.1 302\r\n\r\n", .failure = error.ProxyRejected },
        .{ .reply = "HTTP/1.1 101\r\n\r\n", .failure = error.ProxyRejected },
        .{ .reply = "HTTP/1.1 20a\r\n\r\n", .failure = error.InvalidProxyResponse },
        .{ .reply = "HTTP/1.1 2000\r\n\r\n", .failure = error.InvalidProxyResponse },
        .{ .reply = "HTTP/1.1 200\r\nno colon\r\n\r\n", .failure = error.InvalidProxyResponse },
        .{ .reply = "HTTP/1.1 200\r\n\r\nextra", .failure = error.InvalidProxyResponse },
        .{ .reply = "HTTP/1.1 200\r\n", .failure = error.ConnectionClosed },
        .{ .reply = &@as([8192]u8, @splat('a')), .failure = error.ProxyResponseTooLarge },
    };
    for (cases) |case| {
        var transport: FakeTransport = .{ .incoming = case.reply, .chunk = 1024 };
        try std.testing.expectError(
            case.failure,
            negotiate(&transport, http_config, ipv4_target, deadline),
        );
    }
}

test "proxy negotiation validates endpoints before sending and propagates transport errors" {
    for ([_]Config{ socks_config, http_config }) |config| {
        var transport: FakeTransport = .{ .incoming = "" };
        var invalid = config;
        invalid.address.port = 0;
        try std.testing.expectError(
            error.InvalidProxyAddress,
            negotiate(&transport, invalid, ipv4_target, deadline),
        );
        var scoped = ipv6_target;
        scoped.scope = 1;
        try std.testing.expectError(
            error.InvalidProxyTarget,
            negotiate(&transport, config, scoped, deadline),
        );
        try std.testing.expectEqual(0, transport.sent);

        transport.fail_send = true;
        try std.testing.expectError(
            error.OperationTimeout,
            negotiate(&transport, config, ipv4_target, deadline),
        );
        transport.fail_send = false;
        transport.cancel_read = true;
        try std.testing.expectError(
            error.Canceled,
            negotiate(&transport, config, ipv4_target, deadline),
        );
    }
}
