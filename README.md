# zmtproto

An allocation-free Zig library foundation for Telegram MTProto 2.0. It currently provides bounded TL primitives, Abridged and Intermediate transport framing, session and message-ID state, unencrypted envelopes, and a completion-driven TCP adapter for `mox_io`.

Authentication-key negotiation, encrypted messages, Telegram RPC methods, bot login, update handling, reconnects, and media are not implemented yet. The TCP loopback test exercises framing and representative TL request/response bodies only; it does not connect to Telegram.

## Installation

Use Zig 0.17.1 or later. `build.zig.zon` pins the `lovez-dev/mox` dependency to a fixed commit; the first build fetches it if it is not already cached.

Run the dependency-free protocol tests with:

```sh
zig build test
```

Run the optional `mox_io` TCP loopback integration test with:

```sh
zig build test -Dwith-mox=true
```

## Usage

Encode a TL body, wrap it in a plain MTProto envelope, then frame it for the Intermediate transport:

```zig
const zmtproto = @import("zmtproto");

var body_storage: [8]u8 = undefined;
var writer: zmtproto.tl.Writer = .{ .output = &body_storage };
try writer.writeInt(u32, 0x12345678);
try writer.writeInt(u32, 42);
const body = try writer.written();

var envelope_storage: [28]u8 = undefined;
const envelope = try zmtproto.mtproto.plain_envelope.encode(.{
    .message_id = .{ .value = 0x0000000100000004 },
    .body = body,
}, &envelope_storage);

var frame_storage: [64]u8 = undefined;
const frame = try zmtproto.transport.intermediate.encodeFrame(
    envelope,
    &frame_storage,
    1024,
);
```

The separate `zmtproto_mox` build module provides `Connection(Loop)`, which adapts a `mox_io` TCP handle to frame and submit payloads. The core `zmtproto` module remains independent of the socket backend. The caller owns the loop, polls and retires completion records, and keeps payload and scratch buffers unchanged until their terminal completions. Serialize sends on each connection; close the connection if a send fails or is canceled. Receive accumulation and frame parsing remain caller responsibilities.

Readers and parsed frames borrow their input storage. Keep that storage alive and unchanged while returned slices are in use. Writers borrow caller-provided output storage, and their returned slices remain valid only while that storage does. Encoders require disjoint input and output storage. The codec core does not allocate.

## License

[MIT](LICENSE)
