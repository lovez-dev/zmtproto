# zmtproto

An allocation-free library foundation for Telegram MTProto 2.0. It provides bounded TL primitives, authentication-key exchange TL types, Abridged and Intermediate framing, session and message-ID state, unencrypted envelopes, and an optional completion-driven TCP adapter for `mox_io`.

The crypto module includes SHA-1/SHA-256, AES-256-IGE, RSA_PAD and public-key fingerprints, `pq` factorization bounded to unsigned 64-bit inputs, checked DH using Telegram's published prime, and handshake/MTProto 2.0 key derivation. Fixed vectors cover the cryptographic operations independently of the socket backend.

The client handshake negotiates a permanent authorization key, and the message codec handles authenticated MTProto 2.0 encrypted envelopes. The bounded client session tracks replay, sequence numbers, and service acknowledgments. The opt-in probe exercises anonymous auth-key negotiation and encrypted ping/pong against a production DC.

## Installation

Use Zig 0.17.1. The default core tests need no external dependency or network. Enabling `-Dwith-mox=true` fetches the pinned `lovez-dev/mox` dependency if it is not already cached.

Run the dependency-free protocol tests with:

```sh
zig build test
```

Run the optional `mox_io` TCP loopback integration test with:

```sh
zig build test -Dwith-mox=true
```

## Anonymous production auth-key probe (opt-in)

An explicitly built and invoked probe can request a permanent MTProto auth key without account credentials. It connects over raw TCP/Abridged transport to the fixed production main DC 2 endpoint `149.154.167.51:443`, and performs only the auth-key handshake. It does not submit an API request, log in a user, create bot authorization, or use an API ID or token. Creating an auth key is not equivalent to user authorization, and the resulting secret must still be protected by the caller.

Both opt-in flags are required; the probe is not built or run by ordinary `zig build test`:

```sh
zig build build-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
zig build run-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
```

To continue on the same connection with a bounded encrypted ping/pong exchange:

```sh
zig build run-encrypted-ping-probe -Dwith-mox=true -Dwith-auth-probe=true
```

The ping probe uses a fresh random session, checks the authenticated reply and both pong correlation IDs, and sends any required service acknowledgments. It does not authenticate an account or call an API method.

Both run steps make a live connection to Telegram production. Each uses bounded I/O and handshake attempts. The ping probe retries only a correlated salt rejection and stops on a message-time rejection or a failed send. Trust is limited to the pinned official main-DC RSA key. The probe clears the negotiated key during cleanup and keeps it in memory for the lifetime of the connection.

## Bot authorization and self-query probe (opt-in)

The bot probe performs `auth.importBotAuthorization` followed by `users.getUsers([inputUserSelf])` on a production main DC. It defaults to DC 2; set `ZMTPROTO_DC` to a main DC ID from 1 through 5 to select another endpoint. A 303 authorization error reports a validated numeric migration target; rerun with that DC selected. Both requests use `invokeWithoutUpdates`; the first also initializes the connection with the pinned API layer. It verifies that both replies identify the same bot. It sends no messages and persists no key or session.

Configure `ZMTPROTO_API_ID`, `ZMTPROTO_API_HASH`, and `ZMTPROTO_BOT_TOKEN` in the local process environment. Credentials are validated before opening a connection. Keep these values out of source files and command arguments. Then run:

```sh
zig build run-bot-self-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=ReleaseSafe
```

Compilation and offline tests use no credentials and make no production connection:

```sh
zig build build-auth-key-probe test-auth-probe-offline -Dwith-mox=true -Dwith-auth-probe=true
```

The bot probe has a 15-second post-handshake deadline, at most 16 incoming packets per request, and a 4096-byte frame limit. It stops on salt/time rejection, DC migration, other RPC errors, compressed replies, unsupported service messages, or a failed send. It does not reconnect or resend. Diagnostics print error names, phase, and numeric RPC error codes only; reply bodies and credentials are not logged. Probe-owned plaintext and key storage are erased during cleanup. Environment credentials remain controlled by the parent process; close or clear that environment after use.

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

The pinned subset in `schema/selected_api.tl` generates `api.InputUser`, `api.UsersGetUsers`, and `api.ImportBotAuthorization` request codecs, plus `api.User`, `api.UsersGetUsersResult`, and `api.Authorization` response decoders. Regeneration and its checks run offline:

```sh
zig build generate-api
zig build check-generated test-codegen
```

Pass the `.completed.success` bytes of a matched `users.getUsers` reply to `api.UsersGetUsersResult.decode`. For `auth.importBotAuthorization`, call `api.Authorization.decode` and handle both `.authorization` and `.authorization_sign_up_required`.

```zig
const users = try zmtproto.api.UsersGetUsersResult.decode(result_bytes, .{});
var entries = users.iterator();
while (try entries.next()) |user| {
    const id = switch (user) {
        .user => |profile| profile.id,
        .user_empty => |empty| empty.id,
    };
    std.debug.print("User ID: {d}\n", .{id});
}
```

Response decoders take `api.ResponseLimits` and borrow strings, bytes, and vectors from the input. Keep plaintext storage unchanged while using a decoded value or iterator. Vectors validate all elements before returning and decode elements again as the iterator advances. See [schema/provenance.md](schema/provenance.md) for the supported constructors. This subset does not decode `Updates` or unwrap `gzip_packed` replies.

`api.connection.Init.encode(writer, query)` wraps an API request in `invokeWithLayer(initConnection(query))` using the pinned layer. Supply the API ID, device model, system version, and application version; locale defaults to English. Proxy and JSON initialization parameters are omitted. Encode the request before allocating its content-related message header; discard output after an encoding error.

`mtproto.client_session.State(replay_capacity, sent_capacity, ack_capacity)` keeps bounded message-ID, sent-request, and acknowledgment state without owning an auth key or socket. Initialize it with the negotiated salt, a fresh random nonzero session ID, server time, and local time. Allocate outbound headers with `allocateSend`; after authenticated decryption, call `receiveAuthenticated`. Consume the borrowed events before reusing decryption storage. Send queued `ackIds` with `service.encodeAck`, and call `commitAcks` only after a successful send. Salt and time repair events identify the rejected send so the caller can decide how to recover. If the corrected clock cannot produce a valid increasing message ID, `allocateSend` returns `ClockResetRequired` and the caller must establish a fresh session before retrying. Unsupported service constructors and nested containers fail explicitly.

`mtproto.rpc_session.State(replay_capacity, sent_capacity, ack_capacity, request_capacity)` combines session validation with bounded RPC correlation. Use `allocateRequest(local_now, monotonic_now, deadline)` for a content-related request header. Receive authenticated packets with `receiveAuthenticated(view, local_now, monotonic_now, scratch, events)`: service events carry `response=null`, matched replies carry `.completed`, and unknown, duplicate or retired replies carry `.unmatched`. Successful results are opaque borrowed TL objects; `rpc_error` exposes its signed code and a bounded borrowed message. Consume them before reusing plaintext storage. Session replay/ACK state and request completion commit together only after the entire packet succeeds.

RPC deadlines are absolute caller-supplied monotonic ticks, with expiration at `now >= deadline`. `nextDeadline` supplies the next timer deadline; call `expire(now, ids)` to retrieve expired request IDs. A reply at or after its deadline is unmatched and leaves its timeout pending until `expire` reports it. `cancel(id, now)` stops a local wait. Neither cancellation nor expiration stops an in-flight send or remote execution, and neither resends a request. A late RPC result still requires its normal session ACK. Send completion, cancellation, socket closure and buffer lifetimes remain the caller's responsibility. Reserve send capacity before allocating a header where possible; if its send cannot be submitted, abandon the session rather than leaving a gap in the content sequence. The separate `mtproto.rpc.Tracker(capacity)` is available for callers that already manage their own session state. All request IDs must increase for one tracker lifetime; initialize a new tracker for a fresh session. The RPC layer exposes successful results as bytes for application decoding.

`auth.tl.encode` and `auth.tl.decode` handle the auth-key exchange objects, including `req_pq_multi`, `resPQ`, the RSA/DH requests and inner data, and the three DH results. Integer fields use TL little-endian order; `pq`, `p`, `q`, DH public values, and primes are unsigned big-endian byte strings. Decoded byte strings borrow the input; `resPQ` fingerprints use a caller-supplied `[]u64`. Parsing supports explicit byte and vector limits. Use `decodePrefix` only when parsing inner data followed by separately checked random padding.

Use `auth.handshake.Handshake.start(io, dc)` to create the first TL request. Pass each server envelope's TL body and the DC's trusted RSA public keys to `receive(io, body, trusted_keys)`. Wrap each `.send` packet in a plain envelope for transport. The `.authorized` result holds the key bytes, key ID, initial server salt, DC, and server timestamp. The handshake obtains entropy through Zig's `Io.randomSecure`. Serialize calls and clear the handshake on timeout, disconnect, or cancellation. Call `AuthKey.clear()` when finished with the key, and erase any copies separately.

`mtproto.encrypted.encode` builds direction-specific messages; provide random bytes from a secure source for the protocol padding. `decode` takes only the encrypted payload, after the transport selector and frame header are removed. It authenticates before returning a body slice borrowed from caller output storage, which must remain alive while the body is used. Supply the direction and expected salt/session where available, and follow successful decoding with the session's message-ID, replay, and sequence tracking. The encrypted MTProto packet itself begins with `auth_key_id` and `msg_key`; the selected transport adds its own one-time connection selector and per-packet frame. The `mox` adapter supports Intermediate or Abridged framing but does not yet provide a complete live client.

`crypto.ige` supports disjoint buffers or exact in-place use. The caller handles padding and authentication. `crypto.kdf` distinguishes client-to-server and server-to-client derivation. Include the internal header and padding in the message-key input, and call `KeyIv.clear()` after use.

`crypto.rsa.encryptAttempt` performs one RSA_PAD attempt with caller-supplied randomness. Supply fresh CSPRNG padding and a fresh 32-byte temporary key; retry `RetryWithNewKey` with another key. A `PublicKey` value does not establish trust: obtain public keys from an authenticated source before matching server fingerprints. `crypto.dh.Parameters` accepts only Telegram's published safe prime, checks the generator and strict public-value range, and rejects unknown primes. DH exponents must be fresh CSPRNG-generated 256-byte values and erased by the caller after use. Cryptographic arithmetic uses Zig's `std.crypto.ff`; the library makes no end-to-end side-channel guarantee. See the official [auth-key protocol](https://core.telegram.org/mtproto/auth_key), [MTProto 2.0 description](https://core.telegram.org/mtproto/description), and [security guidelines](https://core.telegram.org/mtproto/security_guidelines).

The separate `zmtproto_mox` build module provides `Connection(Loop)`. Pass a complete plain or encrypted MTProto packet to `sendPayload`, not bare TL or an already framed packet. The adapter adds the frame and sends the transport selector on the first accepted submission. The caller owns the loop and keeps payload and scratch buffers disjoint and unchanged until `Loop.poll` delivers the terminal completion and releases the record. Wait for each send to complete before submitting another. If a submitted send fails, is canceled, or times out, close the connection rather than resetting the selector or replaying the frame on that connection: part of it may already have been sent. Receive accumulation and frame parsing remain caller responsibilities. The core `zmtproto` module remains independent of the socket backend.

Readers and parsed frames borrow their input storage. Keep that storage alive and unchanged while returned slices are in use. Writers borrow caller-provided output storage, and their returned slices remain valid only while that storage does. Encoders require disjoint input and output storage. The codec core does not allocate.

## License

[MIT](LICENSE)
