# API

Use Zig 0.14.1. Runtime codecs use caller-provided storage; the socket backend is optional.

## API codecs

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

Response decoders take `api.ResponseLimits` and borrow strings, bytes, and vectors from the input. Keep their input storage unchanged while using a decoded value or iterator. Vectors validate all elements before returning and decode elements again as the iterator advances. See [schema/provenance.md](../schema/provenance.md) for the supported constructors. API decoders expect unpacked TL bytes; the session receive path can expand gzip wrappers into caller-provided storage.

`api.messages.SendMessage` encodes a text-only `messages.sendMessage` request with a selected user, chat, channel, or self peer. Set a nonzero `random_id` once per logical message and retain it if deliberately retrying. The local byte bound is 16384; Telegram also applies its own text and permission limits. Optional `silent` and `no_webpage` flags are supported. No automatic retry or recipient lookup is performed.

`api.messages.GetState` encodes `updates.getState`; decode its result with `api.messages.State.decode`. `api.updates.Updates.decode` (also available as `api.messages.Updates.decode`) supports all seven Updates envelopes, including `updates`, `updatesCombined`, short private/group text messages, and `updateShort`. Containers validate every update, user and chat before returning views. The selected Update families cover new/edited text, message-ID mappings, deletes, read state, user status and typing/cancel notifications. Text messages support entities, forward/reply headers and selected scalar metadata. Short group messages expose the sender as `user_id` and the group as `chat_id`. Raw message flag words retain presence-only booleans.

`api.updates.Message.service` decodes `messageService` only with `messageActionSetMessagesTTL`. It exposes the period, optional `auto_setting_from`, service metadata and the existing bounded reply-header subset. Service reactions and all other service actions fail explicitly. The Bot example ignores this non-text variant without creating replies; its update still participates in pts/seq sequencing and difference recovery.

Chat objects are limited to empty/forbidden forms. Nonempty media, reply keyboards, reactions, reply counters, rich quotes/messages, fact checks, and suggested posts require additional codecs. Unknown constructors and flags fail explicitly; no unknown TL object is silently skipped. `api.update_sync` provides sequencing/difference primitives; the Bot example combines them with durable application effects and recovery policy.

`api.update_sync.GetDifference` encodes a bounded `updates.getDifference` request from a saved `api.messages.State`. `Difference.decode` supports empty, complete, sliced and too-long results. Message/User/Chat/Update vectors use the same limits as the text codecs. Nonempty encrypted-message vectors fail explicitly. `beginEnvelope`, `advancePts`, `advanceUpdate` and `finishEnvelope` operate on a caller's candidate state; publish it only after all envelope effects succeed. Never commit partial mutations after a gap/error. Pts duplicates are skipped, noncontiguous pts or seq ranges require synchronization, and qts is retained from authoritative difference states. The example preserves seq through slice pages and does not silently adopt a differenceTooLong cursor.

`api.connection.Init.encode(writer, query)` wraps an API request in `invokeWithLayer(initConnection(query))` using the pinned layer. Supply the API ID, device model, system version, and application version; locale defaults to English. Proxy and JSON initialization parameters are omitted. Encode the request before allocating its content-related message header; discard output after an encoding error.

## Sessions and RPC

`mtproto.client_session.State(replay_capacity, sent_capacity, ack_capacity)` keeps bounded message-ID, sent-request, and acknowledgment state without owning an auth key or socket. Initialize it with the negotiated salt, a fresh random nonzero session ID, server time, and local time. Allocate outbound headers with `allocateSend`; after authenticated decryption, call `receiveAuthenticated`. Consume the borrowed events before reusing decryption storage. Send queued `ackIds` with `service.encodeAck`, and call `commitAcks` only after a successful send. Salt and time repair events identify the rejected send so the caller can decide how to recover. If the corrected clock cannot produce a valid increasing message ID, `allocateSend` returns `ClockResetRequired` and the caller must establish a fresh session before retrying. Unsupported service constructors and nested containers fail explicitly.

`mtproto.rpc_session.State(replay_capacity, sent_capacity, ack_capacity, request_capacity)` combines session validation with bounded RPC correlation. Use `allocateRequest(local_now, monotonic_now, deadline)` for a content-related request header. Receive authenticated packets with `receiveAuthenticated(view, local_now, monotonic_now, scratch, events)`: service events carry `response=null`, matched replies carry `.completed`, and unknown, duplicate or retired replies carry `.unmatched`. Successful results are opaque borrowed TL objects; `rpc_error` exposes its signed code and a bounded borrowed message. Consume them before reusing plaintext storage. Session replay/ACK state and request completion commit together only after the entire packet succeeds.

Use `receiveAuthenticatedWithStorage(view, local_now, monotonic_now, expansion, scratch, events)` for compressed packets or RPC results. `expansion` is caller-provided storage, disjoint from plaintext, state and event arrays. The client-session equivalent is `receiveAuthenticatedWithStorage(view, local_now, expansion, events)`. Configure `session.incoming_options` for response limits, total expansion bytes, and gzip depth (two by default). Gzip checksums, trailers, depth, and the shared expansion budget are validated before accepting the packet; additional gzip members and trailing bytes fail. Expansion includes intermediate nested objects. Zig's decompressor uses about 75 KiB of temporary stack storage and no heap allocation. Returned values can retain plaintext or expansion storage; consume them before reusing either. The original receive methods use no expansion storage and therefore reject gzip packets.

API notifications appear as `event.message.message.updates` on the RPC session (or `event.message.updates` on the client session) with `response=null`. Their message-ID parity, content sequence, replay and ACK rules are checked alongside service messages and RPC results, including mixed containers. A malformed member or insufficient capacity rejects the entire packet without committing either session or RPC state. The caller must ignore output arrays on error. A connection intended for notifications must subscribe through normal API requests; the identity-only probe deliberately uses `invokeWithoutUpdates`.

RPC deadlines are absolute caller-supplied monotonic ticks, with expiration at `now >= deadline`. `nextDeadline` supplies the next timer deadline; call `expire(now, ids)` to retrieve expired request IDs. A reply at or after its deadline is unmatched and leaves its timeout pending until `expire` reports it. `cancel(id, now)` stops a local wait. Neither cancellation nor expiration stops an in-flight send or remote execution, and neither resends a request. A late RPC result still requires its normal session ACK. Send completion, cancellation, socket closure and buffer lifetimes remain the caller's responsibility. Reserve send capacity before allocating a header where possible; if its send cannot be submitted, abandon the session rather than leaving a gap in the content sequence. The separate `mtproto.rpc.Tracker(capacity)` is available for callers that already manage their own session state. All request IDs must increase for one tracker lifetime; initialize a new tracker for a fresh session. The RPC layer exposes successful results as bytes for application decoding.

## Authentication and encryption

`auth.tl.encode` and `auth.tl.decode` handle the auth-key exchange objects, including `req_pq_multi`, `resPQ`, the RSA/DH requests and inner data, and the three DH results. Integer fields use TL little-endian order; `pq`, `p`, `q`, DH public values, and primes are unsigned big-endian byte strings. Decoded byte strings borrow the input; `resPQ` fingerprints use a caller-supplied `[]u64`. Parsing supports explicit byte and vector limits. Use `decodePrefix` only when parsing inner data followed by separately checked random padding.

Use `auth.handshake.Handshake.start(dc)` to create the first TL request. Pass each server envelope's TL body and the DC's trusted RSA public keys to `receive(body, trusted_keys)`. Wrap each `.send` packet in a plain envelope for transport. The `.authorized` result holds the key bytes, key ID, initial server salt, DC, and server timestamp. The handshake obtains entropy through Zig's `std.crypto.random`. Serialize calls and clear the handshake on timeout, disconnect, or cancellation. Call `AuthKey.clear()` when finished with the key, and erase any copies separately.

`mtproto.encrypted.encode` builds direction-specific messages; provide random bytes from a secure source for the protocol padding. `decode` takes only the encrypted payload, after the transport selector and frame header are removed. It authenticates before returning a body slice borrowed from caller output storage, which must remain alive while the body is used. Supply the direction and expected salt/session where available, and follow successful decoding with the session's message-ID, replay, and sequence tracking. The encrypted MTProto packet itself begins with `auth_key_id` and `msg_key`; the selected transport adds its own one-time connection selector and per-packet frame. The thin `mox` TCP adapter supports Intermediate or Abridged framing; the higher-level live driver currently uses Abridged.

`crypto.ige` supports disjoint buffers or exact in-place use. The caller handles padding and authentication. `crypto.kdf` distinguishes client-to-server and server-to-client derivation. Include the internal header and padding in the message-key input, and call `KeyIv.clear()` after use.

`crypto.rsa.encryptAttempt` performs one RSA_PAD attempt with caller-supplied randomness. Supply fresh CSPRNG padding and a fresh 32-byte temporary key; retry `RetryWithNewKey` with another key. A `PublicKey` value does not establish trust: obtain public keys from an authenticated source before matching server fingerprints. `crypto.dh.Parameters` accepts only Telegram's published safe prime, checks the generator and strict public-value range, and rejects unknown primes. DH exponents must be fresh CSPRNG-generated 256-byte values and erased by the caller after use. Cryptographic arithmetic uses Zig's `std.crypto.ff`; the library makes no end-to-end side-channel guarantee. See the official [auth-key protocol](https://core.telegram.org/mtproto/auth_key), [MTProto 2.0 description](https://core.telegram.org/mtproto/description), and [security guidelines](https://core.telegram.org/mtproto/security_guidelines).

## Transports

### Live mox client

The optional `zmtproto_mox` module exports `Client` and `ClientWithLimits(Loop, frame_bytes, expansion_bytes)`. `Client` uses `mox_io.DefaultLoop`, a 64 KiB frame limit and 256 KiB of expansion storage. The caller allocates the client, initializes it in its final location with `init(loop, stop_flag)`, serializes calls, and keeps its address and loop valid until `close()` succeeds. The client contains large buffers; allocating this object with an explicit allocator avoids a large application stack frame. It does not allocate on its own.

`open(dc)` connects to the selected main DC, negotiates an auth key and initializes RPC/session tracking. `authorizeBot(credentials)` performs identity-only authorization and self-query using `auth.bot.Credentials` and `auth.bot.Flow`. `migration_dc` and `last_rpc_error` retain numeric diagnostics after failed authorization. `request(query, deadline)` encodes a query immediately; query slices need remain valid only for that call. The encoded send buffer stays in the client until completion. Deadlines use the caller's `loop.now()` clock.

`savedAuthorization()` returns an independent `auth.saved.Authorization` containing the key and corrected salt/clock offset; clear this copy after use. `openSaved(saved)` validates it, reconnects to its DC, copies the key and initializes a fresh random session. `verifyBot(api_id, expected_bot_id)` initializes the resumed API connection and queries inputUserSelf without re-importing authorization. `retry_after_seconds` exposes only a validated numeric flood wait; callers apply the wait policy. `auth.saved.Authorization.clear()` erases that value's key and metadata. Persistence must never serialize live session/RPC internals as a replacement for these APIs.

Call `next(poll_deadline)` to receive a packet's events or null when the polling deadline elapses. A pending receive remains active in client storage across polling deadlines and may overlap a send. Events remain valid until the next receive; sends and `acknowledge()` use separate storage. Consume the whole batch before the next receive. Call `acknowledge()` after processing a batch, `heartbeat()` on the desired idle schedule, and `checkDeadlines()` regularly. Heartbeats correlate both pong IDs. The example uses a 30-second heartbeat interval and 15-second RPC/pong deadlines. Repair events are returned to the application; they do not resend requests automatically.

`close()` cancels and drains the socket, including overlapping send/receive operations, before erasing keys and buffers. The caller then shuts down and deinitializes its loop. On close failure the client may still be referenced by I/O: keep it alive while handling cleanup, or terminate the process. A stop flag only requests cancellation; it does not release storage. Reinitialize the object after close before attempting another connection. The loop must be dedicated to the driver while its methods poll: unrelated completions are rejected.

See [usage.md](usage.md) for the example's user filter, encrypted checkpoint, reconnect supervisor, bounded reply queue and delivery outcomes. This driver provides one connection; the example composes its recovery policy outside the core driver.

### Framing adapter

The separate `zmtproto_mox` build module provides `Connection(Loop)`. Pass a complete plain or encrypted MTProto packet to `sendPayload`, not bare TL or an already framed packet. The adapter adds the frame and sends the transport selector on the first accepted submission. The caller owns the loop and keeps payload and scratch buffers disjoint and unchanged until `Loop.poll` delivers the terminal completion and releases the record. Wait for each send to complete before submitting another. If a submitted send fails, is canceled, or times out, close the connection rather than resetting the selector or replaying the frame on that connection: part of it may already have been sent. The core `zmtproto` module remains independent of the socket backend.

`transport.receive.Stream.init(kind, storage, max_frame_bytes)` accumulates Abridged or Intermediate frames without allocating. Supply at least `max_frame_bytes + 4` bytes, drain `next()` until null, receive into `writable()`, then `commit(actual_bytes)` after terminal completion. Commit zero bytes for a canceled receive before reusing the stream. Alternatively, `feed(bytes)` copies as much input as fits and returns the consumed byte count. Consume payload views before calling `writable` or `feed`, which may compact storage. At EOF, drain complete events and call `finish()` to detect a truncated frame. The helper emits framing/transport results; the caller decrypts each payload and submits the authenticated view to its session. A socket driver, connection recovery and application dispatch remain caller responsibilities.

Readers and parsed frames borrow their input storage. Keep that storage alive and unchanged while returned slices are in use. Writers borrow caller-provided output storage, and their returned slices remain valid only while that storage does. Encoders require disjoint input and output storage. The codec core does not allocate.
