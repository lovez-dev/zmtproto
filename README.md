# zmtproto

## Overview

An allocation-free library foundation for Telegram MTProto 2.0. It provides bounded TL primitives, authentication-key exchange TL types, Abridged and Intermediate framing, session and message-ID state, unencrypted envelopes, and an optional completion-driven TCP adapter for `mox_io`.

The crypto module includes SHA-1/SHA-256, AES-256-IGE, RSA_PAD and public-key fingerprints, `pq` factorization bounded to unsigned 64-bit inputs, checked DH using Telegram's published prime, and handshake/MTProto 2.0 key derivation. Fixed vectors cover the cryptographic operations independently of the socket backend.

The client handshake negotiates a permanent authorization key, and the message codec handles authenticated MTProto 2.0 encrypted envelopes. The bounded client session tracks replay, sequence numbers, and service acknowledgments. The opt-in probe exercises anonymous auth-key negotiation and encrypted ping/pong against a production DC.

## Installation

Use Zig 0.17.1. The default core tests need no external dependency or network. Enabling `-Dwith-mox=true` uses the vendored `mox_io` package under `vendor/mox`, including its Zig 0.17.1 compatibility changes and original MIT license.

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

See [API](#api) for codecs, supported updates, session handling, buffer lifetimes and transport integration.

The persistent private-text Bot example is covered in [Bot example](#bot-example), including credentials, build and run commands, bounded runs, shutdown and delivery limits. `--echo` replies only to the single user named by `ZMTPROTO_ALLOWED_USER_ID`.

Load the local ignored `out/bot-test.env` in your own shell and pass `--state-dir` explicitly; no launcher script is shipped. The example restores authorization, reconnects, and fills supported private-text update gaps; unknown send outcomes are retained without automatic resubmission.

## API

Use Zig 0.17.1. Runtime codecs use caller-provided storage; the socket backend is optional.

### API codecs

`schema/api.tl` and `schema/pfs.tl` generate the layer-232 type and method catalog in `api.full`, with constructor IDs in `api.constructor_ids`. Method types expose their response type as `Result`. The bounded message, synchronization, file-transfer and DC helpers use these codecs while retaining their application-specific validation. Regeneration and its checks run offline:

```sh
zig build generate-api
zig build check-generated test-codegen
```

Pass unpacked bytes from a matched `users.getUsers` reply to `api.full.UsersGetUsers.Result.decode`. For `auth.importBotAuthorization`, call `api.full.AuthImportBotAuthorization.Result.decode` and handle `.authorization` or `.authorizationSignUpRequired`.

```zig
const users = try zmtproto.api.full.UsersGetUsers.Result.decode(result_bytes, .{});
var entries = users.iterator();
while (try entries.next()) |user| {
    const id = switch (user) {
        .user => |profile| profile.id,
        .userEmpty => |empty| empty.id,
    };
    std.debug.print("User ID: {d}\n", .{id});
}
```

Response decoders take `api.ResponseLimits` and borrow strings, bytes, and vectors from the input. Keep that storage unchanged while using any decoded value or iterator. Acyclic nested objects are typed values; recursive edges are validated views exposed through `.value()`. Vectors validate all elements before returning and decode them again as iterators advance. `api.full.Vector(T).fromSlice(items, limits)` borrows caller-owned typed elements for allocation-free request encoding. Encoder errors leave the writer position unchanged; response limits do not impose an arbitrary 4096-byte ceiling on outgoing text or file parts. See [schema/provenance.md](schema/provenance.md) for schema sources. API decoders expect unpacked TL bytes; the session receive path can expand gzip wrappers into caller-provided storage.

Generated `encode` uses a depth budget of 64. Use `encodeWithLimits(writer, limits)` to choose a smaller budget; recursive typed vectors return `DepthLimit` instead of exhausting the stack. Decoded views and caller-owned vector elements must remain unchanged until encoding finishes.

`api.messages.SendMessage` encodes a text-only `messages.sendMessage` request with a selected user, chat, channel, or self peer. Set a nonzero `random_id` once per logical message and retain it if deliberately retrying. The local byte bound is 16384; Telegram also applies its own text and permission limits. Optional `silent` and `no_webpage` flags are supported. No automatic retry or recipient lookup is performed.

`api.updates.Updates.decode` supports all seven Updates envelopes and validates every nested update, user and chat before returning borrowed views. Common updates retain their existing named variants; all other known layer-232 updates are available as validated `Update.other` views. `try update.cursor()` separates global pts, independent qts and per-channel pts. Unknown constructors and flags still fail atomically.

`Message.media` accepts every pinned `MessageMedia` constructor, including photo, document, webpage, location, contact, poll, dice, game, invoice and story payloads. Absent media and `messageMediaEmpty` remain `.text`. Captions, rich reply/quote data, attached markup/reactions and the remaining pinned message metadata are validated borrowed values subject to configured limits. Call `.value()` before reusing the receive buffer.

Selected standalone updates include `message_poll`, `message_poll_vote`, `message_reactions`, `bot_message_reaction` and `bot_message_reactions`. Their payloads retain the pinned layer-232 fields and borrowed nested views. The Bot ignores their business effects; vote and bot-reaction events still advance the independent `qts` sequence, with duplicate and gap checks.

`Message.service` accepts all pinned service actions and reactions. Existing TTL/channel-create variants remain available; other actions retain generated typed views. The echo application creates no replies for service or media messages, while their update cursors still participate in recovery.

Chat decoding covers all pinned ordinary-group, channel, forbidden and community forms. Rich messages and known update families use the generated schema rather than an unchecked byte skip. Supporting an update at the protocol layer does not automatically execute its business action; the application chooses its handlers.

`api.channel_sync` adds channel/group support. `GetChannelDifference` encodes `updates.getChannelDifference`; range filters use boxed `MessageRange` elements from `Ranges.fromSlice` and validate newest-first ordering. `Difference.decode` handles empty, complete and too-long responses, and `Dialog` retains the counters from a `channelDifferenceTooLong` header while generated codecs validate its nested settings and drafts. Channel `pts` is a per-channel cursor independent of global `pts`/`seq`: `checkPts`/`advancePts` validate a candidate, and a gap stops the page instead of publishing partial effects. Message, update, chat and user views retain the bounded text/media/service adapter semantics.

`api.upload` enforces 512 KiB part limits, aligned non-final parts, bounded part counts and aligned download windows. The optional `zmtproto_mox.files` runtime adds real streaming file I/O, multipart scheduling, locked resumable checkpoints, progress/cancellation, atomic downloads, photo/document/thumbnail upload, album sends and verified CDN transfer. Send journals distinguish prepared, in-flight and confirmed operations; ambiguous sends are never automatically repeated. See the file-transfer entrypoint below.

`api.dc_migration` classifies login, file and account migration separately. `zmtproto_mox.Router` manages a bounded live connection pool, authorization export/import, endpoint-role selection and config/CDN-key refresh. CDN connections never receive account authorization; CDN hashes are requested through the trusted origin DC. Only explicitly rejected safe requests may follow bounded redirects; transport ambiguity never causes an automatic mutation resend.

`auth.pfs` implements the independently tested MTProto v1 temporary-key binding format. `Handshake.startTemporary` performs temporary-key DH, and `zmtproto_mox.key_rotation.Manager(Client)` binds it to a retained permanent authorization, rotates before monotonic expiry and restores safely after failure. Binding uses the exact allocated RPC message ID. Permanent authorization is the only key written to the Bot checkpoint; active temporary keys are erased on close.

The optional `Client.call(query, output, deadline)` copies its correlated result into caller-owned output. Install `on_notification` with `notification_context` when synchronous calls can receive application updates: it runs before ACK, must copy borrowed data, and must not reenter receive. A handler failure leaves that batch unacknowledged. The sticky `notifications_pending` flag requests a subsequent global resync, but ephemeral callback/inline queries must be captured by the handler because difference cannot reconstruct them. The Bot installs a durable transient-query handler, including across PFS reinitialization.

`api.update_sync.GetDifference` encodes a bounded `updates.getDifference` request from a saved `api.messages.State`. `Difference.decode` supports empty, complete, sliced and too-long results. Message/User/Chat/Update vectors share the same response limits. Nonempty encrypted-message vectors fail explicitly. `beginEnvelope`, `advancePts`, `advanceQts`, `advanceUpdate` and `finishEnvelope` operate on a caller's candidate state; publish it only after all envelope effects succeed. Never commit partial mutations after a gap/error. Pts and qts duplicates are skipped; noncontiguous pts, qts or seq ranges require synchronization. Qts advances once per vote or bot-reaction event and is restored from authoritative difference states. The example preserves seq through slice pages and does not silently adopt a differenceTooLong cursor.

`api.connection.Init.encode(writer, query)` wraps an API request in `invokeWithLayer(initConnection(query))` using the pinned layer. Supply the API ID, device model, system version, and application version; locale defaults to English. Proxy and JSON initialization parameters are omitted. Encode the request before allocating its content-related message header; discard output after an encoding error.

### Sessions and RPC

`mtproto.client_session.State(replay_capacity, sent_capacity, ack_capacity)` keeps bounded message-ID, sent-request, and acknowledgment state without owning an auth key or socket. Initialize it with the negotiated salt, a fresh random nonzero session ID, server time, and local time. Allocate outbound headers with `allocateSend`; after authenticated decryption, call `receiveAuthenticated`. Consume the borrowed events before reusing decryption storage. Send queued `ackIds` with `service.encodeAck`, and call `commitAcks` only after a successful send. Salt and time repair events identify the rejected send so the caller can decide how to recover. If the corrected clock cannot produce a valid increasing message ID, `allocateSend` returns `ClockResetRequired` and the caller must establish a fresh session before retrying. Unsupported service constructors and nested containers fail explicitly.

`mtproto.rpc_session.State(replay_capacity, sent_capacity, ack_capacity, request_capacity)` combines session validation with bounded RPC correlation. Use `allocateRequest(local_now, monotonic_now, deadline)` for a content-related request header. Receive authenticated packets with `receiveAuthenticated(view, local_now, monotonic_now, scratch, events)`: service events carry `response=null`, matched replies carry `.completed`, and unknown, duplicate or retired replies carry `.unmatched`. Successful results are opaque borrowed TL objects; `rpc_error` exposes its signed code and a bounded borrowed message. Consume them before reusing plaintext storage. Session replay/ACK state and request completion commit together only after the entire packet succeeds.

RPC deadlines are absolute caller-supplied monotonic ticks, with expiration at `now >= deadline`. `nextDeadline` supplies the next timer deadline; call `expire(now, ids)` to retrieve expired request IDs. A reply at or after its deadline is unmatched and leaves its timeout pending until `expire` reports it. `cancel(id, now)` stops a local wait. Neither cancellation nor expiration stops an in-flight send or remote execution, and neither resends a request. A late RPC result still requires its normal session ACK. Send completion, cancellation, socket closure and buffer lifetimes remain the caller's responsibility. Reserve send capacity before allocating a header where possible; if its send cannot be submitted, abandon the session rather than leaving a gap in the content sequence. The separate `mtproto.rpc.Tracker(capacity)` is available for callers that already manage their own session state. All request IDs must increase for one tracker lifetime; initialize a new tracker for a fresh session. The RPC layer exposes successful results as bytes for application decoding.

Use `receiveAuthenticatedWithStorage(view, local_now, monotonic_now, expansion, scratch, events)` for compressed packets or RPC results. `expansion` is caller-provided storage, disjoint from plaintext, state and event arrays. The client-session equivalent is `receiveAuthenticatedWithStorage(view, local_now, expansion, events)`. Configure `session.incoming_options` for response limits, total expansion bytes, and gzip depth (two by default). Gzip checksums, trailers, depth, and the shared expansion budget are validated before accepting the packet; additional gzip members and trailing bytes fail. Expansion includes intermediate nested objects. The decompressor keeps its history in the caller's bounded expansion buffer, with fixed-size decoder state and no heap allocation. Returned values can retain plaintext or expansion storage; consume them before reusing either. The original receive methods use no expansion storage and therefore reject gzip packets.

API notifications appear as `event.message.message.updates` on the RPC session (or `event.message.updates` on the client session) with `response=null`. Their message-ID parity, content sequence, replay and ACK rules are checked alongside service messages and RPC results, including mixed containers. A malformed member or insufficient capacity rejects the entire packet without committing either session or RPC state. The caller must ignore output arrays on error. A connection intended for notifications must subscribe through normal API requests; the identity-only probe deliberately uses `invokeWithoutUpdates`.

### Authentication and encryption

`auth.tl.encode` and `auth.tl.decode` handle the auth-key exchange objects, including `req_pq_multi`, `resPQ`, the RSA/DH requests and inner data, and the three DH results. Integer fields use TL little-endian order; `pq`, `p`, `q`, DH public values, and primes are unsigned big-endian byte strings. Decoded byte strings borrow the input; `resPQ` fingerprints use a caller-supplied `[]u64`. Parsing supports explicit byte and vector limits. Use `decodePrefix` only when parsing inner data followed by separately checked random padding.

Use `auth.handshake.Handshake.start(io, dc)` to create the first TL request. Pass each server envelope's TL body and the DC's trusted RSA public keys to `receive(io, body, trusted_keys)`. Wrap each `.send` packet in a plain envelope for transport. The `.authorized` result holds the key bytes, key ID, initial server salt, DC, and server timestamp. The handshake obtains entropy through the caller-provided `std.Io.randomSecure` interface. Serialize calls and clear the handshake on timeout, disconnect, or cancellation. Call `AuthKey.clear()` when finished with the key, and erase any copies separately.

`mtproto.encrypted.encode` builds direction-specific messages; provide random bytes from a secure source for the protocol padding. `decode` takes only the encrypted payload, after the transport selector and frame header are removed. It authenticates before returning a body slice borrowed from caller output storage, which must remain alive while the body is used. Supply the direction and expected salt/session where available, and follow successful decoding with the session's message-ID, replay, and sequence tracking. The encrypted MTProto packet itself begins with `auth_key_id` and `msg_key`; the selected transport adds its own one-time connection selector and per-packet frame. The thin `mox` TCP adapter supports Intermediate or Abridged framing; the higher-level live driver currently uses Abridged.

`crypto.ige` supports disjoint buffers or exact in-place use. The caller handles padding and authentication. `crypto.kdf` distinguishes client-to-server and server-to-client derivation. Include the internal header and padding in the message-key input, and call `KeyIv.clear()` after use.

`crypto.rsa.encryptAttempt` performs one RSA_PAD attempt with caller-supplied randomness. Supply fresh CSPRNG padding and a fresh 32-byte temporary key; retry `RetryWithNewKey` with another key. A `PublicKey` value does not establish trust: obtain public keys from an authenticated source before matching server fingerprints. `crypto.dh.Parameters` accepts only Telegram's published safe prime, checks the generator and strict public-value range, and rejects unknown primes. DH exponents must be fresh CSPRNG-generated 256-byte values and erased by the caller after use. Cryptographic arithmetic uses Zig's `std.crypto.ff`; the library makes no end-to-end side-channel guarantee. See the official [auth-key protocol](https://core.telegram.org/mtproto/auth_key), [MTProto 2.0 description](https://core.telegram.org/mtproto/description), and [security guidelines](https://core.telegram.org/mtproto/security_guidelines).

### Transports

#### Live mox client

The optional `zmtproto_mox` module exports `Client` and `ClientWithLimits(Loop, frame_bytes, expansion_bytes)`. `Client` uses `mox_io.DefaultLoop`, 1 MiB + 16 KiB limits for both frames and expansion. The caller allocates the client, initializes it in its final location with `init(io, loop, stop_flag)`, serializes calls, and keeps its address and loop valid until `close()` succeeds. The client contains large buffers; allocating this object with an explicit allocator avoids a large application stack frame. It does not allocate on its own.

`open(dc)` connects to the selected main DC, negotiates an auth key and initializes RPC/session tracking. `authorizeBot(credentials)` performs identity-only authorization and self-query using `auth.bot.Credentials` and `auth.bot.Flow`. `migration_dc` and `last_rpc_error` retain numeric diagnostics after failed authorization. `request(query, deadline)` encodes a query immediately; query slices need remain valid only for that call. The encoded send buffer stays in the client until completion. Deadlines use the caller's `loop.now()` clock.

`savedAuthorization()` returns an independent `auth.saved.Authorization` containing the key and corrected salt/clock offset; clear this copy after use. `openSaved(saved)` validates it, reconnects to its DC, copies the key and initializes a fresh random session. `verifyBot(api_id, expected_bot_id)` initializes the resumed API connection and queries inputUserSelf without re-importing authorization. `retry_after_seconds` exposes only a validated numeric flood wait; callers apply the wait policy. `auth.saved.Authorization.clear()` erases that value's key and metadata. Persistence must never serialize live session/RPC internals as a replacement for these APIs.

Call `next(poll_deadline)` to receive a packet's events or null when the polling deadline elapses. A pending receive remains active in client storage across polling deadlines and may overlap a send. Events remain valid until the next receive; sends and `acknowledge()` use separate storage. Consume the whole batch before the next receive. Call `acknowledge()` after processing a batch, `heartbeat()` on the desired idle schedule, and `checkDeadlines()` regularly. Heartbeats correlate both pong IDs. The example uses a 30-second heartbeat interval and 15-second RPC/pong deadlines. Repair events are returned to the application; they do not resend requests automatically.

`close()` cancels and drains the socket, including overlapping send/receive operations, before erasing keys and buffers. The caller then shuts down and deinitializes its loop. On close failure the client may still be referenced by I/O: keep it alive while handling cleanup, or terminate the process. A stop flag only requests cancellation; it does not release storage. Reinitialize the object after close before attempting another connection. The loop must be dedicated to the driver while its methods poll: unrelated completions are rejected.

See [Bot example](#bot-example) for the example's user filter, encrypted checkpoint, reconnect supervisor, bounded reply queue and delivery outcomes. This driver provides one connection; the example composes its recovery policy outside the core driver.

#### Framing adapter

The separate `zmtproto_mox` build module provides `Connection(Loop)`. Pass a complete plain or encrypted MTProto packet to `sendPayload`, not bare TL or an already framed packet. The adapter adds the frame and sends the transport selector on the first accepted submission. The caller owns the loop and keeps payload and scratch buffers disjoint and unchanged until `Loop.poll` delivers the terminal completion and releases the record. Wait for each send to complete before submitting another. If a submitted send fails, is canceled, or times out, close the connection rather than resetting the selector or replaying the frame on that connection: part of it may already have been sent. The core `zmtproto` module remains independent of the socket backend.

`transport.receive.Stream.init(kind, storage, max_frame_bytes)` accumulates Abridged or Intermediate frames without allocating. Supply at least `max_frame_bytes + 4` bytes, drain `next()` until null, receive into `writable()`, then `commit(actual_bytes)` after terminal completion. Commit zero bytes for a canceled receive before reusing the stream. Alternatively, `feed(bytes)` copies as much input as fits and returns the consumed byte count. Consume payload views before calling `writable` or `feed`, which may compact storage. At EOF, drain complete events and call `finish()` to detect a truncated frame. The helper emits framing/transport results; the caller decrypts each payload and submits the authenticated view to its session. A socket driver, connection recovery and application dispatch remain caller responsibilities.

Readers and parsed frames borrow their input storage. Keep that storage alive and unchanged while returned slices are in use. Writers borrow caller-provided output storage, and their returned slices remain valid only while that storage does. Encoders require disjoint input and output storage. The codec core does not allocate.

## Bot example

Use Zig 0.17.1. The core tests run offline. The optional `mox_io` driver and live examples require `-Dwith-mox=true` and the local dependency in `build.zig.zon`.

The example uses MTProto directly. On first start it negotiates an auth key, imports Bot authorization, verifies its identity and establishes an update baseline with `updates.getState`. Later starts reuse the saved authorization on a fresh TCP/MTProto session, verify the Bot identity and call `updates.getDifference` from the saved cursor. It retains a connection, sends a ping every 30 seconds, acknowledges incoming messages and processes a bounded reply queue.

Configure credentials in the process environment:

| Variable | Purpose |
| --- | --- |
| `ZMTPROTO_API_ID` | Positive Telegram application ID |
| `ZMTPROTO_API_HASH` | Application hash |
| `ZMTPROTO_BOT_TOKEN` | Test Bot token |
| `ZMTPROTO_DC` | Production main DC from 1 through 5; defaults to 2 |
| `ZMTPROTO_ALLOWED_USER_ID` | Positive numeric user ID allowed to receive echoes; required by `--echo` |
| `ZMTPROTO_STATE_DIR` | Explicit directory for the encrypted authorization, cursor and reply checkpoint; may also be passed with `--state-dir` |

Keep credentials out of source files and arguments. The example reads only process environment variables and does not load an env file automatically. A local env file can be kept under the ignored `out/` directory and loaded by your shell. Logs contain connection state, numeric error codes, and confirmation IDs; message text, reply bodies and credentials are omitted.

Export those variables in your shell before starting the example. Store an env file under the ignored `out/` directory and source it with your shell, for example `set -a; . out/bot-test.env; set +a` on POSIX or a small `Get-Content` loop on Windows; the file must contain literal `NAME=value` lines and is never executed as code. Always pass an explicit state directory with `--state-dir` or `ZMTPROTO_STATE_DIR` so long-lived application data stays separate from build and test output.

```sh
ZMTPROTO_API_ID=42 ZMTPROTO_API_HASH=... ZMTPROTO_BOT_TOKEN=... ZMTPROTO_ALLOWED_USER_ID=123 \
  zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo --state-dir /path/to/state
```

Build without connecting:

```sh
zig build build-bot-echo -Dwith-mox=true -Doptimize=safe
```

Listen without sending replies:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --listen
```

After setting the allowed user ID, echo that user's incoming private text:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo
```

The allowed user must have started the Bot. The example resolves only this user's peer information; full User objects in subsequent updates can refresh its access hash. Hashes from `min` User objects are not cached. Other senders, groups, channels, outgoing messages and edits cannot create replies. Replies contain the original plain text, with webpage previews disabled; text formatting is not copied.

For a bounded live check, stop after one confirmed reply or two minutes:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo --max-replies 1 --duration 120
```

| Option | Behavior |
| --- | --- |
| `--listen` | Receive-only mode; also the default |
| `--echo` | Enable replies to the configured allowed user |
| `--duration N` | Limit the run including reconnection/backoff; 0 means no time limit, maximum 86400. An active bounded connect/RPC operation can finish after this limit. |
| `--max-replies N` | Stop after N additional confirmed replies in this invocation; only valid in echo mode, 0 means no limit |
| `--stop-file PATH` | Stop when this file exists; checked between short polls |
| `--state-dir PATH` | Explicit checkpoint directory; overrides `ZMTPROTO_STATE_DIR` |
| `--reconnect-after N` | Once per run, deliberately disconnect after N connected seconds to check recovery; 0 disables it |
| `--discard-unknown` | Explicitly discard a previously saved reply with unknown delivery, after inspecting the conversation. Does not mark it confirmed or resend it. |
| `--interactive` | Answer the allowed user's callbacks and private inline queries; disabled by default |
| `--discard-actions` | Explicitly drop saved query answers after review; never marks them successful |
| `--group ID` | Add an ordinary-group whitelist entry; repeatable |
| `--channel ID:ACCESS_HASH` | Add a channel whitelist and independent durable recovery cursor; at most 16 total subscriptions |
| `--pfs-seconds N` | Use bound temporary keys and automatic idle rotation; N is 60–86400, 0/default disables PFS |
| `--recover-from-id FIRST` | Explicit first ID for a global too-long history rescan; requires the paired last ID |
| `--recover-through-id LAST` | Inclusive last ID; range is at most 1,000,000 IDs and each page is checkpointed |
| `--reset-baseline` | Explicitly replace only the global cursor with current server state; skips unavailable updates, retains pending sends/actions and channel cursors, and cannot be combined with scan bounds |

Ctrl+C stops the example. Windows also handles Ctrl+Break; POSIX builds handle SIGTERM. Handlers set a flag and return. The event-loop thread saves application progress, cancels and drains pending I/O, then clears client keys and buffers. Backoff polls the stop flag every 100 ms. A duration or stop-file limit uses the same cleanup path; a stop-file that already exists prevents connecting. If I/O retirement itself fails, the process exits instead of freeing buffers that the backend might still access.

## Persistence and recovery

`checkpoint.bin` stores permanent authorization, global update state, per-channel cursors, copied reply/action queues, stable random IDs, deduplication keys and resumable history progress. New checkpoints use payload version 4 and read versions 1–3. Socket/session/RPC identities, borrowed wire views and the interactive enable switch are never restored. The file uses XChaCha20-Poly1305 with a fresh nonce and a domain-separated key derived from the API hash and Bot token; changing credentials does not silently reset unreadable state. Keep the directory private.

A stable `checkpoint.lock` prevents two processes from writing the same state. Each save writes and syncs a replacement file, renames it over the checkpoint, and syncs the parent directory on POSIX. POSIX files are created with mode 0600; Windows uses inherited ACLs, so place the state in the user's private data directory. Windows syncs the file before rename but does not provide a portable parent-directory sync through this implementation. This is process-crash recovery, not an end-to-end guarantee against power loss, storage failure, tampering by a holder of the credentials, or manual rollback of an old checkpoint. A save error stops the process before it reconnects; if the error happened after replacement publication, the on-disk checkpoint may already contain the candidate. Preserve the entire state directory and inspect it before restarting; do not assume either the old or new snapshot won without checking.

Cursor changes and copied application effects are saved together before transport ACKs. Global gaps trigger paginated `getDifference`; duplicate envelope seq values still permit fresh pts/qts events. Explicit channel subscriptions have independent durable cursors and paginated differences. A new channel starts at the latest baseline; an established channel never silently resets its cursor. Too-long channel differences use bounded bot-permitted ID reads and fail closed if the prior boundary cannot be proven.

Global `differenceTooLong` retains the saved cursor by default. To opt into a bounded message rescan, provide `--recover-from-id FIRST --recover-through-id LAST`. Every requested ID must have a message or explicit empty marker; progress and copied effects are checkpointed per page. After the scan, the recovered PTS/date/seq may advance while the old qts is retained. A separate, bounded `getDifference` phase catches up qts without rescanning messages; only an authoritative full result reaching the captured qts target finishes recovery. Each connection permits at most 128 catchup pages. Restart resumes either phase from the version-4 checkpoint without requiring the flags again.

Bots cannot enumerate history with `getHistory`/`getDialogs`, so they cannot discover the scan bounds automatically. A scan cannot recreate deleted content or unavailable non-message events. If the qts stream itself is no longer available, is malformed, or stops progressing, recovery stops with the finished scan and remaining qts target preserved. It never silently jumps qts or repeats the scan.

To deliberately abandon an unavailable global update range, stop the Bot, preserve a private copy of its checkpoint directory, then invoke it with `--reset-baseline` and the existing identity/reply configuration. This flag requests a fresh server state and durably replaces the global cursor before normal processing resumes. It clears active global history recovery while retaining the outbox, delivery uncertainty, action answers, deduplication and channel cursors. The request is consumed once after a successful save in that process; it is not restored from a checkpoint. Uncertain sends still require the normal reconciliation procedure. Baseline reset intentionally loses the skipped updates and is mutually exclusive with the scan flags.

Connection closure, heartbeat/RPC timeouts and transient I/O failures cause cancellation/drain followed by a fresh connection, using exponential backoff from 1 to 30 seconds plus bounded jitter. A connection stable for at least a minute resets the backoff. Validated DC migration selects another main DC; an expired authorization is cleared and re-imported for the same Bot. A numeric `FLOOD_WAIT` from an authorization/query RPC is respected up to one day, and the wait remains cancellable. Unsupported replies, invalid checkpoints, queue overflow, storage errors and message-send rejection stop the process rather than advancing or repeatedly submitting requests.

## Limits and errors

The default optional client permits 1 MiB plus 16 KiB frames and the same bounded decompression storage, enough for a full 1 MiB file response including TL overhead. Smaller `ClientWithLimits` instances remain available. The Bot has eight reply slots, a 4096-byte text bound and a 128-entry recent `(peer, message-ID)` window. Its action queue has eight entries and a 512-byte inline-query bound. Input data is copied before receive storage is reused; overflow fails explicitly.

Each logical reply receives one nonzero random ID. The queue retains it through send completion and confirmation. Before submitting the send, an intent is durably saved; only a correlated short-sent result or matching random-ID mapping confirms delivery. If the process dies after intent publication, even before actual submission, restart conservatively restores an unknown outcome. A matching mapping found in later updates/differences can resolve it; such a mapping is not guaranteed to be returned. RPC rejection is stored separately. A network error, deadline or ambiguous response never triggers an automatic resend.

An unresolved saved reply pauses automatic sending while update recovery continues. After checking the conversation, use `--discard-unknown` to remove that reply explicitly and resume the remaining queue. Its source message stays in the deduplication window. This operation does not count as a delivery confirmation. A rejected reply stops future runs using that checkpoint; retain it for diagnosis instead of bypassing it automatically.

The default application remains an allowed-private-text echo. Explicit `--group`/`--channel` options add peer whitelists; removing a peer with queued sends is rejected. `--interactive` enables allowed-user callback acknowledgments and private inline echo answers, with copied durable queues and at most three conservative attempts. Media captions, service messages, poll notifications and reactions do not become text replies. `zmt.interactions` separately exposes executable poll creation/voting/closing/results, reaction add/remove and callback/inline-answer APIs. Protocol coverage is pinned to layer 232; limits remain explicit and no malformed or unknown TL object is silently skipped.

If authentication works but no updates arrive, check the selected DC and that the sender has started the Bot. Avoid running several subscribed sessions for the same test Bot during a one-message check: updates can be distributed across active sessions. The identity probe uses `invokeWithoutUpdates` and does not subscribe.

## Resumable file transfers

Build the optional tool without performing a Telegram action:

```sh
zig build build-file-transfer -Dwith-mox=true -Doptimize=safe
```

Initialize the Bot checkpoint first and stop that Bot process. With the same credential environment and allowed user, request a transfer explicitly:

```sh
zig build run-file-transfer -Dwith-mox=true -- upload .state/bot .state/photo ./photo.jpg photo "Caption"
zig build run-file-transfer -Dwith-mox=true -- album .state/bot .state/album ./one.jpg ./two.jpg
zig build run-file-transfer -Dwith-mox=true -- download .state/bot .state/download 123 ./downloads result.bin
```

CLI downloads currently select document messages. Create the target directory first; existing files are never overwritten. The library accepts other typed file locations, including photos. `ZMTPROTO_TRANSFER_SECONDS` sets a 1–86400 second overall deadline (default 3600).
The optional download suffix is `CHANNEL_ID CHANNEL_HASH`. The tool holds the Bot's checkpoint lock, reuses its saved permanent authorization, and never saves the Bot snapshot or advances its update cursor. Use a separate private transfer directory for each operation. Restarting the same command resumes verified progress; source/account/path/size mismatches fail closed. Upload and send journals are separate, and an uncertain send is preserved for external reconciliation rather than submitted again. Cancellation and progress are supported. The public runtime also exposes explicit thumbnail/sticker metadata and generic download locations. CDN data is decrypted and hash-verified before publication.

New transfer identities bind the verified Bot, API ID and target rather than the current primary key. Downloads and never-submitted sends can therefore retain their identity after primary-key rotation. Prepared sends may refresh an expiring file reference or routing DC while keeping their random IDs and stable media intent; submitted or uncertain sends keep their strict original binding and are not replayed. Upload parts additionally bind the actual DC authorization domain: `UploadAuthorizationChanged` stops recovery when that domain cannot be proven unchanged. Pool keys are not persisted, so a replaced secondary-DC authorization can require a fresh upload.

Download creation is itself journaled before the partial file is published. Recovery verifies its inode, zero-length creation state, link count and directory entry; unrelated files, hard links and symbolic links are rejected. New media-send journals cache the successful `Updates` response, up to 1 MiB, and return it for a completed operation without repeating the RPC. These files can contain private message/media metadata and must remain private. Older completed journals without a saved response return `AlreadySent`; unprovable legacy authorization bindings remain rejected. Never replace an operation directory to bypass an uncertain send.

`UploadedDocument.sticker` provides `.static_webp`, `.animated_tgs` and `.video_webm` formats. Static WebP and video WebM require positive dimensions no larger than 512 with one side equal to 512; animated TGS requires 512×512. WebM requires a finite `duration` in `(0, 3]` and encodes a no-sound video attribute; TGS encodes an animated attribute. MIME/format mismatches and force-file conflicts fail before encoding. Supply prepared valid image/animation/video bytes: metadata validation does not parse content, inspect codecs, or transcode media.

## Probes

### Anonymous production auth-key probe (opt-in)

An explicitly built and invoked probe can request a permanent MTProto auth key without account credentials. It connects over raw TCP/Abridged transport to a production main DC, defaulting to DC 2 at `149.154.167.51:443`; `--dc N` selects DC 1 through 5. Anonymous mode performs only the auth-key handshake. Anonymous and ping modes do not read environment variables or credentials, submit API requests, log in a user, create Bot authorization, or persist a session. Creating an auth key is not equivalent to account authorization.

Both build flags are required for this executable. Offline probe tests also compile its argument/correlation logic, but ordinary tests never make a production connection:

```sh
zig build build-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
zig build run-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
```

To continue on the same connection with a bounded encrypted ping/pong exchange:

```sh
zig build run-encrypted-ping-probe -Dwith-mox=true -Dwith-auth-probe=true -- --dc 2 --duration 20
```

The ping probe uses a fresh random session, checks the authenticated reply and both pong correlation IDs, and sends any required service acknowledgments. It does not authenticate an account or call an API method.

Both run steps make a live connection to Telegram production and always execute rather than reusing a cached network result. A shared network deadline defaults to 30 seconds; `--duration N` accepts 1 through 120 seconds. Cleanup has a separate SDK limit of 15 seconds. The ping probe retries only a correlated salt rejection and stops on a message-time rejection or a failed send. Trust is limited to the pinned official main-DC RSA key. Success is reported only after the key is cleared and all loop operations, resources and queued completions have drained.

### Bot authorization and self-query probe (opt-in)

The bot probe performs `auth.importBotAuthorization` followed by `users.getUsers([inputUserSelf])` on a production main DC. It defaults to DC 2; `--dc N` selects DC 1 through 5 and takes precedence over the legacy `ZMTPROTO_DC` environment setting. A 303 authorization error reports a validated numeric migration target; rerun with that DC selected. Both requests use `invokeWithoutUpdates`; the first also initializes the connection with the pinned API layer. It verifies that both replies identify the same bot. It sends no messages and persists no key or session.

Configure `ZMTPROTO_API_ID`, `ZMTPROTO_API_HASH`, and `ZMTPROTO_BOT_TOKEN` in the local process environment. Credentials are validated before opening a connection. Keep these values out of source files and command arguments. Then run:

```sh
zig build run-bot-self-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=safe
```

The bot probe shares the configurable overall network deadline, with the SDK retaining its 15-second deadline and at most 16 incoming packets per authorization/query request, a 4096-byte frame limit, and 16384 bytes of expansion storage. Gzip expansion verifies checksums, limits the total expanded bytes per packet, and allows at most two nested wrappers. It stops on salt/time rejection, DC migration, other RPC errors, unsupported service messages, or a failed send. It does not reconnect or resend. Diagnostics print error names, phase, and numeric RPC error codes only; reply bodies and credentials are not logged. Probe-owned plaintext, copied credentials, and key storage are erased during cleanup. Environment credentials remain controlled by the parent process; close or clear that environment after use.

### Production media upload probe (opt-in)

An explicitly built and invoked probe uploads one deterministic document to the bot's own DC and sends it to `ZMTPROTO_ALLOWED_USER_ID`. It authorizes a fresh bot session, resolves the peer's access hash through `users.getUsers`, validates each part's size before `upload.saveFilePart`, then submits `messages.sendMedia`. Each frame uses a 272 KiB buffer so a 256 KiB part plus its TL overhead fits; custom `ClientWithLimits` instances must likewise allow part bytes plus wire overhead.

```sh
zig build run-media-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=safe
```

The target must be a real Telegram user who has already contacted the bot; an unauthorized or unknown ID cannot receive the document. The server's `rpc_result` is the success signal. Supported photo, document and webpage-preview replies expose the sent message ID. The probe reports any remaining response-decoding boundary separately from server acceptance. Re-running `importBotAuthorization` repeatedly triggers Telegram's `HTTP 420 FLOOD_WAIT_*`; wait for the server-supplied cooldown between runs.

### Live channel difference probe (opt-in)

The channel probe restores a saved bot authorization from `ZMTPROTO_STATE_DIR` (it never re-imports the bot token, so repeated runs do not trigger a flood wait), subscribes to updates, and reports channel IDs, access hashes and pts it observes. `ZMTPROTO_PROBE_CHANNEL="channel_id:access_hash"` seeds a channel reference so `updates.getChannelDifference` runs without waiting for a live push. It requests the difference in three rounds: full history from pts 1, an up-to-date check from the cursor, then a deliberately stale cursor that exercises gap recovery. The probe never mutates channel state and exits after `ZMTPROTO_PROBE_SECONDS` (default 30, maximum 300).

```sh
zig build run-channel-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=safe
```

Decode failures print the raw constructor, a byte offset inside the response body and a hex dump of that body, so an unsupported nested constructor can be matched against the pinned schema instead of guessed at. Unsupported constructors still fail closed: the probe reports the boundary rather than skipping bytes.

## Testing

Run the dependency-free protocol tests with:

```sh
zig build test
```

Run the optional `mox_io` TCP loopback integration test with:

```sh
zig build test -Dwith-mox=true
```

Targeted runtime and CLI checks are also available:

```sh
zig build test-runtime test-bot-runtime test-bot-options test-file-transfer -Dwith-mox=true -Doptimize=safe -j1
```

Check deterministic API generation with:

```sh
zig build check-generated test-codegen
```

Compare the pinned `schema/*.tl` declarations against rolling upstream sources (downloads into ignored `out/upstream/` are prepared by you or by CI):

```sh
zig build test-upstream-check
zig build check-upstream -- out/upstream/tgscheme.tl out/upstream/tdlib-master.tl out/upstream/tdesktop-dev.tl out/upstream/tdlib-version.h
```

The comparison fails only when every candidate agrees that a pinned declaration changed or disappeared; layer skew and single-source absences are reported without failing.

Compilation and offline tests use no credentials and make no production connection:

```sh
zig build build-auth-key-probe build-media-probe build-channel-probe test-auth-probe-offline -Dwith-mox=true -Dwith-auth-probe=true
```

Use `-Doptimize=safe` to run these checks with safety-checked optimization. Production probes are opt-in and are not run by the test steps.

### Offline process lifecycle checks

Run `zig build test-process-lifecycle -Dwith-mox=true`. The check is a small Zig driver built from `examples/bot_echo/process_lifecycle.zig`; it needs no Python or other scripting interpreter. It uses only owned child processes, a local loopback server and synthetic encrypted checkpoints in unique ignored `out/process-tests/` directories. Each stage has a bounded wait and the fixture also limits its runtime. Failure cleanup kills and reaps owned children before deleting their temporary data. `build-process-lifecycle` compiles the runner and fixture without executing them, including for a foreign target.

The fixture replaces the network session through the internal `runWithSession` seam. It shares production checkpoint loading, commits, stop polling, preservation, client cancellation/draining and state-lock release. It checks a stop-file during a pending receive, socket EOF, zero remaining loop resources/operations, and checkpoint-restoring restarts with fresh session IDs. POSIX runs send SIGTERM to an owned child. Windows fixtures allocate an isolated console, confirm that they are its only process, and generate real CTRL_BREAK and CTRL_C events there. They never address the parent console or accept an arbitrary target PID. Signal success requires the native handler flag, zero exit, socket EOF and zero residual I/O, with no stop-file. A separate forced-cleanup case verifies bounded child kill/reap and final lock release.

The real CLI separately checks `StateInUse` while the fixture holds the lock and clean startup with an already-present stop-file after shutdown. Both CLI checks use an already-present stop-file so that a lock regression also stops before connecting. Those startup checks do not establish a connected session. The fixture does not perform a Telegram handshake, Bot identity verification, update difference recovery or delivery; its session and cursor changes are synthetic. These checks establish process lifecycle recovery, not live protocol recovery.

### Continuous integration

The [Offline checks workflow](.github/workflows/offline.yml) runs core tests and generated-code checks on native Linux, Windows, and macOS runners in debug and safe with Zig 0.17.1. It also checks owned Zig source formatting. The separate safe Mox matrix runs the native loopback tests, the socket-free probes, the example builds and the offline process lifecycle checks with `-Dwith-mox=true -Doptimize=safe`. Run the formatting check locally with:

```sh
zig fmt --check build.zig build.zig.zon src tests tools examples
```

Pushes, pull requests and manual **Run workflow** dispatches run the three-platform matrices. Mox checks include file/router/PFS tests, Bot baseline/option/transfer tests, socket-free probe tests, example builds and offline process lifecycle recovery. These checks use no credentials and make no Telegram connection. Runner setup downloads the toolchain; Mox builds use vendored sources. The workflow does not enforce network isolation. Zig build caches are not restored or saved by the workflow.

The [Upstream schema check workflow](.github/workflows/upstream-schema.yml) runs when `schema/**`, the comparison tool, or the workflow itself changes, on a daily schedule, and on manual dispatch. It downloads the three rolling TL candidates (TGScheme, tdlib master with its `Version.h` layer fallback, tdesktop dev) into ignored `out/upstream/`, runs the comparison regressions, and fails only when every candidate agrees that a pinned declaration changed or disappeared.

## License

[MIT](LICENSE)
