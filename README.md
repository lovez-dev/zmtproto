# zmtproto

## Overview

A native Zig SDK for Telegram bots and user accounts. Use `zmtproto_mox` for login,
messages, media transfers and update recovery. Use the allocation-free `zmtproto`
core separately for TL codecs, MTProto 2.0 and transport framing.

See the [API index](API.md) for account permissions and event filters.
Read the [changelog](CHANGELOG.md) before upgrading an existing client.

The crypto module includes SHA-1/SHA-256, AES-256-IGE, RSA_PAD and public-key fingerprints, `pq` factorization bounded to unsigned 64-bit inputs, checked DH using Telegram's published prime, and handshake/MTProto 2.0 key derivation. Fixed vectors cover the cryptographic operations independently of the socket backend.

The client handshake negotiates a permanent authorization key, and the message codec handles authenticated MTProto 2.0 encrypted envelopes. The bounded client session tracks replay, sequence numbers, and service acknowledgments. The opt-in probe exercises anonymous auth-key negotiation and encrypted ping/pong against a production DC.

## Installation

Use Zig 0.17.1. The default core tests need no external dependency or network. Enabling `-Dwith-mox=true` uses the vendored `mox_io` package under `vendor/mox`, including its Zig 0.17.1 compatibility changes and original MIT license.

Run the [standalone consumer](examples/consumer/consumer.zig) from the repository root.
It formats a message, creates and destroys an idle runtime, routes a synthetic
Bot command and retains a photo reference after the receive buffer is reused.
It also copies deletion IDs and distinguishes a sender from the members they add.
It needs no Telegram credentials or network access.
The [core-only consumer](examples/consumer/core.zig) uses the default SDK options to
encode a history request and decode a cached result without Mox.

```sh
zig build --build-file examples/consumer/build.zig test -Doptimize=safe
zig build --build-file examples/consumer/build.zig test -Dcore-only=true -Doptimize=safe
```

To use the SDK in an existing Zig project, choose a reviewed commit, replace
`<commit>` with its full hash and save the dependency from your project root.

```sh
zig fetch --save=zmtproto 'https://github.com/lovez-dev/zmtproto/archive/<commit>.tar.gz'
```

Commit the resulting `build.zig.zon` with its package hash. Follow the
[consumer build file](examples/consumer/build.zig) to import both modules with
`.@"with-mox" = true`. For a core-only application omit that option and import
only `zmtproto`.

### Start a client

Given a Zig allocator and `std.Io`, create one runtime per account. Creation
allocates the session at a stable address and initializes a dedicated event loop.
The first connection is explicit.

```zig
const sdk = @import("zmtproto_mox");
const runtime = try sdk.Runtime.create(allocator, io, .{});
defer runtime.destroy() catch @panic("runtime cleanup failed");
const session = &runtime.session;
try session.connectBot(dc, credentials, session.now() + 30 * std.time.ns_per_s);
```

Keep the runtime on its creating thread. Keep its allocator, I/O, callback
contexts and any stop flag alive until destruction succeeds. `session.close()`
disconnects while keeping the runtime reusable. `runtime.destroy()` closes it
and releases storage. Neither logs the account out. On a cleanup error keep the
runtime alive and retry destruction on its owner thread after callbacks return.
See [user follow](examples/user_follow.zig) for restoring a user account.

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

The persistent private-text Bot example is covered in [Bot example](#bot-example), including credentials, build and run commands, bounded runs, shutdown and delivery limits. `--echo` replies only to the single user named by `ZMTPROTO_ALLOWED_USER_ID`; `--echo-first` is a bounded one-shot mode that learns one private sender in memory and does not persist that user ID.

Supply credentials through the process environment and point `--state-dir` at a
private directory outside the checkout. The example restores authorization,
reconnects and recovers supported private text updates. It records uncertain
send outcomes without resubmitting them automatically.

## API

The [Session API index](API.md) groups client methods by task and lists which
account types can use them. Runtime codecs use caller-provided storage. The socket
backend is optional.

### API codecs

`schema/api.tl` and `schema/pfs.tl` generate the layer-238 type and method catalog in `api.full`, with constructor IDs in `api.constructor_ids`. Method types expose their response type as `Result`. The bounded message, synchronization, file-transfer and DC helpers use these codecs while retaining their application-specific validation. Regeneration and its checks run offline:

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

The SDK uses `api.messages.response_limits` for message strings in live updates,
history, send results and account or channel differences. Each string can occupy
up to 16 KiB, enough for 4,096 four-byte UTF-8 characters. Pass these limits when
decoding the same data manually. The default low-level `api.ResponseLimits{}`
allows 4 KiB per string. Both settings keep the same blob, vector and depth limits.

`api.updates.Updates.decode` supports all seven Updates envelopes and validates every nested update, user and chat before returning borrowed views. Common updates retain their existing named variants; all other known layer-238 updates are available as validated `Update.other` views. `try update.cursor()` separates global pts, independent qts and per-channel pts. Unknown constructors and flags still fail atomically.

`Message.media` accepts every pinned `MessageMedia` constructor, including photo, document, webpage, location, contact, poll, dice, game, invoice and story payloads. Absent media and `messageMediaEmpty` remain `.text`. Captions, rich reply/quote data, attached markup/reactions and the remaining pinned message metadata are validated borrowed values subject to configured limits. Call `.value()` before reusing the receive buffer.

Selected standalone updates include `message_poll`, `message_poll_vote`, `message_reactions`, `bot_message_reaction` and `bot_message_reactions`. Their payloads retain the pinned layer-238 fields and borrowed nested views. The Bot ignores their business effects; vote and bot-reaction events still advance the independent `qts` sequence, with duplicate and gap checks.

`Message.service` accepts all pinned service actions and reactions. Existing TTL/channel-create variants remain available; other actions retain generated typed views. The echo application creates no replies for service or media messages, while their update cursors still participate in recovery.

Chat decoding covers all pinned ordinary-group, channel, forbidden and community forms. Rich messages and known update families use the generated schema rather than an unchecked byte skip. Supporting an update at the protocol layer does not automatically execute its business action; the application chooses its handlers.

`api.channel_sync` adds channel/group support. `GetChannelDifference` encodes `updates.getChannelDifference`; range filters use boxed `MessageRange` elements from `Ranges.fromSlice` and validate newest-first ordering. `Difference.decode` handles empty, complete and too-long responses, and `Dialog` retains the counters from a `channelDifferenceTooLong` header while generated codecs validate its nested settings and drafts. Channel `pts` is a per-channel cursor independent of global `pts`/`seq`: `checkPts`/`advancePts` validate a candidate, and a gap stops the page instead of publishing partial effects. Message, update, chat and user views retain the bounded text/media/service adapter semantics.

`api.upload` enforces 512 KiB part limits, aligned non-final parts, bounded part counts and aligned download windows. The optional `zmtproto_mox.files` runtime adds real streaming file I/O, multipart scheduling, locked resumable checkpoints, progress/cancellation, atomic downloads, photo/document/thumbnail upload, album sends and verified CDN transfer. Send journals distinguish prepared, in-flight and confirmed operations; ambiguous sends are never automatically repeated. See the file-transfer entrypoint below.

`api.dc_migration` classifies login, file and account migration separately. `zmtproto_mox.Router` manages a bounded live connection pool, authorization export/import, endpoint-role selection and config/CDN-key refresh. CDN connections never receive account authorization; CDN hashes are requested through the trusted origin DC. Only explicitly rejected safe requests may follow bounded redirects; transport ambiguity never causes an automatic mutation resend.

`auth.pfs` implements the independently tested MTProto v1 temporary-key binding format. `Handshake.startTemporary` performs temporary-key DH, and `zmtproto_mox.key_rotation.Manager(Client)` binds it to a retained permanent authorization, rotates before monotonic expiry and restores safely after failure. Binding uses the exact allocated RPC message ID. Permanent authorization is the only key written to the Bot checkpoint; active temporary keys are erased on close.

The optional `Client.call(query, output, deadline)` copies its correlated result into caller-owned output. Install `on_notification` with `notification_context` when synchronous calls can receive application updates: it runs before ACK, must copy borrowed data, and must not reenter receive. A handler failure leaves that batch unacknowledged. The sticky `notifications_pending` flag requests a subsequent global resync, but ephemeral callback/inline queries must be captured by the handler because difference cannot reconstruct them. The Bot installs a durable transient-query handler, including across PFS reinitialization.

`api.update_sync.GetDifference` encodes a bounded `updates.getDifference`
request from a saved `api.messages.State`. `Difference.decode` supports empty,
complete, sliced and too-long results. Message, user, chat and update vectors
share the same response limits. Nonempty encrypted-message vectors fail explicitly.

Use `beginEnvelope`, `advancePts`, `advanceQts`, `advanceUpdate` and
`finishEnvelope` on a candidate state. Commit it only after all envelope
effects succeed. A gap in `pts`, `qts` or `seq` requires synchronization.
Repeated positive-count `pts` events are duplicates. Several zero-count
snapshots can share the current `pts`. The independent account counter
`qts` advances once for each new update carrying it, including poll votes,
Bot reactions, member changes and individual join requests. Recovery takes
`qts` from the authoritative difference state. The Bot example preserves
`seq` through slices and stops by default on `differenceTooLong`.

`api.connection.Init.encode(writer, query)` wraps an API request in
`invokeWithLayer(initConnection(query))` using the pinned layer. Supply the
API ID, device model and system version. Set `.app_version` to identify your
application release. If omitted, it defaults to the SDK package version,
available as `@import("zmtproto").version`. The locale defaults to English.
Proxy and JSON initialization parameters are omitted. Encode the request
before allocating its content-related message header. Discard the output
after an encoding error.

### Sessions and RPC

`mtproto.client_session.State(replay_capacity, sent_capacity, ack_capacity)` keeps bounded message-ID, sent-request, and acknowledgment state without owning an auth key or socket. Initialize it with the negotiated salt, a fresh random nonzero session ID, server time, and local time. Allocate outbound headers with `allocateSend`; after authenticated decryption, call `receiveAuthenticated`. Consume the borrowed events before reusing decryption storage. Send queued `ackIds` with `service.encodeAck`, and call `commitAcks` only after a successful send. Salt and time repair events identify the rejected send so the caller can decide how to recover. If the corrected clock cannot produce a valid increasing message ID, `allocateSend` returns `ClockResetRequired` and the caller must establish a fresh session before retrying. Unsupported service constructors and nested containers fail explicitly.

`mtproto.rpc_session.State(replay_capacity, sent_capacity, ack_capacity, request_capacity)` combines session validation with bounded RPC correlation. Use `allocateRequest(local_now, monotonic_now, deadline)` for a content-related request header. Receive authenticated packets with `receiveAuthenticated(view, local_now, monotonic_now, scratch, events)`: service events carry `response=null`, matched replies carry `.completed`, and unknown, duplicate or retired replies carry `.unmatched`. Successful results are opaque borrowed TL objects; `rpc_error` exposes its signed code and a bounded borrowed message. Consume them before reusing plaintext storage. Session replay/ACK state and request completion commit together only after the entire packet succeeds.

RPC deadlines are absolute caller-supplied monotonic ticks, with expiration at `now >= deadline`. `nextDeadline` supplies the next timer deadline; call `expire(now, ids)` to retrieve expired request IDs. A reply at or after its deadline is unmatched and leaves its timeout pending until `expire` reports it. `cancel(id, now)` stops a local wait. Neither cancellation nor expiration stops an in-flight send or remote execution, and neither resends a request. A late RPC result still requires its normal session ACK. Send completion, cancellation, socket closure and buffer lifetimes remain the caller's responsibility. Reserve send capacity before allocating a header where possible; if its send cannot be submitted, abandon the session rather than leaving a gap in the content sequence. The separate `mtproto.rpc.Tracker(capacity)` is available for callers that already manage their own session state. All request IDs must increase for one tracker lifetime; initialize a new tracker for a fresh session. The RPC layer exposes successful results as bytes for application decoding.

Use `receiveAuthenticatedWithStorage(view, local_now, monotonic_now, expansion, scratch, events)` for compressed packets or RPC results. `expansion` is caller-provided storage, disjoint from plaintext, state and event arrays. The client-session equivalent is `receiveAuthenticatedWithStorage(view, local_now, expansion, events)`. Configure `session.incoming_options` for response limits, total expansion bytes, and gzip depth (two by default). Gzip checksums, trailers, depth, and the shared expansion budget are validated before accepting the packet; additional gzip members and trailing bytes fail. Expansion includes intermediate nested objects. The decompressor keeps its history in the caller's bounded expansion buffer, with fixed-size decoder state and no heap allocation. Returned values can retain plaintext or expansion storage; consume them before reusing either. The original receive methods use no expansion storage and therefore reject gzip packets.

API notifications appear as `event.message.message.updates` on the RPC session (or `event.message.updates` on the client session) with `response=null`. Their message-ID parity, content sequence, replay and ACK rules are checked alongside service messages and RPC results, including mixed containers. A malformed member or insufficient capacity rejects the entire packet without committing either session or RPC state. The caller must ignore output arrays on error. A connection intended for notifications must subscribe through normal API requests; the identity-only probe deliberately uses `invokeWithoutUpdates`.

### Existing user accounts

`auth.user.Login` runs on a serialized `zmtproto_mox.Client` with a permanent main-DC key. Use a new login per connection, an exclusive scratch buffer (for example 32 KiB), and absolute deadlines from the client clock. Scratch must not overlap the input or client buffers. The following steps assume an initialized client and caller-supplied UI functions that return mutable, caller-owned input buffers:

```zig
var login: zmtproto.auth.user.Login = .{};
defer login.clear();
var scratch: [32 * 1024]u8 = undefined;
defer client.close() catch @panic("client cleanup failed");
try client.open(dc);
try login.sendCode(client, .{
    .init = metadata,
    .api_hash = api_hash,
    .phone = international_number,
}, &scratch, deadlineFromNow(client));
if (login.state == .code) {
    const code = try readCode(login.state.code);
    defer std.crypto.secureZero(u8, code);
    try login.signIn(client, code, &scratch, deadlineFromNow(client));
}
if (login.state == .password) {
    const password = try readPassword();
    defer std.crypto.secureZero(u8, password);
    try login.checkPassword(client, password, &scratch, deadlineFromNow(client));
}
if (login.state != .authorized) return error.LoginIncomplete;
var saved = try login.snapshot(client);
defer saved.clear();
try zmtproto.auth.user_store.save(io, private_dir, &storage_key, &saved);
```

The owner must close the client on every exit, including failed opens, before freeing it or shutting down its loop. Do not log login inputs or pass them on the command line. `metadata` is `api.connection.Init`; the phone number uses `+` and international digits. App, SMS, voice, SMS word and SMS phrase codes are supported. Email setup, payment, signup and other delivery methods stop explicitly. A password prompt uses a fresh Telegram SRP challenge; it never sends the password. SRP derivation is synchronous and its CPU work is not interruptible.

Only retry manually while the corresponding `.code` or `.password` state remains active. Three server rejections close that step. Respect `client.retry_after_seconds`; only a `.login` redirect in `client.migration` warrants restarting on the indicated DC. Never automatically replay an uncertain request.

Keep a dedicated random 32-byte `storage_key` outside the private, single-writer directory. The encrypted `user-authorization.bin` contains the application and user IDs and permanent authorization, not the phone, code, password or live session. Authentication cannot detect rollback. On a new initialized **unopened** client, call `auth.user_store.load(io, private_dir, &storage_key, metadata.api_id, expected_user_id)`, then `login.restore(client, metadata, &saved, &scratch, until)`. This opens a fresh session and verifies the expected non-Bot self user before publishing the account. Clear each snapshot after use. After a confirmed `login.logOut(client, &scratch, until)`, call `auth.user_store.remove(io, private_dir)` and close the client. Deleting the file alone does not revoke authorization.

### Authentication and encryption

`auth.tl.encode` and `auth.tl.decode` handle the auth-key exchange objects, including `req_pq_multi`, `resPQ`, the RSA/DH requests and inner data, and the three DH results. Integer fields use TL little-endian order; `pq`, `p`, `q`, DH public values, and primes are unsigned big-endian byte strings. Decoded byte strings borrow the input; `resPQ` fingerprints use a caller-supplied `[]u64`. Parsing supports explicit byte and vector limits. Use `decodePrefix` only when parsing inner data followed by separately checked random padding.

Use `auth.handshake.Handshake.start(io, dc)` to create the first TL request. Pass each server envelope's TL body and the DC's trusted RSA public keys to `receive(io, body, trusted_keys)`. Wrap each `.send` packet in a plain envelope for transport. The `.authorized` result holds the key bytes, key ID, initial server salt, DC, and server timestamp. The handshake obtains entropy through the caller-provided `std.Io.randomSecure` interface. Serialize calls and clear the handshake on timeout, disconnect, or cancellation. Call `AuthKey.clear()` when finished with the key, and erase any copies separately.

`mtproto.encrypted.encode` builds direction-specific messages; provide random bytes from a secure source for the protocol padding. `decode` takes only the encrypted payload, after the transport selector and frame header are removed. It authenticates before returning a body slice borrowed from caller output storage, which must remain alive while the body is used. Supply the direction and expected salt/session where available, and follow successful decoding with the session's message-ID, replay, and sequence tracking. The encrypted MTProto packet itself begins with `auth_key_id` and `msg_key`; the selected transport adds its own one-time connection selector and per-packet frame. The thin `mox` TCP adapter supports Intermediate or Abridged framing; the higher-level live driver currently uses Abridged.

`crypto.ige` supports disjoint buffers or exact in-place use. The caller handles padding and authentication. `crypto.kdf` distinguishes client-to-server and server-to-client derivation. Include the internal header and padding in the message-key input, and call `KeyIv.clear()` after use.

`crypto.rsa.encryptAttempt` performs one RSA_PAD attempt with caller-supplied randomness. Supply fresh CSPRNG padding and a fresh 32-byte temporary key; retry `RetryWithNewKey` with another key. A `PublicKey` value does not establish trust: obtain public keys from an authenticated source before matching server fingerprints. `crypto.dh.Parameters` accepts only Telegram's published safe prime, checks the generator and strict public-value range, and rejects unknown primes. DH exponents must be fresh CSPRNG-generated 256-byte values and erased by the caller after use. Cryptographic arithmetic uses Zig's `std.crypto.ff`; the library makes no end-to-end side-channel guarantee. See the official [auth-key protocol](https://core.telegram.org/mtproto/auth_key), [MTProto 2.0 description](https://core.telegram.org/mtproto/description), and [security guidelines](https://core.telegram.org/mtproto/security_guidelines).

### Transports

#### Routing events

Use `sdk.dispatch.Dispatcher.init(&routes)` and pass `.handlers = dispatcher.handlers()`
to `Runtime.create` for ordered delivery. The [consumer example](examples/consumer/consumer.zig)
routes incoming private `/start` commands and retains a photo for later download.
The [event index](API.md#event-handlers) lists each handler, its middleware tag
and the filters it supports.
Set only the filters an event can supply. A missing field fails the match.

- Filters combine peer, sender, direction, edit status and command. A bare command
  such as `start` matches the first token `/start`. Set `bot_username` to accept
  `/start@ExampleBot` as well. Only the username comparison ignores ASCII case.
- Each matching route runs up to 16 middleware functions in order. Return `.next`
  to continue, `.skip` for the next route or `.stop` to finish the current event.
  A route with `.stop = true` stops after its handler succeeds.
- A middleware or handler error stops delivery. During `follow`, the failed page
  stays unacknowledged and its cursor stays uncommitted. Make side effects
  idempotent because earlier handlers may run again after recovery.
- Keep the dispatcher at a stable address and its route definitions immutable.
  Copy borrowed data needed beyond a callback. Issue RPCs after the callback
  returns. Nested dispatch fails with `ReentrantDispatch`.

#### Account session and text events

Use `zmtproto_mox.Session` for a serialized Bot or existing-user connection. It owns a `Client` and its login state, not the dedicated Mox loop or business cursors. Allocate the session in final storage; do not copy it or issue raw operations on its driver. For smaller frame limits use `SessionWithClient(ClientWithLimits(Loop, frame_bytes, expansion_bytes))`.

This example assumes an initialized loop, a caller-owned stop flag, Bot credentials, a destination `api.messages.InputPeer` and application callbacks. All deadlines are absolute monotonic nanoseconds.

```zig
const session = try allocator.create(zmtproto_mox.Session);
defer allocator.destroy(session);
try session.init(io, loop, &stop, .{
    .context = context,
    .on_updates = onUpdates,
    .on_text = onText,
});
defer session.close() catch @panic("session cleanup failed");
try session.connectBot(dc, credentials, session.now() + 30 * std.time.ns_per_s);
const account = session.identity().?;
const baseline = try session.startUpdates(session.now() + 15 * std.time.ns_per_s);
try reconcile(account, baseline);
const random_id = try zmtproto_mox.newRandomId(io);
const message_id = try session.sendText(.{
    .peer = destination,
    .message = text,
    .random_id = random_id,
}, session.now() + 15 * std.time.ns_per_s);
try recordConfirmation(random_id, message_id);
_ = try session.poll(session.now() + std.time.ns_per_s);
```

For an existing user, replace `connectBot` with `connectUser(dc, start, until)` and pass the returned `.code` or `.password` challenge to the UI. Submit input through `signIn(code, until)` or `checkPassword(password, until)` until `.authorized`. A failed attempt is retryable only while `session.login.state` still holds that challenge. `identity()` reports a verified `.bot` or `.user`. Clear copies from `botSnapshot()` or `userSnapshot()` after protected storage. `restoreBot` and `restoreUser` verify the expected account on a fresh connection. `close()` disconnects without logging out; a successful close permits reuse. `logOutUser` revokes user authorization; remove the stored snapshot only on confirmed success, then close even on failure.

`startUpdates` obtains a baseline. Drive `poll` and `heartbeat()` from the owner. Each `poll` processes one frame and returns the number of update envelopes, zero for a service frame, or null on idle timeout. An RPC can also deliver events. For each envelope, `on_updates` runs first, then typed callbacks run in wire order. `on_text` covers new and edited text and exposes optional formatting entities. Check `outgoing` before responding. Copy borrowed data before returning and queue follow-up work outside the callback. A callback failure stops the batch before ACK and requires closing the connection. When polling manually, handle deduplication, cursor persistence and gap recovery, including notifications received before identity verification.

`sendText` requires one nonzero random ID per logical send. Persist the intent before sending if restart recovery matters. An uncorrelated result, timeout or callback failure can leave delivery uncertain; the session never retries a send. Use `session.client.retry_after_seconds` and `session.client.migration` for server-directed waits and redirects.

#### Media and deletion events

When upgrading, add `.media` and `.delete` cases to exhaustive switches over
`sdk.dispatch.Event`. Existing handler initializers can omit both callbacks.

`on_media` receives new and edited messages with nonempty media, including
attachments without a downloadable file. The event carries the caption, optional
entities, album `grouped_id`, direction and edit status. A caption beginning with
`/start` goes only to media handlers. Command filters apply to text events.

For ordinary photos and documents, call `const source = try event.source();`
inside the callback. To download later, keep `try source.copy(&slot.storage)`
in the same stable slot as its `[sdk.download.Source.max_copy_bytes]u8` storage.
Reserve a separate slot per pending download. Copy the caption separately if needed.
After the callback returns, pass the copy to `session.downloadMedia` on the owner
thread. The [consumer example](examples/consumer/consumer.zig) shows how to
retain both file references and deletion IDs.

`event.protected` reports message-level restrictions. Both `event.source()` and
`sdk.download.Source.fromUpdate(message)` also reject self-destructing photos and
documents with `ProtectedMedia`. Check chat permissions separately. Skip unsupported,
unavailable or restricted files in the callback if listening should continue.
Copying a reference preserves its bytes but Telegram can still expire it.

`on_delete` receives a batch of message IDs. Iterate `event.ids.iterator()` during
the callback or copy the IDs. Channel and supergroup deletions identify the channel
in `channel_id`. Other deletions omit the dialog, so `channel_id` is null and peer
filters cannot match. Use your own message index if you need that association.

#### Service messages

Use `on_service` for Telegram service messages in live updates and recovery pages.
Switch on `event.action` using the generated `zmt.api.full.MessageAction` tags.
Include an `else` branch to ignore actions your application does not handle.

- For `.messageActionChatAddUser`, iterate `users` to see who was added.
  The sender filter matches the explicit `from_id` only. Telegram can omit it.
  The [consumer example](examples/consumer/consumer.zig) demonstrates this distinction.
- For `.messageActionPinMessage`, check the optional `reply_to` header for a
  message ID. The service message has its own ID.
- For `.messageActionTopicEdit`, preserve the distinction between an absent field
  and an explicit `false`. For `.messageActionSetMessagesTTL`, read the new
  timer from `action`. The event's `ttl_period` applies to the service message itself.

Copy any needed strings, vectors or reply data before returning. Service messages
do not trigger text commands. Add `.service` to exhaustive middleware switches.
These events cover actions represented by messages. A member change can also
arrive as a separate update.

#### Member changes and join requests

Use `on_member` for `updateChatParticipant` and `updateChannelParticipant`.
The sender filter matches `actor_id`. Use `user_id` for the affected member.
Switch on `change.chat` or `change.channel` to inspect the optional previous
and new participant records. Check the actual role or restriction before
assuming that a member joined or left. Telegram controls which updates the
account receives. Older group add, delete and admin updates remain available
through the raw envelope.

Use `on_join_request` for two kinds of notification.

- `.request` carries an individual Bot invite request. The sender filter
  matches the requester. Keep the bio, invite and optional query ID private.
- `.pending` replaces the pending count, including zero. The recent requester
  list can be partial. The snapshot has no sender and can repeat.

Member changes and individual requests share the account `qts` cursor with
votes and Bot reactions, including for watched channels. A channel difference
exposes these items in the raw page only. During `follow`, a newer `qts`
triggers account recovery before typed delivery. On account pages, `follow`
skips committed `qts` values and delivers the first occurrence of each new
value in wire order. Negative counters and values beyond the page's final
`qts` reject the page before callbacks. The raw `on_difference` callback
sees the original valid page, including repeated entries. If a handler fails,
the page can be delivered again, so keep side effects idempotent.

Pending counts and reaction snapshots still reach typed handlers directly
from channel pages. Copy needed fields before returning. For a current list,
user accounts can call `getJoinRequests`.
Call `decideJoinRequest` only after an explicit decision and outside dispatch.
The [consumer example](examples/consumer/consumer.zig) tracks the queue size
without retaining applicant details.

#### Receiving chat actions

Register `on_chat_action` to display typing, recording or upload progress in
private chats, groups and channels. Scope the indicator to `event.peer`,
`event.sender` and the optional thread ID `event.top_msg_id`. The sender can
be a channel. Only peer and sender filters apply.

Switch on `event.action` using the generated `zmt.api.full.SendMessageAction`
tags. Clear the indicator on `.sendMessageCancelAction` and expire stale
indicators locally. Telegram can omit or repeat activity updates. They have
no independent recovery cursor and the SDK does not queue them during Bot
identity verification. Some actions include borrowed draft text or interaction
data. Avoid logging the payload. The [consumer example](examples/consumer/consumer.zig)
stores only the current upload percentage.

#### Proxy connections and IPv6

Call `setNetwork` after initialization and before login or restore. The default is
direct IPv4. This example uses an unauthenticated local SOCKS5 proxy. Use
`.http_connect` for an HTTP CONNECT proxy, or omit `tunnel` for direct connections.

```zig
try session.setNetwork(.{
    .tunnel = .{ .kind = .socks5, .address = .loopback(1080) },
    .prefer_ipv6 = true,
});
```

The proxy address and the destination can use different IP families. Use numeric
addresses. IPv6 preference selects the IPv6 bootstrap address and prefers IPv6
among eligible media and CDN endpoints. A proxy failure never falls back to a
direct connection. Negotiation uses the original connection deadline and stop flag.
Proxy authentication, HTTPS proxies and MTProxy are unsupported.

The settings survive reconnects and `close()` on the same session. To clear them,
call `session.setNetwork(.{})` while idle. Configure each new session separately.
For a raw driver set `client.network` before opening the connection.

#### Following global and channel updates across disconnects

After verifying the account, use `session.follow` instead of driving `startUpdates`, `poll` and heartbeats yourself. It blocks on the owning thread. A finite frame budget is useful for returning to queued application work. For users, pass the same non-secret connection metadata used for login; omit `user_init` for Bots.

```zig
const current = try session.follow(.{
    .dir = private_cursor_dir,
    .user_init = metadata,
    .max_frames = 100,
    .retry = .{ .max_attempts = 4 },
}, session.now() + 60 * std.time.ns_per_s);
try recordProgress(current);
```

- Use one private, single-writer directory per account. With no saved cursor, the first successful `updates.getState` establishes a baseline, **not** a history import. Later calls recover from the last saved global pts/qts/date/seq. A different API ID, account or account kind must not reuse that directory. This is not an authorization file or a defense against malicious edits or rollback.
- `follow()` takes an exclusive lock on `messages-cursor.lock` before reading any
  cursor. It holds the lock across reconnects and releases it on return. A second
  writer gets `CursorInUse` immediately and can retry on the same session after
  the first writer stops. Leave the empty lock file in place. Use a local
  filesystem with file locking. Older clients and direct store writes do not
  acquire this lock automatically. For manual updates, hold the file returned
  by `cursor_store.Store.lockWriter()` from before loading through the final
  global and channel saves, then close the file with the store's I/O instance.
- Transient transport failures, including a disconnect partway through a TCP
  frame, and salt changes share one reconnect budget. The first attempt is
  immediate. Later attempts use capped exponential backoff and jitter. Each
  attempt drains the old connection, restores the in-memory authorization,
  verifies the same identity and requests differences. Cancellation, flood
  waits, migration, failed callbacks and storage errors stop the loop. No
  business RPC is replayed. After a stream error, close the session and retain
  storage until cleanup succeeds.
- By default, `retry.max_attempts` (1–16, default 4) applies to the whole call.
  To allow recovery from isolated outages during a long run, set
  `.retry = .{ .reset_after_ns = 5 * std.time.ns_per_min }`. The minimum is
  one minute. The interval starts after initial catch-up on each connection.
  A failure after that interval gets a fresh budget and immediate first retry.
  Failed identity checks and incomplete initial catch-up never replenish it.
- At the first 30-second heartbeat, the client requests up to three server salt windows with [`get_future_salts`](https://core.telegram.org/mtproto/service_messages#request-for-several-future-salts). Short calls on the same connection share this timer. A refresh is due within five minutes of the last expiry, with at least one minute between requests on that connection. Only one request can be outstanding. Its 15-second timeout also applies during difference recovery.
- The client sends with the newest salt valid at the message timestamp and
  accepts either advertised salt during an overlap. After a consistent refresh
  it may retain one expired window for delayed packets sent within that window
  and at most five minutes old. These packets cannot change the schedule or
  repair the session. A fresh session starts from the last verified salt and
  obtains its own schedule.
- An unexpected salt causes the whole packet to be discarded before delivery, ACK or cursor advancement. A correlated `bad_server_salt` for a service send or current sync read supplies a verified replacement. When the reconnect budget runs out, `follow` returns `InvalidSalt` for a mismatch, `ServerSaltChanged` for this correction or `SaltScheduleExpired` when no scheduled salt covers a send.
- Pass a caller-owned `zmtproto_mox.FollowStats` in `.stats`. Each call resets it
  before connection and option checks. A rejected reentrant call leaves the
  active listener's counters alone. `reconnect_attempts` counts attempts
  across all budgets. `recoveries` counts those that completed verification
  and catch-up. `last_failure` records the latest retryable failure stage,
  even when the budget is exhausted. `timeouts` and `last_timeout` track
  timeout failures separately. These stages describe the operation that
  failed and cannot identify the underlying network cause.
- Set `FollowOptions.progress` to a function taking `(?*anyopaque, FollowStats)`
  and returning `void`. The first argument is `progress_context`. The second
  is a cumulative copy for this call, including current salt activity. It
  works even without a separate `.stats` output. The owner thread calls it
  after initial catch-up, after each successful reconnect and catch-up, and
  after sending a heartbeat. `heartbeats` counts sends. `pongs` counts replies
  received during this call that matched both IDs before the deadline.
  A short call can end with a pending ping whose reply arrives in the next
  call. No extra request is sent to collect these statistics.
  Keep the callback brief and avoid session calls. No progress callbacks
  run while waiting for a connection. Use `.stats` for final failure details.
- Other counters cover heartbeats, salt requests,
  schedules received, rotations, corrections, mismatches and the last mismatched
  frame type. `salt_rotations` counts changes to a later advertised window within
  a connection. Initial schedules, explicit corrections and revisiting a window
  after a clock rollback do not count. Initial login and identity checks retried
  on the same connection are outside these counters.
- On user restore, an authenticated salt correction for the current identity check permits at most two retries of that read within the original deadline. Other server rejections and ambiguous sends are not retried. The listener stops receiving at its deadline but allows up to one extra second for the final ACK.
- `on_updates` sees original live envelopes. `on_difference` sees each borrowed global recovery page before its typed callbacks. Effects must be idempotent because a crash between callback delivery and cursor replacement can redeliver work. Business RPCs outside `follow` are outside its cursor.
- The loop checks account pts and qts independently of the container sequence.
  On `updatePtsChanged`, the loop requests an account difference even when
  all counters are contiguous. This covers short updates, fresh batches and
  batches without sequence numbers.
  A repeated sequence cannot retrigger recovery with a stale marker alone.
  A gap defers ordered events to recovery and suppresses the raw envelope callback.
  In a fresh or unsequenced batch, chat actions, Bot queries and unwatched
  channel messages, edits and deletions still run in wire order before ACK. The account difference
  cannot reliably recover these events. Deduplicate queries by ID and handle
  repeated channel events idempotently. In normal delivery
  typed callbacks skip stale ordered events and the raw callback can receive a
  mixed container with duplicates.
- During recovery, typed callbacks skip committed and repeated positive-count
  `pts` updates in `other_updates`. The account and each watched channel use
  separate counters. Account `qts` values are also independent. Zero-count
  snapshots can share a counter. Raw callbacks still receive the entire
  validated page. Messages in `new_messages` lack individual counters and
  still require idempotent handling.
- An incomplete, regressing, stalled or oversized difference stops recovery rather than resetting to a fresh baseline. The default page budget is 64 per catch-up. Completed pages stay committed. Reconcile `DifferenceTooLong` explicitly; never delete the cursor as an automatic retry.

To follow up to 32 known channels or supergroups, add `.channels = &.{.{ .peer = channel_peer, .initial_pts = dialog_pts }}` to the options above. Each channel requires its own valid access hash and a trusted positive initial pts, not the account pts. The first call pins that baseline in `channel-{id}-cursor.bin`. Later calls always resume from disk. Access hashes are supplied each time, never stored in these files. Keep the watch list unchanged for the call.

On startup, reconnect, global recovery or a newer channel hint, `follow` queries
`updates.getChannelDifference`. For watched channels, text, media, service messages,
edits and deletions come only from channel pages. Reaction snapshots have no
channel pts and can also arrive live
or in global pages. `on_channel_difference(context, channel_id, page)` receives
each borrowed non-empty-form page before typed events. Its checkpoint advances
after all callbacks succeed, before the page ACK. Each channel has its own page
budget. Reconcile `ChannelDifferenceTooLong` explicitly. Unwatched channels retain
live delivery without automatic recovery.

#### Read-only user example

[examples/user_follow.zig](examples/user_follow.zig) restores an existing SDK user
authorization and calls `Session.follow` with a five-minute retry reset interval.
It counts incoming text, media and service messages and their edits. Deletion
batches have no direction, so the example counts all of them once per callback.
It also reports connection statistics and failure stages. It never downloads
attachments or prints message contents or account IDs. With no arguments it stays offline.

```sh
zig build build-user-follow -Dwith-mox=true -Doptimize=safe
./zig-out/bin/user-follow --help
```

On Windows, after `session-probe --live-enroll`, run `./zig-out/bin/user-follow --live-profile --duration 120`. No store key or additional configuration is required. The listener holds the exclusive profile lock and keeps its global cursor in the profile directory. Stop it before using another profile command. A confirmed `session-probe --live-logout` removes the cursor along with the local authorization and key.

For a portable SDK store, set the same `ZMTPROTO_API_ID`, `ZMTPROTO_USER_ID`, `ZMTPROTO_USER_STORE_DIR` and `ZMTPROTO_USER_STORE_KEY` as for `session-probe --live-user`. Set `ZMTPROTO_CURSOR_DIR` to a separate private directory. Both paths must be absolute and already exist (0700 on POSIX, a private ACL on Windows). Stop any other process using this authorization or cursor first.

Run `./zig-out/bin/user-follow --live-user --duration 120` to listen for two minutes after restore. The default is 60 seconds, maximum 86400. Ctrl+C closes the connection without logging out. Only the global cursor is saved; reuse it for catch-up. Counts reflect callbacks, not unique messages. The example does not subscribe to channel recovery or mark messages read.

Append `--progress` to either live mode to print anonymous transport counters
after catch-up and each sent heartbeat. This adds no network requests. The
final summary is printed even when progress output is disabled.

#### Replies, edits, forwarding and deletion

These methods issue one RPC per call. They do not automatically resend after an error. Keep input slices unchanged until the call returns, including during event callbacks. A timeout, callback rejection or missing confirmation can leave the server-side outcome unknown. Reconcile before attempting another write.

```zig
const reply_id = try session.replyText(original_id, .{
    .peer = destination,
    .message = text,
    .random_id = try zmtproto_mox.newRandomId(io),
}, session.now() + timeout_ns);
const edited_id = try session.editMessage(.{
    .peer = destination,
    .id = reply_id,
    .message = replacement,
}, session.now() + timeout_ns);
try recordEdit(edited_id);
```

- `replyText` replies within the destination dialog. `editMessage` replaces nonempty text or a media caption and requires a unique edit update matching the dialog and message ID. Neither method schedules messages or edits inline results.
- `forwardMessages(.{ .from_peer = source, .to_peer = destination, .ids = ids, .random_ids = random_ids }, until)` accepts 1–100 distinct positive message IDs, each paired with a distinct nonzero random ID. `receipt.ids()` borrows the receipt, not the network buffer, and follows input order. Missing or conflicting mappings never return partial success; Telegram may still have forwarded some messages.
- `deleteMessages` requires 1–100 distinct positive IDs and an explicit `.scope`. **Account deletion has no peer filter**: `.{ .account = .{} }` uses account-wide non-channel IDs. It leaves `revoke` off unless explicitly requested. For a channel or supergroup use `.{ .channel = .{ .id = channel_id, .access_hash = hash } }`; this is not a local-only deletion and never falls back to account scope. The result's `pts` and `pts_count` describe the corresponding update stream, not how many messages were deleted. No cursor is committed automatically.

#### Formatted text and inline keyboards

Both account types can send formatted text. This Bot example attaches a button.
Omit `keyboard` for a user account. Set `reply_to_id` for a reply in the same chat.

```zig
const source = "**Order ready** — [Details](https://example.org/orders)";
var rendered: [source.len]u8 = undefined;
var spans: [2]zmtproto.api.full.MessageEntity = undefined;
const text = try zmtproto_mox.formatting.parse(.markdown, source, &rendered, &spans);
const message_id = try session.sendRichText(.{
    .peer = destination,
    .random_id = try zmtproto_mox.newRandomId(io),
    .message = text.message,
    .entities = text.entities,
    .keyboard = &.{&.{
        .{ .text = "View order", .action = .{ .callback = "view" } },
    }},
}, session.now() + timeout_ns);
try recordMessage(message_id);
```

`formatting.parse` supports a strict subset of Markdown and lowercase HTML.
Use bold, italic, strikethrough, inline code and links without nesting.
The parser rejects malformed spans and unsupported HTML tags. Input, output and entity
buffers must be disjoint. The text and decoded links borrow the output buffer, and the
entity list borrows the span buffer. Keep both intact until the call returns.
For direct entities, count offsets and lengths in UTF-16 units. A supplementary character
such as 😀 occupies two units. The SDK checks ranges and accepts up to 100 entities.

Bot keyboards support `.callback` (1–64 opaque bytes), `.url`, `.copy` and
`.switch_inline`. Use at most eight buttons per row and 100 in total.
`editMessage` accepts `entities` and an optional `keyboard`. An explicit empty
`keyboard = &.{}` encodes an empty inline keyboard to remove the buttons.

#### Bot queries and command menus

Register handlers in `Session.init`. A handler can run while another RPC owns the
connection. Copy required fields into an application queue and drain it promptly after
`poll` or the RPC returns. Reentering the same session raises `NotificationReentry`.
For interactive bots use short polling windows so answers reach Telegram in time.

| Handler or method | Contract |
| --- | --- |
| `on_callback` | Receives a normal message target or an inline message ID. Verify the caller, target and untrusted payload before acting. A game can supply a name instead of data. |
| `answerCallback` | Pass the copied `query_id`. Omit message and URL for a silent acknowledgement, or include a message and optional `alert`. |
| `on_inline_query` | Receives the query, sender, offset and optional location and peer type. Enable inline mode for the Bot first. |
| `answerInline` | Send 0–50 text articles with unique IDs and an optional next offset. Results are personal by default. |
| `setBotCommands` | Replace the default-scope menu with 1–100 commands. Supply names without a slash and use an empty language code or two lowercase letters. |
| `getBotCommands` | Pass menu options, output buffer and deadline. The vector and descriptions borrow the output buffer. |
| `resetBotCommands` | Remove the default-scope menu for the selected language. |

The five Bot methods reject user sessions locally. Check the returned booleans, including
`false`. The [encrypted loopback example](src/client/rich_fixture.zig) shows how to
answer both kinds of queries after the handler returns.

#### Polls and scheduled text

```zig
const poll_id = try session.sendPoll(.{
    .peer = destination,
    .random_id = try zmtproto_mox.newRandomId(io),
    .question = "Which day works?",
    .answers = &.{ "Tuesday", "Thursday" },
    .multiple_choice = true,
}, session.now() + timeout_ns);
try recordMessage(poll_id);
```

`sendPoll` returns the **message ID**. Use 2–12 text answers. Nonempty zero-based
`correct_answers` select quiz mode and permit a text `solution`. Polls are anonymous
unless `public_voters` is set. Telegram enforces chat and account permissions.
To close a poll, pass the original server poll, peer and message ID to `closePoll`.
User accounts can call `sendVote` with opaque option bytes from that poll or an empty
list to withdraw. Use `refreshPoll` with the peer, message ID and poll hash to request
updated results. `on_poll` receives result updates and visible votes.

User accounts can call `scheduleText(request, unix_seconds, until)` with a
`rich_text.Send` and no keyboard. The SDK requires at least 15 seconds of lead
time against its server clock estimate. Allow extra time for network delays because
Telegram may immediately deliver near-term schedules. The returned scheduled ID
can change at publication. `getScheduledHistory(peer, output, until)` reads the queue
in server order and borrows output. Pass 1–100 distinct scheduled IDs to
`sendScheduledMessages(peer, ids, until)` for immediate publication or to
`deleteScheduledMessages(peer, ids, until)` for cancellation.

#### Reactions, pins and chat actions

Bots and users can react, pin and send transient chat actions. Use a connected session,
an account-local peer and a positive message ID. Each call issues at most one RPC.
After a timeout or callback failure, reconcile the outcome before repeating a write.

```zig
try session.sendReaction(.{
    .peer = peer,
    .message_id = message_id,
    .reactions = &.{.{ .emoji = "👍" }},
}, until);
try session.pinMessage(.{
    .peer = peer,
    .message_id = message_id,
    .silent = true,
}, until);
```

- `sendReaction` replaces the complete ordinary selection in oldest-to-newest order.
  Use `.{ .custom = document_id }` for a custom emoji or `.reactions = &.{}` to clear.
  The SDK accepts up to 11 unique entries. Chat and account limits may be lower.
  Paid reactions require a separate method.
- `pinMessage` supports `.local_only = true` for a user in a private dialog with another
  user. `unpinMessage(peer, message_id, until)` targets one pin.
- `sendChatAction(.{ .peer = peer, .action = .typing }, until)` returns Telegram's
  boolean result. Use `.cancel` to stop or `.{ .upload_photo = 50 }` for progress in
  percent (0–100). An optional `top_msg_id` selects a thread. Refresh explicitly.

Register `on_reaction(context, event)` in the session handlers to receive borrowed
`zmtproto_mox.events.Reaction` values. For `.snapshot`, inspect
`try event.snapshot.reactions.value()`. Bot events carry either `.actor` with old
and new selections or `.counts` with aggregate totals. Snapshots can repeat.
Apply the latest totals rather than adding them to a running count.

Only user accounts can request fresh snapshots or list visible senders. Telegram
restricts sender visibility in anonymous channels. `refreshReactions` delivers updates
through the handlers and may return fewer snapshots than the 1–100 IDs requested.

```zig
try session.refreshReactions(peer, &.{message_id}, until);
var request: zmtproto_mox.reactions.List = .{
    .peer = peer,
    .message_id = message_id,
    .limit = 50,
};
for (0..10) |_| {
    const page = try session.getMessageReactions(request, output, until);
    var entries = page.reactions.iterator();
    while (try entries.next()) |entry| try consumeReaction(entry);
    request = page.next orelse break;
}
```

Each page accepts a limit of 1–100. Consume its entries, chats and users before
reusing `output`. Pass `page.next` directly to reuse the same buffer. Its opaque
offset borrows the page. Keep an optional emoji filter separate from `output`
and alive for every page. The example caps the scan at ten pages.

#### Profile, username and conversation reads

`session.getMe(output, until)` reads the verified account's profile, including optional names and username. `session.resolveUsername(name, output, until)` accepts a bare username or `@handle` and returns an account-local `api.messages.InputPeer` for `sendText` or history. Both work without `startUpdates`. Only user accounts can call `getDialogs` and `getHistory`; Bot calls fail locally with `UserAccountRequired`.

Each call uses one caller-owned response buffer and an absolute deadline. Profile fields and page vectors borrow the buffer; consume or copy them before overwriting it. The resolved peer and pagination parameters are values. Use a separate buffer if two pages must coexist. An undersized buffer returns `NoSpace` without a retry.

```zig
const peer = try session.resolveUsername(handle, output, session.now() + timeout_ns);
const page = try session.getHistory(
    .{ .peer = peer, .limit = 25 },
    output,
    session.now() + timeout_ns,
);
var messages = page.messages.iterator();
while (try messages.next()) |item| {
    if (item == .message) try consume(item.message.id, item.message.message);
}
if (page.next) |older| {
    const previous = try session.getHistory(older, output, session.now() + timeout_ns);
    try consumePage(previous);
}
```

`getDialogs(.{ .limit = 25 }, output, until)` returns dialogs, top messages and peer tables. On the first page Telegram may include pinned entries in addition to the requested limit. Set `.exclude_pinned = true` for a strict row limit; continuation requests do so automatically. For another page, set `options.offset` to the non-null result of `try page.nextOffset()` and keep the folder selection unchanged. Both list methods accept limits from 1 to 100 and never commit update cursors. History continuation moves toward older messages using an exclusive message ID; it does not reconstruct deleted content.

#### Account settings and devices

These methods require a user session. Bot calls fail locally with
`UserAccountRequired`. Results borrow `output`. Consume or copy fields before
reusing the buffer. Keep device details, authorization hashes and privacy
exceptions out of logs.

- `updateProfile(.{ .about = bio }, output, until)` changes only the supplied
  fields. An empty bio or last name clears it. The first name cannot be blank.
- `checkUsername(name, until)` checks availability. It does not reserve the
  name. Use `updateUsername(name, output, until)` to apply it. An empty string
  removes the basic username.
- `uploadProfilePhotoFile(source, output, until)` uploads a caller-owned JPEG
  and sets the avatar under one deadline. Keep the file open and unchanged.
  The SDK does not transcode images. For an already uploaded `InputFile`, use
  `uploadProfilePhoto`. Use `setProfilePhoto` with a previous `InputPhoto`.
- `getPrivacy(key, output, until)` reads one privacy setting. `setPrivacy(key,
  rules, output, until)` replaces its entire ordered rule list. Put exceptions
  before any final allow-all or deny-all rule.
- `getDevices(output, until)` lists authorizations. To sign out one other
  device, pass its nonzero hash to `revokeDevice(hash, until)` after checking
  that `current` is false. The method returns Telegram's boolean result.

```zig
const key = zmtproto.api.full.InputPrivacyKey{ .inputPrivacyKeyAbout = .{} };
const policy = try session.getPrivacy(key, output, deadline);
var rules = policy.rules.iterator();
while (try rules.next()) |rule| try inspectRule(rule);
```

Treat a timeout or an undersized result buffer after a write as an unknown
outcome. Check the remote state before considering another attempt.

#### Archive, pins and chat folders

These methods and the draft methods below require a user account. Bot calls
fail locally with `UserAccountRequired`. Each call sends at most one RPC.
Check returned Booleans, including `false`, and reconcile uncertain writes
before retrying. Query results and their nested vectors borrow `output`.

- `archiveDialogs(peers, true, until)` moves 1–100 distinct conversations to
  the archive. Pass `false` to move them back. The returned updates go through
  `on_updates`. Use `getDialogs` with `.folder_id = 1` to list archived chats.
- `toggleDialogPin(peer, pinned, until)` pins or unpins a conversation in its
  current list. Use `pinMessage` for a message inside a conversation.
- `getPinnedDialogs(.archive, output, until)` returns the pinned list, messages,
  peer tables and state. Select `.main` for the main list. The returned state
  does not move the local update cursor.
- `reorderPinnedDialogs(.main, peers, until)` accepts 1–100 distinct peers in
  the desired order. It leaves `force` off so omitted pins stay pinned.

Custom chat folders are filters over conversations. Call
`getDialogFilters(output, until)` and iterate `result.filters.iterator()`.
For an ordinary folder, `try zmtproto_mox.filters.customId(item)` extracts the
ID and rejects the default tab and shared chat lists. Check the type before
changing an existing folder. A numeric ID alone cannot identify a shared list.

```zig
// Choose an unused ID from 2 through 255 after listing the account's folders.
const accepted = try session.updateDialogFilter(.{
    .id = unused_id,
    .title = "Groups",
    .groups = true,
    .exclude_archived = true,
}, until);
if (!accepted) return error.FolderNotSaved;
```

`updateDialogFilter` replaces the whole definition, including any omitted
settings. The builder supports a plain title of 1–12 Unicode code points,
chat categories, exclusion flags and disjoint peer lists. Pinned and included
peers share a limit of 200. Up to 200 other peers can be excluded. Telegram
may enforce lower account limits. Use `reorderDialogFilters(ids, until)`
to set the tab order (0 represents All Chats) and `deleteDialogFilter(id, until)`
to remove an ordinary filter.

#### Text drafts

```zig
const saved = try session.saveDraft(.{
    .peer = supergroup,
    .top_msg_id = topic_id,
    .message = "Review tomorrow",
    .no_webpage = true,
}, until);
if (!saved) return error.DraftNotSaved;
try session.getAllDrafts(until);
```

Omit `top_msg_id` for a dialog draft. Set `reply_to_msg_id` independently
to draft a reply. Empty text is rejected. Use `clearDraft(peer, topic_id, until)`
to remove one topic draft or pass `null` for the dialog draft.

Register `on_draft(context, event)` before calling `getAllDrafts`. The method
dispatches the updates envelope first and then each draft in wire order.
The same handler receives pushes and recovered updates. Key snapshots by
`peer`, `top_msg_id` and `saved_peer_id`. A `.draftMessageEmpty` clears that
entry. Copy any needed data before the callback returns. Snapshots may repeat.

#### Read boundaries, unread markers and notifications

These seven methods require a user account. Bot calls fail locally with
`UserAccountRequired`. Fetching history and receiving events leave read status
unchanged. Each explicit call sends at most one RPC and leaves the local
`follow` cursor untouched. Reconcile an uncertain write before repeating it.

- `readHistory(peer, max_id, until)` marks incoming messages through a positive
  ID, inclusive. Inspect `.account` for update metadata in private chats and
  basic groups, or `.channel` for Telegram's Bool in supergroups and channels.
- `readDiscussion(peer, root_id, max_id, until)` marks only one thread. For
  comments, use the linked discussion group and both IDs from that group.
- `markDialogUnread(peer, true, until)` sets a manual reminder. Pass `false` to
  clear it. Changing this flag leaves the message read boundary alone.
- `readMentions(scope, until)` and `readReactions(scope, until)` clear their
  respective unread indicators. A positive result `offset` means work remains.
  To continue, issue a new call for the same scope within a bounded budget.
  Neither method accepts an offset as input.

Use `.{ .peer = peer }` for an entire dialog. Add a positive `top_msg_id` to
select one forum topic in a supergroup or a private chat with a threaded bot.
The following example reads notification settings and marks mentions only
after the application has displayed that topic.

```zig
const target: zmtproto_mox.notifications.Target = .{ .peer = peer, .top_msg_id = topic_id };
const settings = try session.getNotifySettings(target, output, until);
try displayTopic(settings);
const scope: zmtproto_mox.read_state.Scope = .{ .peer = peer, .top_msg_id = topic_id };
const receipt = try session.readMentions(scope, until);
if (receipt.offset > 0) try queueRemainingMentions(scope);
```

Local sound strings returned by `getNotifySettings` borrow `output`.
`updateNotifySettings(target, settings, until)` accepts a
`zmtproto_mox.notifications.Settings` value and returns Telegram's Bool.
Supply the desired overrides together. The SDK omits null fields and sends
explicit `false` and zero values. An empty object sends zero flags. There is
no automatic merge with existing settings. Set `mute_until` to an absolute
Unix timestamp in seconds or zero to unmute. The RPC deadline uses monotonic
nanoseconds.

Register `on_read(context, event)` for `zmtproto_mox.events.Read` updates.
The `.inbox` and `.outbox` directions track incoming and outgoing messages
respectively. Store `max_id` separately per peer, direction and optional
`top_msg_id` or `saved_peer_id`. Boundaries can repeat during recovery.
An absent `still_unread_count` means the server supplied no count.

#### Message lookup, search and replies

These reads work before `startUpdates`. They leave read receipts and update cursors alone.
Each result borrows `output`. Consume the messages and side tables before the next call
that reuses that buffer.

| Session method | Accounts | Scope |
| --- | --- | --- |
| `getMessages` | Bot and user | 1–100 distinct positive IDs in one ID space |
| `searchMessages` | User | One dialog, optionally narrowed by sender, thread, content type or date |
| `getReplies` | User | One thread or a broadcast post's linked discussion |

For private chats and basic groups, use `session.getMessages(.{ .ids = ids }, output, until)`.
The default `.account` scope spans all non-channel dialogs. Use the channel ID and access
hash for a channel or supergroup. Keep the ID slice unchanged and separate from `output`
until the call returns. Match results by ID. Telegram can omit entries, return them in a
different order or supply `messageEmpty` placeholders.

This example reads a channel post and then its comments as a user. Here `channel` is
the `.channel` payload of a resolved `InputPeer`. The thread identifiers are copied
before the call reuses the post buffer.

```zig
const posts = try session.getMessages(.{
    .scope = .{ .channel = .{ .id = channel.id, .access_hash = channel.access_hash } },
    .ids = &.{post_id},
}, output, session.now() + timeout_ns);
var items = posts.messages.iterator();
if (try items.next()) |post| {
    if (post == .message) {
        if (post.message.replies) |info| {
            const replies = try session.getReplies(.{
                .peer = .{ .channel = channel },
                .message_id = post.message.id,
                .discussion_id = info.channel_id,
            }, output, session.now() + timeout_ns);
            try consumePage(replies);
        }
    }
}
```

For a thread in the same dialog, omit `discussion_id`. For broadcast comments, use the
post's `replies.channel_id` so each page is checked against the linked group. The request
continues to target the original post.

Search accepts a UTF-8 `query` of up to 16,384 bytes. Omit the text for a filter-only
search. See [history.Filter](src/client/history.zig) for the available content types.
Optional `from` and `top_msg_id` narrow the sender and thread. The `min_date` and
`max_date` bounds use exclusive Unix timestamps in seconds. Keep the query text alive and separate from
`output` across all pages.

```zig
const matches = try session.searchMessages(.{
    .peer = peer,
    .query = "release",
    .filter = .documents,
    .limit = 25,
}, output, session.now() + timeout_ns);
try consumePage(matches);
if (matches.next) |older| {
    try consumePage(try session.searchMessages(older, output, session.now() + timeout_ns));
}
```

Search and replies use a limit of 1–100 (default 50) and exclusive ID bounds.
Pass `page.next` back to the same method when present, even after a short page.
The continuation keeps the original filters and moves to older IDs.

#### Contacts, membership and permissions

Use account-local peers from `resolveUsername` or the side tables returned by a read. As with history, consume or copy all borrowed results before reusing `output`.

- **User accounts only:** `getContacts`, `searchContacts`, `addContact`, `deleteContacts`, `checkInvite`, `joinChannel` and `joinInvite`. Bot sessions reject these locally with `UserAccountRequired`. Search queries Telegram's directory; it is not a filter on the saved address book.
- **Both account types, subject to server permissions:** `getChatInfo`, `getMembers`, `getMember`, `exportInvite`, `leaveChat`, `editAdmin` and `restrictMember`. For a basic group use `getChatInfo` for visible participants. Member pages and permission changes target channels and supergroups.

For channels and supergroups, pass an explicit user or `.self` to `getMember`. `getMembers` accepts a limit of 1–200 and a `.recent`, `.admins`, `.bots` or `.search` filter. Set `.query` only for `.search` and keep the same filter across pages. For `exportInvite` choose either approval (`.request_needed`) or an optional usage limit (1–99,999), not both.

```zig
const page = try session.getMembers(.{
    .channel = channel,
    .limit = 50,
    .offset = offset,
}, output, deadline);
var members = page.participants.iterator();
while (try members.next()) |entry| try consumeMember(entry);
if (page.next_offset) |next| try saveOffset(next);
```

`checkInvite` inspects a private invite without joining. `joinInvite` accepts a raw hash or an HTTPS `t.me/+…` or `t.me/joinchat/…` link. Only `.joined` confirms membership. `.requested` means approval is pending; `.web_view` returns identifiers but does not launch a web flow. Treat invite links and contact data as private. `exportInvite` creates a new link; do not automatically retry it or other mutations after an ambiguous failure.

Administrative writes replace rights rather than merging them. Inspect current rights before granting or removing them. For restrictions, choose `.clear`, `.mute` or `.ban` explicitly. A temporary `.until` is an absolute Unix timestamp in seconds, not the monotonic nanosecond RPC deadline. Permanent restrictions require `.forever`. `leaveChat` removes only the current account; it does not revoke basic-group history.

#### Forum topics and group administration

User sessions can request one page of 1–100 entries at a time. Each result
borrows the caller's output buffer, including the user and chat tables.

| Method | Pagination and filters |
| --- | --- |
| `getForumTopics` | Supply the peer and optional query, closed state or icon. Keep the filters when advancing `offset_date`, `offset_id` and `offset_topic`. |
| `getJoinRequests` | Pending applicants only. Filter by query or invite link. Continue with the last date and user peer in `offset`. |
| `getAdminLog` | Newest events first. Use the last event ID as the exclusive `max_id` for the next page. |

```zig
const page = try session.getForumTopics(.{
    .peer = forum,
    .closed = false,
    .limit = 25,
}, output, deadline);
var topics = page.topics.iterator();
while (try topics.next()) |topic| {
    if (topic == .forumTopic) try inspectTopic(topic.forumTopic);
}
```

Bots and users with sufficient permissions can manage the group. Keep a
distinct nonzero `random_id` for each `createForumTopic` operation. The method
returns the topic ID from a matching message mapping. Reconcile an unknown
outcome before retrying. `editForumTopic` changes only supplied fields. Only
General (ID 1) can be hidden. `deleteForumTopic` deletes a non-General topic
and its history and returns the server's remaining offset without repeating
the deletion.

`decideJoinRequest` takes one group peer, an applicant peer and an explicit
`approved` boolean. `setDefaultPermissions` replaces **all** default member
restrictions. Each true field in `banned` blocks an action. Passing an empty
`banned` set clears all default restrictions.

#### Session media transfers

On an authorized Bot or user session, use one private, readable state directory per **logical** send or download. The caller opens each source with a shared lock, keeps it unchanged through the call, and closes the file and directories. Open directories with `.iterate = true`. The session pools auxiliary DC connections on demand and closes them before releasing its main connection. The session stop flag and the absolute deadline apply across the transfer.

```zig
const photo = try zmtproto_mox.files.openSource(io, source_dir, "picture.jpg");
defer photo.close(io);
const sent_id = try session.sendPhoto(.{
    .peer = destination,
    .state_dir = photo_state,
}, .{
    .file = photo,
    .name = "picture.jpg",
    .caption = "Field notes",
    .kind = .{ .photo = .{} },
}, session.now() + timeout_ns);
try recordMessage(sent_id);
```

Use `sendDocument` with `.kind = .{ .document = .{ .mime_type = "application/pdf" } }`. For an album, pass 2–10 `zmtproto_mox.media.Item` values to `session.sendAlbum(options, items, until)`. Each item uses a separate upload checkpoint. The returned receipt owns the confirmed message IDs in input order. Telegram still enforces file formats, grouping rules and account permissions.

`sendVoice` takes a prepared Ogg Opus file with `.kind = .{ .voice = .{ .duration = 7 } }`.
Duration is in whole seconds. An optional `waveform` holds up to 63 bytes of packed
five-bit samples. Voice notes must be sent individually. For MP4 use `sendVideo` with
`.kind = .{ .video = .{ .duration = 2.75, .width = 640, .height = 360 } }`.
Video supports albums and optional `supports_streaming`, `no_sound` and `spoiler` flags.
Prepare the file and metadata yourself. The SDK does no transcoding or stream inspection.

Resume with the original directory, sources, captions, playback metadata and destination.
Changing voice or video metadata can cause `ResumeMismatch`. Completed journal entries
return their saved result without sending or dispatching events again. Reconcile uncertain
sends externally before starting a new operation. Keep transfer state private because
it can contain message data.

For an ordinary downloadable history message, keep the history buffer intact and choose your own local basename. Use a separate destination directory; never derive a path from untrusted metadata.

```zig
const source = try zmtproto_mox.download.Source.fromMessage(item);
const completed = try session.downloadMedia(.{
    .source = source,
    .state_dir = download_state,
    .dir = destination_dir,
    .name = "attachment.bin",
}, session.now() + timeout_ns);
try recordDigest(completed.digest);
```

Supply `.expected_sha256` when an independent digest is known. Retain partial files and checkpoints together for verified resume. Existing unrelated targets are never overwritten. Respect chat restrictions; `fromMessage` checks message-level protection and expiration flags, not permissions on the enclosing chat.

#### Live mox client

The optional `zmtproto_mox` module exports `Client` and `ClientWithLimits(Loop, frame_bytes, expansion_bytes)`. `Client` uses `mox_io.DefaultLoop`, 1 MiB + 16 KiB limits for both frames and expansion. The caller allocates the client, initializes it in its final location with `init(io, loop, stop_flag)`, serializes calls, and keeps its address and loop valid until `close()` succeeds. The client contains large buffers; allocating this object with an explicit allocator avoids a large application stack frame. It does not allocate on its own.

The client has three frame-sized areas (receive, plaintext and transmit) and one expansion area. It stages the request body, encrypts it and adds the transport header in the same transmit area. ACKs therefore do not overwrite borrowed receive data. `pollUpdatesUntil(wake_at, until)` lets a scheduled heartbeat wake an idle receiver without shortening the ACK deadline for a frame already in progress. Neither the application deadline nor the key lifetime is extended.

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
| `ZMTPROTO_ALLOWED_USER_ID` | Positive numeric user ID allowed to receive echoes; required by `--echo`, not read for `--echo-first` |
| `ZMTPROTO_STATE_DIR` | Explicit directory for the encrypted authorization, cursor and reply checkpoint; may also be passed with `--state-dir` |

Export credentials privately in the process environment before starting the example.
Keep them out of source files, command arguments and shell history. The example
does not load an env file. Logs include connection state, numeric error codes
and confirmation counts.

Use a private directory outside the checkout. Each checkpoint binds the Bot,
echo mode and allowed user. Changing these settings on an existing directory
can return `CheckpointConfigMismatch`. Keep the original checkpoint for
reconciliation. These POSIX examples use separate directories for each mode.

```sh
umask 077
state="$HOME/.local/state/zmtproto"
mkdir -p "$state"
```

Build without connecting:

```sh
zig build build-bot-echo -Dwith-mox=true -Doptimize=safe
```

Listen without sending replies:

```sh
unset ZMTPROTO_ALLOWED_USER_ID
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --listen --state-dir "$state/listen"
```

For a temporary test Bot, use `--echo-first` without an allowed user ID. It reuses a listener's saved authorization if present, starts at the current update state and leaves the existing checkpoint unchanged. After `Bot ready`, send a new private text. Only the first non-empty incoming private text gets a reply, even if several arrive together. The process exits on confirmation or timeout (120 seconds by default, including when duration is zero). Group and channel messages are ignored.

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo-first --state-dir "$state/listen"
```

Only a listener checkpoint created without an allowed user ID works with
`--echo-first`. Stop the listener first. For regular echo, export
`ZMTPROTO_ALLOWED_USER_ID` and use a separate directory.

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo --state-dir "$state/echo"
```

The allowed user must have started the Bot. The example resolves only this user's peer information; full User objects in subsequent updates can refresh its access hash. Hashes from `min` User objects are not cached. Other senders, groups, channels, outgoing messages and edits cannot create replies. Replies contain the original plain text, with webpage previews disabled; text formatting is not copied.

For a bounded live check, stop after one confirmed reply or two minutes:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=safe -- --echo --state-dir "$state/echo" --max-replies 1 --duration 120
```

| Option | Behavior |
| --- | --- |
| `--listen` | Receive-only mode; also the default |
| `--echo` | Enable replies to the configured allowed user |
| `--echo-first` | One-shot reply to the first new non-empty private text; no allowed-user setting or actor ID persistence |
| `--duration N` | Limit the run including reconnection/backoff; 0 means no time limit, maximum 86400. An active bounded connect/RPC operation can finish after this limit. |
| `--max-replies N` | Stop after N additional confirmed replies in this invocation; valid in echo modes, 0 means no limit (`--echo-first` always uses 1) |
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

### RPC diagnostics

After a failed call, copy `session.lastRpcFailure()` before starting another
operation or closing the session. It returns an optional `sdk.RpcFailure` with
the numeric code, category, validated retry delay and migration scope. The value
owns no server text and can outlive the session. Local validation errors and
transport failures normally have no RPC rejection. Identity and authorization
snapshot reads preserve the diagnostic.

```zig
const result = session.getMe(output, until) catch |err| {
    if (session.lastRpcFailure()) |failure| {
        std.log.warn("RPC {d} ({s})", .{ failure.code, @tagName(failure.kind) });
    }
    return err;
};
```

The categories are `migration`, `rate_limit`, `authorization`, `permission`,
`invalid_request`, `not_found`, `server` and `unknown`. A rate limit can have
no usable delay. Only decimal flood waits from 1 to 86,400 seconds populate
`retry_after_seconds`. Preserve the original Zig error and treat ambiguous
mutations as requiring reconciliation. A category alone never permits replay.

The default optional client permits 1 MiB plus 16 KiB frames and the same bounded decompression storage, enough for a full 1 MiB file response including TL overhead. Smaller `ClientWithLimits` instances remain available.

The Bot queues up to eight replies of 16 KiB each. A full page of maximum-size
replies fits in one encrypted checkpoint. The Bot tracks
128 recent `(peer, message-ID)` pairs. Its separate action queue has eight entries
and a 512-byte inline-query limit. The Bot copies input before reusing receive
storage and reports overflow without truncating text.

Each logical reply receives one nonzero random ID. The queue retains it through send completion and confirmation. Before submitting the send, an intent is durably saved; only a correlated short-sent result or matching random-ID mapping confirms delivery. If the process dies after intent publication, even before actual submission, restart conservatively restores an unknown outcome. A matching mapping found in later updates/differences can resolve it; such a mapping is not guaranteed to be returned. RPC rejection is stored separately. A network error, deadline or ambiguous response never triggers an automatic resend.

An unresolved saved reply pauses automatic sending while update recovery continues. After checking the conversation, use `--discard-unknown` to remove that reply explicitly and resume the remaining queue. Its source message stays in the deduplication window. This operation does not count as a delivery confirmation. A rejected reply stops future runs using that checkpoint; retain it for diagnosis instead of bypassing it automatically.

The default application remains an allowed-private-text echo. Explicit `--group`/`--channel` options add peer whitelists; removing a peer with queued sends is rejected. `--interactive` enables allowed-user callback acknowledgments and private inline echo answers, with copied durable queues and at most three conservative attempts. Media captions, service messages, poll notifications and reactions do not become text replies. `zmt.interactions` separately exposes executable poll creation/voting/closing/results, reaction add/remove and callback/inline-answer APIs. Protocol coverage is pinned to layer 238; limits remain explicit and no malformed or unknown TL object is silently skipped.

If authentication works but no updates arrive, check the selected DC and that the sender has started the Bot. Avoid running several subscribed sessions for the same test Bot during a one-message check: updates can be distributed across active sessions. The identity probe uses `invokeWithoutUpdates` and does not subscribe.

## Resumable file transfers

Build the optional tool without performing a Telegram action:

```sh
zig build build-file-transfer -Dwith-mox=true -Doptimize=safe
```

Initialize the [Bot example](#bot-example) in regular echo mode and stop that
process. Keep the same credentials and allowed user. Store journals, downloads
and source images in private directories outside your checkout.

```sh
umask 077
state="$HOME/.local/state/zmtproto"
mkdir -p "$state/downloads"
zig build run-file-transfer -Dwith-mox=true -- upload "$state/echo" "$state/photo" "$state/photo.jpg" photo "Caption"
zig build run-file-transfer -Dwith-mox=true -- album "$state/echo" "$state/album" "$state/one.jpg" "$state/two.jpg"
zig build run-file-transfer -Dwith-mox=true -- download "$state/echo" "$state/download" 123 "$state/downloads" result.bin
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

### Session account check (opt-in)

Build the probe without credentials. Run the installed binary with exactly one live mode only after configuring the environment in a private local shell. Never put credentials in command arguments, logs or the repository. Use a dedicated test account and close or clear the shell afterward.

```sh
zig build build-session-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=safe
./zig-out/bin/session-probe --help
```

- `--live-bot` requires `ZMTPROTO_API_ID`, `ZMTPROTO_API_HASH` and `ZMTPROTO_BOT_TOKEN`. It creates a fresh Bot authorization on `ZMTPROTO_DC` (1–5, default 2). Respect server migration and wait hints; the probe does not retry.
- `--live-user` requires `ZMTPROTO_API_ID`, `ZMTPROTO_USER_ID`, an absolute private `ZMTPROTO_USER_STORE_DIR` containing an existing SDK user authorization and its separate `ZMTPROTO_USER_STORE_KEY` (64 hexadecimal digits). Stop other clients using that authorization first. This mode does not request a login code.

Both modes verify the expected identity through `Session.getMe` and read `updates.getState` under a shared 30-second deadline. Neither sends messages, persists local state nor calls logout. On Windows use `.\zig-out\bin\session-probe.exe`.

### Interactive user login check (Windows, opt-in)

Run `.\zig-out\bin\session-probe.exe --live-login` in a private Windows console with an existing test account. No Bot token, user ID or saved authorization is needed. Enter your own Telegram app ID and hash if `ZMTPROTO_API_ID` and `ZMTPROTO_API_HASH` are unset.

Type or paste one value at a time into the Windows dialog, **not the terminal** (Ctrl+V or right-click > Paste). Dots indicate input. Press Enter to submit or Esc to cancel. Submitting the international phone number (`+` and digits) requests a real code. Only confirm a login DC redirect with `y` if you want to request the code there. Enter the code and, if prompted, your two-step verification password locally. Never share these values. No automatic retries or signup.

The probe tests a fresh authorization, an encrypted save/load in a unique directory under `%LOCALAPPDATA%` with a memory-only key, reconnection, identity, update state, one non-pinned dialog and one Saved Messages history entry. It does not print account data, mark messages read or send messages. It removes the temporary checkpoint and attempts to log out only this new authorization. If interrupted, or if logout is not confirmed, check **Settings > Devices** in Telegram for `zmtproto login probe` and end that session there. This mode does not retain a reusable login for `--live-user`.

### Persistent test profile and paired exchange (Windows, opt-in)

Use a private Windows account and a dedicated Telegram test account. Each command runs separately. Unlike the disposable login check, the saved profile remains active between runs.

- `--live-enroll`: confirm persistence, then use the same masked login dialogs. The tool checks the encrypted authorization by reading it back before closing. It refuses an existing or incomplete profile.
- `--live-resume`: restore the saved session and check the account and update state without a code or Bot settings.
- `--live-directory`: read the contacts list and one page of up to 20 recent dialogs plus pinned entries. Check at most one existing basic group, supergroup and broadcast channel, including the current account’s membership for channel peers and a one-entry supergroup member page when visible. Missing samples are reported as skipped. The probe prints no names, identifiers, counts or messages and makes no changes.
- `--live-pair`: provide the Bot settings above using the same API ID and set `ZMTPROTO_BOT_USERNAME` to the test Bot handle. Stop competing Bot listeners first. Confirm the destination in the dialog. The tool checks that the handle resolves to the authenticated Bot, sends one random challenge from the saved account and verifies the Bot's private reply to that message. Both messages remain. Ambiguous sends are not retried.
- `--live-logout`: confirm revocation of this profile. Only after the server confirms logout does the tool remove the saved authorization and key.

The exclusive profile directory is `%LOCALAPPDATA%\zmtproto-user-profile`. Windows DPAPI protects the random store key for the current Windows user, not against other programs running as that user. Never share or commit the directory. If enrollment is interrupted, the profile is inaccessible or logout fails, check **Settings > Devices** in Telegram for `zmtproto local profile`. Removing files alone does not revoke a login.

### One-shot media round trip (opt-in)

Use the same Bot settings, set `ZMTPROTO_STATE_DIR` to an existing private absolute directory and run `session-probe --live-media`. After identity verification it prints a fresh challenge. Send that exact text in a private chat with the test Bot within ten minutes. Only the first matching sender receives a synthetic document and photo. The probe downloads the confirmed document, verifies its SHA-256 and removes its per-run files. Never include the challenge in a group. Neither send is retried on an ambiguous result.

For a separate check, run `session-probe --live-album` with the same settings. Send its fresh challenge privately within 30 minutes. The Bot sends a two-photo album, then replies to the challenge, edits its reply and revokes only that reply. The album and your command remain. An interrupted run may leave the temporary reply in the chat; the probe does not retry or delete previous messages.

For an offline gap on a real Bot, run `session-probe --live-recovery` with the same settings. The probe saves an isolated cursor and shuts down its TCP socket **before** printing the challenge. Send that challenge privately, then create the indicated empty resume file in `ZMTPROTO_STATE_DIR` within 30 minutes. Only a new session with the same Bot, a matching difference page and an advanced checkpoint can trigger a send. The Bot sends fixed test text and forwards only that text once in the same chat. Both messages remain.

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

The recipient must have contacted the bot first. A successful `rpc_result` confirms
server acceptance even when the reply cannot be fully decoded. The probe reports
progress and errors without printing peer, file or message IDs or server text.
Repeated `importBotAuthorization` calls can trigger `FLOOD_WAIT_*` (RPC code 420).
Wait for the server-supplied cooldown between runs.

### Live channel difference probe (opt-in)

The channel probe subscribes to Bot updates and reports aggregate counts.
Export `ZMTPROTO_API_ID`, `ZMTPROTO_API_HASH` and `ZMTPROTO_BOT_TOKEN` in the
process environment. The probe never loads a local env file. Set `ZMTPROTO_DC`
to the Bot's main DC for new authorizations (default 5 for this probe).
To reuse a checkpoint, stop the Bot and set `ZMTPROTO_STATE_DIR` to its directory.
Use the same `ZMTPROTO_ALLOWED_USER_ID` as the Bot, or leave it unset if the
listener had no allowed user. The probe holds the directory lock while running.
A missing, locked or mismatched checkpoint stops the probe. Only omit the
directory to authorize a fresh session. Repeated logins can trigger a flood wait.

Set `ZMTPROTO_PROBE_CHANNEL` privately to `<channel_id>:<access_hash>` to start
without waiting for a live push. The probe requests a difference starting at
pts 1, checks the resulting cursor and simulates a gap with an older cursor.
It leaves channel state unchanged and observes updates for `ZMTPROTO_PROBE_SECONDS`
(default 30, maximum 300).

```sh
zig build run-channel-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=safe
```

Decode diagnostics include error names and offsets where available. The probe
omits message bodies, channel names, identifiers, access hashes and RPC error
text. A malformed difference does not advance its cursor.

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

Run the fixed-work offline benchmark with `zig build bench-runtime -Dwith-mox=true -Doptimize=safe`. It times decoded update dispatch and request encoding after warm-up. Reported type sizes are static storage sizes, not peak RSS or a leak check; compare timings on the same machine with the same optimization mode.

The `test-soak` step runs the offline loopback test on every invocation, even
when the binary is cached. Set `-Dsoak-rounds` to 1–100 (default 2). Each round runs 256
acknowledged RPCs, two account reconnects and one channel recovery. Two additional
sessions alternate Bot and user roles across account and channel recovery pages
containing media, service actions, edits and deletions. Linux CI exercises both
roles in two rounds. Run the full 100 rounds with the following command.

```sh
zig build test-soak -Dwith-mox=true -Dsoak-rounds=100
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
zig build build-session-probe build-auth-key-probe build-media-probe build-channel-probe test-auth-probe-offline -Dwith-mox=true -Dwith-auth-probe=true
```

Use `-Doptimize=safe` to run these checks with safety-checked optimization. Production probes are opt-in and are not run by the test steps.

### Offline process lifecycle checks

Run `zig build test-process-lifecycle -Dwith-mox=true`. The check is a small Zig driver built from `examples/bot_echo/process_lifecycle.zig`; it needs no Python or other scripting interpreter. It uses only owned child processes, a local loopback server and synthetic encrypted checkpoints in unique ignored `out/process-tests/` directories. Each stage has a bounded wait and the fixture also limits its runtime. Failure cleanup kills and reaps owned children before deleting their temporary data. `build-process-lifecycle` compiles the runner and fixture without executing them, including for a foreign target.

The fixture replaces the network session through the internal `runWithSession` seam. It shares production checkpoint loading, commits, stop polling, preservation, client cancellation/draining and state-lock release. It checks a stop-file during a pending receive, socket EOF, zero remaining loop resources/operations, and checkpoint-restoring restarts with fresh session IDs. POSIX runs send SIGTERM to an owned child. Windows fixtures allocate an isolated console, confirm that they are its only process, and generate real CTRL_BREAK and CTRL_C events there. They never address the parent console or accept an arbitrary target PID. Signal success requires the native handler flag, zero exit, socket EOF and zero residual I/O, with no stop-file. A separate forced-cleanup case verifies bounded child kill/reap and final lock release.

The real CLI separately checks `StateInUse` while the fixture holds the lock and clean startup with an already-present stop-file after shutdown. Both CLI checks use an already-present stop-file so that a lock regression also stops before connecting. Those startup checks do not establish a connected session. The fixture does not perform a Telegram handshake, Bot identity verification, update difference recovery or delivery; its session and cursor changes are synthetic. These checks establish process lifecycle recovery, not live protocol recovery.

The child also holds the SDK cursor lock. The parent verifies contention while
the child runs and reacquires the lock after shutdown, including forced cleanup
on Windows.

### Continuous integration

The [Offline checks workflow](https://github.com/lovez-dev/zmtproto/actions/workflows/offline.yml) runs core tests and
generated-code checks with Zig 0.17.1 in Debug and Safe on Linux, Windows and
macOS (Apple silicon and Intel). The Linux Mox job tests the local path dependency
in the installation example. It also installs a Git archive
of the current commit into an isolated Zig package directory. It builds and runs
the standalone consumer outside the checkout with dependency downloads disabled.

Check source formatting locally with the same command used in CI.

```sh
zig fmt --check build.zig build.zig.zon src tests tools examples
```

Pushes, pull requests and manual **Run workflow** dispatches run the three-platform matrices. Mox checks include file/router/PFS tests, Bot baseline/option/transfer tests, socket-free probe tests, example builds and offline process lifecycle recovery. These checks use no credentials and make no Telegram connection. Runner setup downloads the toolchain; Mox builds use vendored sources. The workflow does not enforce network isolation. Zig build caches are not restored or saved by the workflow.

The [Upstream schema check workflow](https://github.com/lovez-dev/zmtproto/actions/workflows/upstream-schema.yml)
runs daily, on manual dispatch and on changes to `schema/**`, `build.zig`, the comparison tool
or the workflow. It checks TGScheme, TDLib master and Telegram Desktop dev. It
reports drift when every candidate agrees that a pinned declaration changed or
disappeared.

## License

[MIT](LICENSE)
