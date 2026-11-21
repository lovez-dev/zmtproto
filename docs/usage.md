# Usage

Use Zig 0.14.1. The core tests run offline. The optional `mox_io` driver and live examples require `-Dwith-mox=true` and the pinned dependency in `build.zig.zon`.

## Offline process lifecycle checks

Run `zig build test-process-lifecycle -Dwith-mox=true` with Python 3 available as `python` on Windows or `python3` elsewhere. The manually dispatched optional mox CI matrix checks for that interpreter and runs this step; core CI jobs and ordinary `zig build test` do not add a Python dependency. It uses only owned child processes, a local loopback server and synthetic encrypted checkpoints in unique ignored `out/process-tests/` directories. Each wait has an eight-second timeout; the fixture also has a twenty-second runtime limit. Failure cleanup kills and reaps owned children before deleting their temporary data.

The fixture replaces the network session through the internal `runWithSession` seam. It shares production checkpoint loading, commits, stop polling, preservation, client cancellation/draining and state-lock release. It checks a stop-file created during a pending receive, socket EOF, zero remaining loop resources/operations, and two child-process restarts preserving authorization, cursor, reply contents/random ID and uncertain outcome while creating fresh session IDs. POSIX runs send SIGTERM; Windows runs send Ctrl+Break to an owned process group when a console is available, otherwise explicitly report that signal coverage was skipped. Signal success requires the handler's atomic flag to be set, a zero exit and no stop-file.

The real CLI separately checks `StateInUse` while the fixture holds the lock and clean startup with an already-present stop-file after shutdown. Both CLI checks use an already-present stop-file so that a lock regression also stops before connecting. Those startup checks do not establish a connected session. The fixture does not perform a Telegram handshake, Bot identity verification, update difference recovery or delivery; its session and cursor changes are synthetic. These checks establish process lifecycle recovery, not live protocol recovery.


## Private text Bot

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

On Windows, [scripts/run-bot.ps1](../scripts/run-bot.ps1) loads `out/bot-test.env` without printing it, builds with Zig 0.14.1, and restores the shell's previous process environment on exit. It defaults to listen mode; `-Echo` enables replies. `-EnvFile` selects another file. The script accepts literal `NAME=value` entries for the variables above; it does not execute the file as PowerShell code. `-StateDir` or `ZMTPROTO_STATE_DIR` selects the data directory. Otherwise the launcher uses `%LOCALAPPDATA%/zmtproto/<bot-id>/<echo-or-listen>` so long-lived application data is separate from build/test output. Direct executable/build-step use requires an explicit state directory.

```powershell
.\scripts\run-bot.ps1 -Echo -DurationSeconds 120 -MaxReplies 1
```

Build without connecting:

```sh
zig build build-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe
```

Listen without sending replies:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe -- --listen
```

After setting the allowed user ID, echo that user's incoming private text:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe -- --echo
```

The allowed user must have started the Bot. The example resolves only this user's peer information; full User objects in subsequent updates can refresh its access hash. Hashes from `min` User objects are not cached. Other senders, groups, channels, outgoing messages and edits cannot create replies. Replies contain the original plain text, with webpage previews disabled; text formatting is not copied.

For a bounded live check, stop after one confirmed reply or two minutes:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe -- --echo --max-replies 1 --duration 120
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

Ctrl+C stops the example. Windows also handles Ctrl+Break; POSIX builds handle SIGTERM. Handlers set a flag and return. The event-loop thread saves application progress, cancels and drains pending I/O, then clears client keys and buffers. Backoff polls the stop flag every 100 ms. A duration or stop-file limit uses the same cleanup path; a stop-file that already exists prevents connecting. If I/O retirement itself fails, the process exits instead of freeing buffers that the backend might still access.

## Persistence and recovery

`checkpoint.bin` stores the authorization key/DC/clock correction, update cursor, allowed-user peer, recent incoming message IDs, copied reply text and stable random IDs. It never restores a transport, session ID, MTProto sequence counter or pending RPC. The checkpoint is encrypted and authenticated with XChaCha20-Poly1305, a fresh random nonce, and a domain-separated key derived from the existing API hash and high-entropy Bot token. Keep those credentials private and available on restart. Changing them makes the old checkpoint unreadable; do not silently replace it with an empty state. The format also binds the Bot identity, listen/echo mode and allowed user. Use another directory for a different configuration.

A stable `checkpoint.lock` prevents two processes from writing the same state. Each save writes and syncs a replacement file, renames it over the checkpoint, and syncs the parent directory on POSIX. POSIX files are created with mode 0600; Windows uses inherited ACLs, so place the state in the user's private data directory. Windows syncs the file before rename but does not provide a portable parent-directory sync through this implementation. This is process-crash recovery, not an end-to-end guarantee against power loss, storage failure, tampering by a holder of the credentials, or manual rollback of an old checkpoint. A save error stops the process before it reconnects; if the error happened after replacement publication, the on-disk checkpoint may already contain the candidate. Preserve the entire state directory and inspect it before restarting; do not assume either the old or new snapshot won without checking.

Update cursor changes and reply-queue effects are saved together before transport ACKs. Duplicate pts/seq updates do not create another logical reply. A gap triggers `getDifference`; slice pages retain the old seq boundary until the final page. Recovered replies are drained between pages to keep the queue bounded. Live notifications received during synchronization trigger another difference pass instead of being treated as already processed. Nonempty secret-message vectors and unsupported schema still fail explicitly. `differenceTooLong` stops without advancing the saved cursor: automatic history rescan is outside this subset. The client reports that the supported recovery window was exceeded and retains the checkpoint; a plain restart requests the same range and may stop again. This example provides no automatic or CLI recovery action for this condition. Leave it stopped and preserve the state directory while deciding on a broader history-recovery implementation; do not delete or replace the checkpoint as a retry. On the very first run, getState establishes a new baseline; messages from before that baseline are not replayed.

Connection closure, heartbeat/RPC timeouts and transient I/O failures cause cancellation/drain followed by a fresh connection, using exponential backoff from 1 to 30 seconds plus bounded jitter. A connection stable for at least a minute resets the backoff. Validated DC migration selects another main DC; an expired authorization is cleared and re-imported for the same Bot. A numeric `FLOOD_WAIT` from an authorization/query RPC is respected up to one day, and the wait remains cancellable. Unsupported replies, invalid checkpoints, queue overflow, storage errors and message-send rejection stop the process rather than advancing or repeatedly submitting requests.

## Limits and errors

The default client accepts frames up to 64 KiB, with 256 KiB of total decompression storage per packet. The example has eight reply slots, a 4096-byte text bound and a 128-entry recent message-ID window for the allowed private dialog. Input text is copied into the reply queue before receive storage is reused. Overflow or invalid text stops the example explicitly.

Each logical reply receives one nonzero random ID. The queue retains it through send completion and confirmation. Before submitting the send, an intent is durably saved; only a correlated short-sent result or matching random-ID mapping confirms delivery. If the process dies after intent publication, even before actual submission, restart conservatively restores an unknown outcome. A matching mapping found in later updates/differences can resolve it; such a mapping is not guaranteed to be returned. RPC rejection is stored separately. A network error, deadline or ambiguous response never triggers an automatic resend.

An unresolved saved reply pauses automatic sending while update recovery continues. After checking the conversation, use `--discard-unknown` (launcher `-DiscardUnknown`) to remove that reply explicitly and resume the remaining queue. Its source message stays in the deduplication window. This operation does not count as a delivery confirmation. A rejected reply stops future runs using that checkpoint; retain it for diagnosis instead of bypassing it automatically.

This example supports the private-text and selected service-message schema subset described in [api.md](api.md). A `messageService` carrying `messageActionSetMessagesTTL` advances the update cursor without creating an echo or counting as received text, including during difference recovery. Unsupported service actions, service reactions, media, keyboards, group/channel objects or update families can terminate decoding. File transfer, group/channel gap recovery, arbitrary message history rescan, and concurrent multi-DC routing are not implemented. The queue and replay windows remain bounded; a server difference page larger than the configured capacity stops explicitly without publishing partial application effects.

If authentication works but no updates arrive, check the selected DC and that the sender has started the Bot. Avoid running several subscribed sessions for the same test Bot during a one-message check: updates can be distributed across active sessions. The identity probe uses `invokeWithoutUpdates` and does not subscribe.
