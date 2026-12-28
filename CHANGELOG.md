# Changelog

## Unreleased

Use Zig 0.17.1. The SDK pins the Telegram API to
[Layer 238](schema/provenance.md). Pin a reviewed commit and its Zig package
hash using the [installation instructions](README.md#installation).

### Added

- `FollowOptions.progress` reports transport counters after catch-up and
  each sent heartbeat. The read-only listener enables this with `--progress`.
  `FollowStats.pongs` counts timely, matched heartbeat replies separately
  from sent heartbeats.
- [Member changes and join requests](README.md#member-changes-and-join-requests)
  distinguish the actor from the affected member and individual applications
  from pending queue snapshots.
- [Chat actions](README.md#receiving-chat-actions) report typing, recording,
  upload progress and cancellation through `on_chat_action`.
- [Service messages](README.md#service-messages) expose group actions, pins,
  topic changes and other generated message actions through `on_service`.
- [Media and deletion callbacks](README.md#media-and-deletion-events) handle
  live updates and recovery pages. Media edits carry the current caption.
  Channel deletions include the channel ID. Other deletions contain only
  message IDs, so applications need their own index to find the dialog.
- `Media.source()` and `Source.fromUpdate()` expose downloadable photos and
  documents. `Source.copy()` retains the file reference and size code in
  caller-owned storage. Telegram can expire a copied reference.
- The [event index](API.md#event-handlers) maps handlers to middleware tags
  and available filters. The [consumer](examples/consumer/consumer.zig)
  demonstrates copying a photo reference and a deletion batch.

### Fixed

- Bot login, session restoration, media connections and bundled tools use
  the package version for `initConnection`. An explicit `Init.app_version`
  still takes precedence on that request.
- Account and watched channel recovery now filter repeated positive-count
  `pts` updates such as edits and deletions. Zero-count snapshots remain
  available, even when several share a counter.
- `Session.follow` now takes an exclusive cursor lock across reconnects.
  A competing listener returns `CursorInUse` before reading the checkpoint
  or issuing a recovery request.
- `Session.follow` now requests an account difference on `updatePtsChanged`
  before delivering ordered messages or advancing the saved cursor.
- Account recovery delivers each new `qts` once per successful page and
  skips values already committed. An invalid counter prevents delivery
  of the entire page, including the raw callback.
- Channel pages no longer repeat typed account events such as poll votes
  and Bot reactions. A newer `qts` schedules account recovery. The raw
  channel callback still receives the complete page.
- During account recovery, a mixed live batch can now deliver unwatched
  channel messages, edits and deletions alongside transient Bot queries.
  Watched channels still recover through their own difference pages.
- `Handlers.dispatchLive` now applies a supplied cursor to short updates,
  including short text messages. The raw envelope can still contain old items.
- Message responses accept UTF-8 strings up to 16 KiB. The default TL
  decoder retains its 4 KiB limit. The Bot example can persist all eight
  maximum-length replies across a restart.

### Upgrading

- Use a local cursor directory that supports file locking. Leave the empty
  `messages-cursor.lock` in place. Stop older listeners before switching
  versions. Older Windows profile tools may treat the empty lock file as
  leftover state after logout. Use the current tools to enroll again.
- Add `.media`, `.delete`, `.service`, `.chat_action`, `.member` and
  `.join_request` to exhaustive switches on `dispatch.Event`.
  Existing handler initializers can omit the new callbacks. Text command
  filters ignore media captions.
- Keep a separate, stable buffer for each queued download. Copy any caption
  and deletion IDs before returning from the handler. Issue follow-up RPCs
  after dispatch returns.
- The Bot example reads earlier checkpoint formats. Older binaries can
  reject a checkpoint containing replies longer than 4 KiB or exceeding
  their total capacity. Before downgrading, reconcile uncertain sends and
  drain the queue with the newer binary. Restoring an old checkpoint can
  replay work.
