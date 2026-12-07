# Telegram TL schema subset provenance

Upstream: https://github.com/tdlib/td/blob/d18edaa2992e9caf2968d44b5fb8bec52ebd1e66/td/generate/scheme/telegram_api.tl
Pinned commit: `d18edaa2992e9caf2968d44b5fb8bec52ebd1e66`

`api.tl` contains the full upstream `telegram_api.tl` from this commit with one added header, `// LAYER 234`. The layer comes from `td/telegram/Version.h` at the same commit. The generator reads `api.tl` and `pfs.tl` to produce the constructor ID catalog and the full `api.full` codecs.

| Artifact | SHA-256 | Bytes |
| --- | --- | ---: |
| Full upstream telegram_api.tl at pinned commit | `d0fac4a5a2e2a4ace78dafaed2416179db54362671dddefa370429e41cce69d5` | 304909 |
| Full upstream mtproto_api.tl at pinned commit (checked, not needed by the generator) | `bde4942be06dc112dfc655e2a8aa5163a4e3aa0d859d7840cfc76ec3a00654c4` | 4057 |

`api.full` covers every constructor and request in the full upstream schema, including `User`, `auth.Authorization`, `Vector<User>`, and the request types such as `users.getUsers` and `auth.importBotAuthorization`. Generation, tests, and builds use the committed schemas offline.

This layer-234 pin updates the 18 constructor IDs that drifted across all three monitored sources. The complete TDLib snapshot also adds 57 declarations and five same-ID flag extensions, including user/channel forum sidebars and the Config `fpnv_allowed` flag. All fixture subsets use this same commit. Offline generator tests verify the upstream source hash and compare complete subset declarations, including fields and flag bits, against `api.tl`.

Global and channel differences expose optional borrowed `topics` vectors; these are fully validated before any page is published. Channel TooLong updates retain the paired `last_msg_id` and `last_msg_date` fields. Widget media and newly known updates use the bounded generated views and cursor rules; protocol support does not enable Bot business actions.

## Coverage boundary

The generator supports flag words, presence-only booleans, optional fields, nested objects, and vectors throughout the full schema. Unknown flag bits and constructor IDs fail decoding. Each decoder accepts caller-defined limits for strings, bytes, vector items, and nesting depth. Response vectors validate elements when decoded and borrow the wire bytes for iteration. Runtime codecs allocate nothing.

## Connection initialization

`src/api/connection.zig` implements the flags-zero form of `initConnection#c1cd5ea9` and `invokeWithLayer#da9b0d0d`, pinned at upstream schema lines 2458-2459. The layer is 234, from `td/telegram/Version.h:13` at the same pinned commit. Optional proxy and JSON parameters are omitted. `src/auth/bot.zig` uses `invokeWithoutUpdates#bf9459b7` from upstream line 2460 around identity-only requests; the Bot example subsequently subscribes through a normal `updates.getState` request.

## Text, common media and selected updates

`src/api/messages.zig` implements `messages.sendMessage#fef48f62`, `updates.getState#edd4882a`, and `updates.state#a56c2a3e` using the same pinned schema, with self/user/chat/channel `InputPeer` constructors. Only silent/no-webpage send options are exposed.

`schema/message_updates.tl` retains 33 exact upstream declarations for the original handwritten adapter fixtures: SHA-256 `5d4e2f948155a75906871ae2ce774c423f1da4e50f8a2c0783503040d863db1d`, 5842 bytes. The offline generator tests verify this pin. Runtime coverage now additionally uses the full pinned `api.tl` through generated codecs; expanding adapter coverage does not change these fixture pins.

`messageService#7a800e0a`, `messageActionChannelCreate#95d2ac92` and `messageActionSetMessagesTTL#3c134d7b` remain the exact layer-234 declarations. Service decoding now accepts every known action and service reaction through validated generated types while preserving the original named TTL/channel-create forms. The echo ignores service business effects and still sequences their outer updates.

`src/api/updates.zig` accepts every pinned MessageMedia and Chat form, rich reply/quote and embedded media fields, complete pinned message metadata and service actions. Common update variants remain source-compatible; other known updates are borrowed `Object(api.full.Update)` values, fully validated before exposure. `try Update.cursor()` distinguishes global pts, independent qts and channel pts. Unknown constructors/flag bits, excessive nesting, malformed vectors and truncated objects still fail without advancing the public prefix reader.

`schema/update_sync.tl` retains six exact declarations for updates.State/getDifference and its four results: SHA-256 `db0a2803752909bdd7f002c4e40144efa47368b7ba43cb8e36c07c81d4ea305f`, 1083 bytes. Candidate helpers validate independent pts/qts/seq ranges, including fresh pts/qts inside a duplicate envelope. `GetDifference` encodes independent `pts_limit` and `qts_limit` values (default 8), with qts limits restricted to 1–1024. Difference pages are authoritative; nonempty encrypted-message vectors remain unsupported. The Bot separately persists per-channel cursors and application effects.

`schema/channel_sync.tl` retains 29 exact declarations for channel differences at the same commit: SHA-256 `a679c579f539b86613437a8de5a92a202da48b365781507a05658f176d955b2a`, 6099 bytes. It covers `InputChannel`, `ChannelMessagesFilter`, `MessageRange`, `updates.getChannelDifference`, the three `updates.ChannelDifference` results, the real `channel#7ad15240` chat form with its nested `ChatPhoto`/admin/banned-rights dependencies, `Dialog` with `PeerNotifySettings`/`Bool`/`NotificationSound`/`DraftMessage`, and the five channel `Update` variants.

`src/api/channel_sync.zig` validates complete generated channel-difference bodies, including nested settings, drafts and rights, and exposes compact dialog counters. The optional Bot runtime keeps at most 16 independent channel cursors, stages page effects transactionally, and persists active recovery. Fresh explicit subscriptions may establish a current baseline; established cursors use exact bot-permitted ID recovery after TooLong, bounded to 1024 IDs and 128 pages. Missing history or invalid ranges retain the old cursor and fail explicitly.

`schema/file_upload.tl` retains 19 exact declarations for file transfer at the same commit: SHA-256 `cf0160dfcea27a0a9485a900508c200d42035a70ce3f0dffeecfd2f0b41e9b4c`, 2959 bytes. It covers `InputFile`/`InputFileBig`, `inputFileLocation`/`inputDocumentFileLocation`, `upload.saveFilePart`/`saveBigFilePart`/`getFile` and `upload.File`, `inputMediaUploadedPhoto`/`inputMediaUploadedDocument`, `messages.uploadMedia`/`sendMedia`, and the `Document`/`DocumentAttribute` response forms.

`src/api/upload.zig` retains its 512 KiB ceiling, aligned parts/windows and bounded 4096-part rules. `file_cdn.zig` implements offset-aware AES-CTR and SHA-256 verification; hashes come from the authenticated origin, with bounded CDN reupload/hash refresh. `file_state.zig` provides locked checksummed transfer records without auth/CDN secrets. Optional `src/client/files.zig` drives real streaming I/O, validated resume, progress/cancel, atomic publication and photo/document/thumbnail/gallery transfer. A separate durable send journal prevents automatic repetition after an ambiguous media send. Transfer records retain magic `0x46535431` and add `download_creating = 3` with inode-based creation recovery. New send journals use `0x4d534a32`, separating stable prepared intent from strict submitted binding and caching up to 1 MiB of successful response bytes. The previous `0x4d534a31` prepared form upgrades only on an exact old binding; old uncertain/completed records never replay. Stable account identities and optional legacy-session fingerprints remain separate from actual upload-DC authorization bindings.

`schema/dc_migration.tl` retains 5 exact declarations for multi-DC support at the same commit: SHA-256 `f057386290c0213cc74de7dcf1e856f4dee416b81ed609c5a44eaa7aa2e9f65a`, 695 bytes. It covers `auth.exportAuthorization`/`importAuthorization`/`exportedAuthorization`, `dcOption` and `nearestDc`.

`src/api/dc_migration.zig` classifies login, file and user redirects and validates config endpoints/CDN RSA keys. Optional `src/client/router.zig` drives bounded live pools, file authorization, verified export/import, role-specific endpoint selection and bounded safe redirect handling. Account credentials are never imported onto CDN connections; hash requests use the origin. Per-DC connections are closed before owned memory is released. Pool keys are in-memory; callers persist only their explicitly selected permanent control authorization.

`schema/pfs.tl` retains 3 exact declarations for perfect forward secrecy at the same commit: SHA-256 `c60c9e1ec57c0aad7bfc9a65d4475ff50d8e50360b86c44fbf304aceab8cfd14`, 586 bytes. It carries `bind_auth_key_inner#75a3f765` and `p_q_inner_data_temp_dc#56fddf88` from the pinned `mtproto_api.tl` alongside `auth.bindTempAuthKey#cdd42a05` from `telegram_api.tl`.

`src/auth/pfs.zig` implements the MTProto **v1** binding path that temporary keys require, which differs from the MTProto 2.0 derivation used for application messages: `msg_key` is `SHA1(plaintext)[4..20]` and the AES-256 key/IV come from four SHA-1 digests sliced exactly per the v1 spec (`sha1_a[0..8] + sha1_b[8..20] + sha1_c[4..16]` for the key; `sha1_a[8..20] + sha1_b[0..8] + sha1_c[16..20] + sha1_d[0..8]` for the IV). The unencrypted body is `random:int128 | msg_id:long | seqno:int(=0) | msg_len:int(40) | bind_auth_key_inner`, v1 pads it with only enough random bytes to reach a 16-byte block (8 bytes for the 72-byte body), and the result is framed as `perm_auth_key_id:long | msg_key:int128 | AES-IGE(ciphertext)`. `keysV1` and the full binding layout are pinned against independent Python reference vectors. `TemporaryKey` exposes monotonic expiry so an elapsed key never encrypts new traffic. `Handshake.startTemporary` now negotiates temporary DH keys. `src/client/key_rotation.zig` performs the actual bind using the allocated RPC message ID, rotates before monotonic expiry and retains a permanent rollback copy. The Bot opt-in PFS mode reinitializes API identity after each bind and forces a difference; temporary keys never enter checkpoints. Explicit server key destruction remains a caller policy, while local expiry and close erase key material.

`src/api/interactions.zig` exposes one-call executable poll/reaction/Bot-answer operations using pinned generated requests. The Bot actions queue copies query data, authorizes the actor and persists a bounded write-ahead retry reservation. `src/api/history.zig` uses bot-permitted message-ID reads and a separate user-account paginator. Completed message scans retain old qts until an independent, bounded authoritative difference phase reaches the captured target; the finished checkpoint survives restart, stalled responses and TooLong. History cannot recreate deleted content, secret chats or events no longer retained by the server, or automatically discover a Bot history endpoint. An explicit global baseline-reset option preserves outbox/actions/dedup and channel cursors while abandoning the unavailable global range. History version 1 and Snapshot version 4 encoding remain unchanged; checkpoint versions 1–3 still migrate without reusing transport/session/RPC identities.

`src/mtproto/incoming.zig` handles `gzip_packed#3072cfa1` from the pinned `mtproto_api.tl`. It verifies one gzip member, CRC and size, bounds total expansion and nesting, and routes unpacked RPC/service/API payloads. Session state commits only after all members of the authenticated packet validate.

## CLI

From the repository root:

```sh
zig run tools/tl_codegen.zig -- src/api/generated.zig
zig run tools/tl_codegen.zig -- --check
zig test tools/tl_codegen.zig -O debug
zig test src/api_test.zig -O debug
```

The first command regenerates deterministically; `--check` compares the generated bytes against `src/api/generated.zig`. The generator uses Zig 0.17.1 process arguments and explicit `std.Io` filesystem APIs. `src/api_test.zig` and `src/api/response_test.zig` cover wire fixtures and decode limits. `tests/rpc_session.zig` exercises the generated decoders with synthetic encrypted RPC replies.
