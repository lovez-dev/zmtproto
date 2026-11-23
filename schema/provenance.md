# Telegram TL schema subset provenance

`selected_api.tl` preserves 51 exact constructor and request lines from the official TDLib schema. The first four cover the original request codecs.

- `inputUserSelf` and `inputUser`: telegram_api.tl lines 47-48
- `auth.importBotAuthorization`: telegram_api.tl line 2428
- `users.getUsers`: telegram_api.tl line 2580

Upstream: https://github.com/tdlib/td/blob/50fe7f080e249c0d5ce58086d9ba6e0e8de26a90/td/generate/scheme/telegram_api.tl
Pinned commit: `50fe7f080e249c0d5ce58086d9ba6e0e8de26a90`

`api.tl` contains the full upstream `telegram_api.tl` from this commit with one added header, `// LAYER 232`. The layer comes from `td/telegram/Version.h` at the same commit. The generator reads `api.tl` and `pfs.tl` to produce the constructor ID catalog.

| Artifact | SHA-256 | Bytes |
| --- | --- | ---: |
| Full upstream telegram_api.tl at pinned commit | `6628b4c4457112b819f4bd35104170b3610822eed4a54240a304adb28cb66ec6` | 295204 |
| Full upstream mtproto_api.tl at pinned commit (checked, not needed by selected API subset) | `bde4942be06dc112dfc655e2a8aa5163a4e3aa0d859d7840cfc76ec3a00654c4` | 4057 |
| Committed subset, schema/selected_api.tl | `bcf6d13b0279f12461a1f7630306fc5243059b810a802fa5af4ac4cde5b68800` | 5869 |

The response section retains upstream order within its 47 selected constructors. It covers `User`, `auth.Authorization`, and their nested response types. The input-only `inputMessageEntityMentionName`, `inputEmojiStatusCollectible`, and `inputPeerColorCollectible` constructors are outside the supported response subset. Generation, tests, and builds use the committed subset offline.

## Coverage boundary

The request generator emits two `InputUser` variants and codecs for `users.getUsers` and `auth.importBotAuthorization`. The response generator emits boxed decoders for the selected response families, including `User`, `auth.Authorization`, and `Vector<User>`. It supports flag words, presence-only booleans, optional fields, nested objects, and vectors in this subset. Unknown flag bits and constructor IDs fail decoding. Each response decoder accepts caller-defined limits for strings, bytes, and vector items. Response vectors validate elements when decoded and borrow the wire bytes for iteration. Runtime codecs allocate nothing.

## Connection initialization

`src/api/connection.zig` implements the flags-zero form of `initConnection#c1cd5ea9` and `invokeWithLayer#da9b0d0d`, pinned at upstream schema lines 2410-2411. The layer is 232, from `td/telegram/Version.h:13` at the same pinned commit. Optional proxy and JSON parameters are omitted. `src/auth/bot.zig` uses `invokeWithoutUpdates#bf9459b7` from upstream line 2412 around identity-only requests; the Bot example subsequently subscribes through a normal `updates.getState` request.

## Text messages and selected updates

`src/api/messages.zig` implements `messages.sendMessage#fef48f62`, `updates.getState#edd4882a`, and `updates.state#a56c2a3e` using the same pinned schema, with self/user/chat/channel `InputPeer` constructors. Only silent/no-webpage send options are exposed.

`schema/message_updates.tl` retains 33 exact upstream declarations for the handwritten `src/api/updates.zig` codecs: SHA-256 `88d6a399ef22486c48e1020702b6235c024d7a45ec15ec49c8ebbe29ff65c3c8`, 5842 bytes. The offline generator tests verify this pin. It includes all seven Updates envelopes, Peer variants, text/empty/service messages, the channel-create and set-messages-TTL actions, forward/reply headers, empty/forbidden Chat forms, new/edit/mapping/delete/read/status/typing updates, and typing/cancel actions. Nested User, MessageEntity, RestrictionReason and UserStatus objects use the original generated subset. The declarations describe complete upstream types; runtime support is deliberately narrower.

`messageService#7a800e0a`, `messageActionChannelCreate#95d2ac92` and `messageActionSetMessagesTTL#3c134d7b` are exact declarations from upstream lines 151, 181 and 199 at the pinned commit (layer 232). Service messages support only these two actions: the channel-create title string and the TTL `period:int` with optional `auto_setting_from:long`; their optional reply header uses the existing bounded subset. Service reactions remain unsupported. The Bot example ignores decoded service messages while retaining their outer pts/seq rules, including difference pages.

Text messages reject nonempty media, reply markup, reactions, replies counters, rich quotes/messages, fact checks and suggested posts. Normal Chat/Channel constructors and other Update/action families are unsupported. Unknown flags or constructors reject the object and do not advance a prefix reader. Containers validate every nested element before exposing views.

`schema/update_sync.tl` retains six exact declarations for `updates.State`, `updates.getDifference`, and its four result constructors at the same commit: SHA-256 `61ae505dffa10b43a8781bd871c74f1c6d2a0fbb505cff4bf2efd5c0b48ee162`, 998 bytes. Offline generator tests verify the pin. `src/api/update_sync.zig` decodes complete/sliced/empty/too-long responses, reuses the bounded Message/Update/User/Chat families, and rejects nonempty encrypted-message vectors. Its candidate-state helpers implement global pts/seq duplicate/gap checks; the Bot example combines them with durable effects. Channel-specific differences and secret-message processing are outside this subset.

`schema/channel_sync.tl` retains 29 exact declarations for channel differences at the same commit: SHA-256 `7f49e56b7efd0b3a541dad9d8c1264a7793836657c4ef7e221c1ba9ce397f660`, 5916 bytes. It covers `InputChannel`, `ChannelMessagesFilter`, `MessageRange`, `updates.getChannelDifference`, the three `updates.ChannelDifference` results, the real `channel#7ad15240` chat form with its nested `ChatPhoto`/admin/banned-rights dependencies, `Dialog` with `PeerNotifySettings`/`Bool`/`NotificationSound`/`DraftMessage`, and the five channel `Update` variants.

`src/api/channel_sync.zig` encodes `updates.getChannelDifference` and decodes empty/complete/too-long channel differences and the per-channel `pts` cursor. Channel `pts` is independent of the global `pts`/`seq` state: a difference advances only the channel cursor, and an unresolved gap stops the page rather than publishing partial effects. `channelDifferenceTooLong` requires a decodable `Dialog`; nested notify settings and empty drafts are validated and discarded, while nonempty drafts, `ChatPhoto` payloads with extras and admin/banned rights fail closed. `src/api/updates.zig` now also decodes `channel#7ad15240` and the channel update families, so a group/channel difference page shares the text and service codecs. Files transferred, pinned messages and forum topics remain outside this subset.

`schema/file_upload.tl` retains 19 exact declarations for file transfer at the same commit: SHA-256 `3791d130a9511581fa9c9c56596d3fade99736c31577ec3f8050f8ba1f109724`, 2959 bytes. It covers `InputFile`/`InputFileBig`, `inputFileLocation`/`inputDocumentFileLocation`, `upload.saveFilePart`/`saveBigFilePart`/`getFile` and `upload.File`, `inputMediaUploadedPhoto`/`inputMediaUploadedDocument`, `messages.uploadMedia`/`sendMedia`, and the `Document`/`DocumentAttribute` response forms.

`src/api/upload.zig` enforces the documented transfer rules rather than trusting the caller: parts never exceed 512 KiB, non-final parts are exactly `part_size` and every `part_size` is a 1 KiB multiple dividing 512 KiB, `saveBigFilePart` requires a negative client file ID below 10^15 and an in-range part index, and `getFile` requires 1 KiB-aligned offsets and limits that never cross a 1 MiB window. Part counts are bounded by a 4096-part ceiling, which corresponds to `upload_max_fileparts_default` at the recommended 512 KiB part size. `upload.File` decodes inline bytes and surfaces CDN redirects without following them. Photo uploads, thumbnails, stickers, speech-to-text and CDN part transfer remain outside this subset; the example sends documents only.

`schema/dc_migration.tl` retains 5 exact declarations for multi-DC support at the same commit: SHA-256 `3673f058b63268df33a895cebbecd8ef29c047ce2fb6bd14ecc29e692097ef50`, 695 bytes. It covers `auth.exportAuthorization`/`importAuthorization`/`exportedAuthorization`, `dcOption` and `nearestDc`.

`src/api/dc_migration.zig` separates the two 303 redirect families the docs distinguish. `PHONE_MIGRATE_X`/`NETWORK_MIGRATE_X` occur only during login, before any authorization exists, so they reconnect and repeat without a transfer. `FILE_MIGRATE_X` reuses a fresh encrypted connection to the owning DC. Only `USER_MIGRATE_X` requires `auth.exportAuthorization` at the source DC followed by `auth.importAuthorization` at the target, because the account association moved. `Redirect.requiresTransfer` encodes that distinction so callers cannot accidentally treat a login redirect as an authorization move. `AddressBook` keeps a bounded pool of `dcOption` entries and never selects CDN, media-only, MTProxy-secret or TCPO-only endpoints for control traffic. Actual key migration, per-DC persistent key storage and CDN part transfer remain outside this subset; the example stays single-DC but now has the codecs and policy to move.

`schema/pfs.tl` retains 3 exact declarations for perfect forward secrecy at the same commit: SHA-256 `f92c3ce72b13da59545542fa3697590b57e70c5c4293728ffbe84cd3b214a88e`, 586 bytes. It carries `bind_auth_key_inner#75a3f765` and `p_q_inner_data_temp_dc#56fddf88` from the pinned `mtproto_api.tl` alongside `auth.bindTempAuthKey#cdd42a05` from `telegram_api.tl`.

`src/auth/pfs.zig` implements the MTProto **v1** binding path that temporary keys require, which differs from the MTProto 2.0 derivation used for application messages: `msg_key` is `SHA1(plaintext)[4..20]` and the AES-256 key/IV come from four SHA-1 digests sliced exactly per the v1 spec (`sha1_a[0..8] + sha1_b[8..20] + sha1_c[4..16]` for the key; `sha1_a[8..20] + sha1_b[0..8] + sha1_c[16..20] + sha1_d[0..8]` for the IV). The unencrypted body is `random:int128 | msg_id:long | seqno:int(=0) | msg_len:int(40) | bind_auth_key_inner`, v1 pads it with only enough random bytes to reach a 16-byte block (8 bytes for the 72-byte body), and the result is framed as `perm_auth_key_id:long | msg_key:int128 | AES-IGE(ciphertext)`. `keysV1` and the full binding layout are pinned against independent Python reference vectors. `TemporaryKey` exposes monotonic expiry so an elapsed key never encrypts new traffic. Requesting the temp key, driving `bindTempAuthKey` over a live connection, temp-key rotation and `destroy_auth_key` remain outside this subset; the codecs and cryptographic core are complete and tested offline.

`src/mtproto/incoming.zig` handles `gzip_packed#3072cfa1` from the pinned `mtproto_api.tl`. It verifies one gzip member, CRC and size, bounds total expansion and nesting, and routes unpacked RPC/service/API payloads. Session state commits only after all members of the authenticated packet validate.

## CLI

From the repository root:

```sh
zig run tools/tl_codegen.zig -- schema/selected_api.tl src/api/generated.zig
zig run tools/tl_codegen.zig -- schema/selected_api.tl --check
zig test tools/tl_codegen.zig -ODebug
zig test src/api_test.zig -ODebug
```

The first command regenerates deterministically; `--check` compares the generated bytes against `src/api/generated.zig`. The generator uses Zig 0.14.1 process arguments and filesystem APIs. `src/api_test.zig` and `src/api/response_test.zig` cover wire fixtures and decode limits. `tests/rpc_session.zig` exercises the generated decoders with synthetic encrypted RPC replies.
