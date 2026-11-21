# Telegram TL schema subset provenance

`selected_api.tl` preserves 51 exact constructor and request lines from the official TDLib schema. The first four cover the original request codecs.

- `inputUserSelf` and `inputUser`: telegram_api.tl lines 47-48
- `auth.importBotAuthorization`: telegram_api.tl line 2428
- `users.getUsers`: telegram_api.tl line 2580

Upstream: https://github.com/tdlib/td/blob/50fe7f080e249c0d5ce58086d9ba6e0e8de26a90/td/generate/scheme/telegram_api.tl
Pinned commit: `50fe7f080e249c0d5ce58086d9ba6e0e8de26a90`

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

`schema/message_updates.tl` retains 32 exact upstream declarations for the handwritten `src/api/updates.zig` codecs: SHA-256 `435d0090ab9e93523d28555cc6a702d20100cdd54880cae1f7b19c3a859b2ac0`, 5760 bytes. The offline generator tests verify this pin. It includes all seven Updates envelopes, Peer variants, text/empty/service messages, the set-messages-TTL action, forward/reply headers, empty/forbidden Chat forms, new/edit/mapping/delete/read/status/typing updates, and typing/cancel actions. Nested User, MessageEntity, RestrictionReason and UserStatus objects use the original generated subset. The declarations describe complete upstream types; runtime support is deliberately narrower.

`messageService#7a800e0a` and `messageActionSetMessagesTTL#3c134d7b` are exact declarations from upstream lines 151 and 199 at the pinned commit (layer 232). Service messages support only this action, including its optional `auto_setting_from:long`; their optional reply header uses the existing bounded subset. Service reactions remain unsupported. The Bot example ignores decoded service messages while retaining their outer pts/seq rules, including difference pages.

Text messages reject nonempty media, reply markup, reactions, replies counters, rich quotes/messages, fact checks and suggested posts. Normal Chat/Channel constructors and other Update/action families are unsupported. Unknown flags or constructors reject the object and do not advance a prefix reader. Containers validate every nested element before exposing views.

`schema/update_sync.tl` retains six exact declarations for `updates.State`, `updates.getDifference`, and its four result constructors at the same commit: SHA-256 `61ae505dffa10b43a8781bd871c74f1c6d2a0fbb505cff4bf2efd5c0b48ee162`, 998 bytes. Offline generator tests verify the pin. `src/api/update_sync.zig` decodes complete/sliced/empty/too-long responses, reuses the bounded Message/Update/User/Chat families, and rejects nonempty encrypted-message vectors. Its candidate-state helpers implement global pts/seq duplicate/gap checks; the Bot example combines them with durable effects. Channel-specific differences and secret-message processing are outside this subset.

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
