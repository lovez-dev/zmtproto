# Session API index

[Start a client](README.md#start-a-client) with `zmtproto_mox.Runtime` and use
`&runtime.session` on the creating thread. For signatures and result types, see
[Session](src/client/session.zig) and the [module exports](src/mox.zig).

**User** means a regular Telegram account. **Bot** means a bot account. **Both** means
the SDK accepts either account type. Telegram still checks access and permissions.
**Any** also covers setup or cleanup without a signed-in account.

- Serialize calls. Keep inputs unchanged until return. Copy borrowed slices and vectors
  before reusing `output`. A callback can run during an RPC. Copy event data and queue
  work for after the callback to avoid `NotificationReentry`.
- Check returned booleans, including `false`. After a timeout, callback failure or
  `SendOutcomeUnknown`, reconcile a write before retrying. A missing receipt can still
  mean Telegram applied the change.

## Connection and authorization

[Session lifecycle](README.md#account-session-and-text-events) ·
[Network options](README.md#proxy-connections-and-ipv6) ·
[RPC diagnostics](README.md#rpc-diagnostics) ·
[User login](README.md#existing-user-accounts)

| Methods | Account | Usage |
| --- | --- | --- |
| `init` | Any | For a caller-owned loop, initialize in final storage. Runtime does this for you. |
| `setNetwork` | Any | Configure while idle. Settings survive reconnects and closure. |
| `now` | Any | Use this clock for absolute `until` deadlines in monotonic nanoseconds. |
| `identity` | Any | Get the verified account or `null` when unavailable. |
| `lastRpcFailure` | Any | Copy the optional diagnostic before the next operation or shutdown. |
| `connectBot`, `restoreBot` | Bot | Authorize with credentials or verify a saved authorization. |
| `connectUser` | User | Begin login and inspect the returned challenge or authorization. |
| `signIn`, `checkPassword` | User | Submit the code or password for the current challenge. |
| `restoreUser` | User | Recheck a saved identity with matching connection metadata. |
| `botSnapshot` | Bot | Copy authorization for protected storage. Clear the copy after use. |
| `userSnapshot` | User | Save the user authorization securely and clear the copy. |
| `logOutUser` | User | Remove stored authorization only on success. Always close afterward. |
| `close` | Any | Disconnect without logout. On error retain storage and loop, then retry cleanup. |

## Updates and recovery

[Routing events](README.md#routing-events) ·
[Event handlers](#event-handlers) ·
[Media and deletion events](README.md#media-and-deletion-events) ·
[Manual polling](README.md#account-session-and-text-events) ·
[Recovery](README.md#following-global-and-channel-updates-across-disconnects)

| Methods | Account | Usage |
| --- | --- | --- |
| `startUpdates` | Both | Obtain a baseline for manual polling. Manage your own cursor and gaps. |
| `poll` | Both | Process one frame. Returns an envelope count or `null` on idle timeout. |
| `heartbeat` | Both | Send a ping. Only one may be pending. |
| `follow` | Both | Drive heartbeats, bounded reconnects and global or watched channel recovery. `CursorInUse` means another writer holds the directory lock. Retry after it stops. |

For managed recovery, use a private single-writer cursor directory per account. Users
must supply `user_init`. Keep handlers idempotent. A failed callback leaves its page
uncommitted. Close after a stream error. Recovery does not replay business requests.
An optional `FollowOptions.progress` callback receives `progress_context` and
a copy of `FollowStats` after catch-up and each sent heartbeat. It runs on
the owner thread and must not call back into the session.
`heartbeats` counts pings sent by this call. `pongs` counts validated replies
received during the call, including replies to an earlier pending ping.

### Event handlers

Set fields on [`events.Handlers`](src/client/events.zig) directly or pass
`dispatcher.handlers()` to the runtime. Middleware receives a pointer to
[`dispatch.Event`](src/client/dispatch.zig). A route matches only when the event
supplies every requested filter. An empty filter accepts all subscribed events.

| Handler | Event tag | Available filters | Delivery |
| --- | --- | --- | --- |
| `on_updates` | `.updates` | None | Original envelope before typed filtering. It can contain duplicates. |
| `on_difference` | `.difference` | None | Account recovery page before typed events. |
| `on_channel_difference` | `.channel_difference` | Peer | Watched channel ID and recovery page before typed events. |
| `on_text` | `.text` | Peer, sender, direction, edited, command | New or edited text. The sender may be absent. |
| `on_media` | `.media` | Peer, sender, direction, edited | Includes the caption. Copy any download source before returning. |
| `on_delete` | `.delete` | Peer for channels only | Copy the message IDs. Account deletions omit the dialog. |
| `on_service` | `.service` | Peer, sender, direction, edited | Inspect `action` for group changes, pins and other [service messages](README.md#service-messages). |
| `on_chat_action` | `.chat_action` | Peer, sender | [Typing, uploads and other activity](README.md#receiving-chat-actions). Check the optional thread ID. |
| `on_member` | `.member` | Peer, sender (actor) | [Participant changes](README.md#member-changes-and-join-requests) for a chat or channel. The affected user is `user_id`. |
| `on_join_request` | `.join_request` | Peer, sender for individual requests | A Bot application event or a pending count snapshot. No implicit approval. |
| `on_reaction` | `.reaction` | Peer, sender for actor changes | Replace snapshots and counts when repeated. |
| `on_read` | `.read` | Peer, direction | Inclusive read boundary. Inbox is incoming and outbox is outgoing. |
| `on_draft` | `.draft` | Peer | An empty draft clears the previous snapshot. |
| `on_callback` | `.callback` | Sender, peer for message buttons | Bot button query. Treat payload bytes as untrusted input. |
| `on_inline_query` | `.inline_query` | Sender | Bot inline query. Queue the response using its query ID. |
| `on_poll` | `.poll` | Peer for results, sender for votes | Results may omit the peer. Votes identify the voter. |

Use raw pages for information omitted by typed events. Applying the same change
from both callbacks can duplicate side effects. During gap recovery, `follow`
can deliver chat actions, Bot queries and unwatched channel events without their
original envelope. Register typed handlers for those events.

## Profiles, peers and contacts

[Lookups](README.md#profile-username-and-conversation-reads) ·
[Account settings](README.md#account-settings-and-devices) ·
[Contacts](README.md#contacts-membership-and-permissions)

| Methods | Account | Usage |
| --- | --- | --- |
| `getMe` | Both | Read the verified profile. Its strings borrow `output`. |
| `resolveUsername` | Both | Resolve a name or @handle. The peer owns its account-specific hash. |
| `resolveBotSender` | Bot | Resolve a private sender ID even when the update lacks a user table. |
| `updateProfile` | User | Change only supplied fields. |
| `checkUsername`, `updateUsername` | User | Check or set a name. Updating to empty clears it. |
| `uploadProfilePhotoFile` | User | Upload and set a JPEG. Keep the source open and unchanged. |
| `uploadProfilePhoto`, `setProfilePhoto` | User | Use an uploaded file or a previous photo. |
| `getPrivacy`, `setPrivacy` | User | Read or replace all ordered rules for one key. |
| `getDevices`, `revokeDevice` | User | List sessions or revoke one other session by hash. |
| `getContacts`, `searchContacts` | User | List saved contacts or search Telegram's directory. |
| `addContact`, `deleteContacts` | User | Add one or remove up to 100 entries. Chats remain. |

## Dialogs, folders and drafts

[Dialog pagination](README.md#profile-username-and-conversation-reads) ·
[Folders](README.md#archive-pins-and-chat-folders) · [Drafts](README.md#text-drafts)

| Methods | Account | Usage |
| --- | --- | --- |
| `getDialogs` | User | Page with `nextOffset()`. The first page can include extra pins. |
| `archiveDialogs` | User | Move 1–100 chats into or out of the archive. |
| `toggleDialogPin`, `getPinnedDialogs` | User | Set a chat pin or list main or archive pins. |
| `reorderPinnedDialogs` | User | Reorder pins without unpinning omitted chats. |
| `getDialogFilters`, `reorderDialogFilters` | User | List folders or submit the tab order. |
| `updateDialogFilter`, `deleteDialogFilter` | User | Create, fully replace or delete a folder. |
| `saveDraft`, `clearDraft` | User | Save nonempty text or explicitly clear a chat or topic draft. |
| `getAllDrafts` | User | Receive drafts through `on_updates` and `on_draft`. |

## Reading messages and managing notifications

[History](README.md#profile-username-and-conversation-reads) ·
[Search and replies](README.md#message-lookup-search-and-replies) ·
[Read state and alerts](README.md#read-boundaries-unread-markers-and-notifications)

| Methods | Account | Usage |
| --- | --- | --- |
| `getMessages` | Both | Fetch 1–100 IDs. Match by ID since results can be partial or unordered. |
| `getHistory` | User | Page toward older IDs without marking messages read. |
| `searchMessages` | User | Search one chat. Keep the query separate from `output` across pages. |
| `getReplies` | User | For linked comments, target the original post and set `discussion_id`. |
| `readHistory` | User | Mark incoming messages through a positive ID, inclusive. |
| `readDiscussion` | User | Mark one thread. For comments use the linked group and its IDs. |
| `markDialogUnread` | User | Toggle the manual reminder independently of the read boundary. |
| `readMentions`, `readReactions` | User | Clear indicators. A positive offset means work remains. |
| `getNotifySettings` | User | Read chat or topic overrides. Sound strings borrow `output`. |
| `updateNotifySettings` | User | Send overrides together. The SDK skips null fields. |

## Sending and editing messages

[Text](README.md#account-session-and-text-events) ·
[Formatting](README.md#formatted-text-and-inline-keyboards) ·
[Message operations](README.md#replies-edits-forwarding-and-deletion) ·
[Reactions and pins](README.md#reactions-pins-and-chat-actions)

| Methods | Account | Usage |
| --- | --- | --- |
| `sendText`, `replyText` | Both | Send or reply in one chat. Use a nonzero random ID per send. |
| `sendRichText` | Both | Use UTF-16 entity offsets. Only bots can attach inline keyboards. |
| `editMessage` | Both | Replace text or a caption. Only bots can edit keyboards. |
| `forwardMessages` | Both | Supply a random ID per message. The receipt owns IDs in input order. |
| `deleteMessages` | Both | Choose scope explicitly. Account scope spans all non-channel dialogs. |
| `sendReaction` | Both | Replace ordinary reactions or clear them with an empty selection. |
| `refreshReactions` | User | Request snapshots via handlers. Telegram may omit IDs. |
| `getMessageReactions` | User | Page through visible senders. The offset borrows `output`. |
| `pinMessage`, `unpinMessage` | Both | `local_only` pinning requires a user in a private chat. |
| `sendChatAction` | Both | Send a transient status once. Refresh or cancel explicitly. |

## Polls, scheduling and bot interactions

[Polls and scheduling](README.md#polls-and-scheduled-text) ·
[Bot handlers and menus](README.md#bot-queries-and-command-menus)

| Methods | Account | Usage |
| --- | --- | --- |
| `sendPoll`, `closePoll` | Both | Get a message ID on send. Use the server poll to close. |
| `sendVote` | User | Send opaque option bytes or an empty list to withdraw. |
| `refreshPoll` | User | Receive results through `on_poll` or `on_updates`. |
| `scheduleText` | User | Supply Unix seconds at least 15 seconds ahead. Omit the keyboard. |
| `getScheduledHistory` | User | Read the queue. Scheduled IDs can change on publication. |
| `sendScheduledMessages`, `deleteScheduledMessages` | User | Publish now or cancel by queue ID. |
| `answerCallback`, `answerInline` | Bot | Copy the query ID and answer after the handler returns. |
| `getBotCommands`, `setBotCommands`, `resetBotCommands` | Bot | Read, replace or clear a menu. |

## Media transfers

[Sending and downloading](README.md#session-media-transfers) ·
[Transfer state](README.md#resumable-file-transfers)

| Methods | Account | Usage |
| --- | --- | --- |
| `sendPhoto`, `sendDocument` | Both | Match the item kind to the method. |
| `sendVoice`, `sendVideo` | Both | Supply prepared Ogg Opus or MP4 with playback metadata. |
| `sendAlbum` | Both | Group 2–10 items excluding voice notes. Receipt IDs follow input order. |
| `downloadMedia` | Both | Keep source metadata alive. For a queued download, use `Source.copy` inside `on_media`. Choose the local filename yourself. |

Keep files open and unchanged until return. Use a private state directory per logical
transfer. Resume with the same inputs, metadata and destination. The caller closes
files and directory handles.

## Groups, channels and forums

[Membership and rights](README.md#contacts-membership-and-permissions) ·
[Topics and administration](README.md#forum-topics-and-group-administration)

| Methods | Account | Usage |
| --- | --- | --- |
| `getChatInfo` | Both | Read full chat details, including visible basic group participants. |
| `getMembers`, `getMember` | Both | Page through channel or supergroup members or inspect one. |
| `checkInvite` | User | Preview a private invitation without joining. |
| `exportInvite` | Both | Create a private link. Keep the result out of logs. |
| `joinChannel`, `joinInvite` | User | Inspect the outcome. Only `.joined` confirms membership. |
| `leaveChat` | Both | Leave as the current account. |
| `editAdmin`, `restrictMember` | Both | Replace admin rights or set an explicit restriction. |
| `setDefaultPermissions` | Both | Replace default restrictions. True forbids an action. |
| `getForumTopics` | User | Read one filtered page of topics. |
| `createForumTopic`, `editForumTopic` | Both | Create with a random ID or edit chosen fields. |
| `deleteForumTopic` | Both | Delete a non-General topic and its history. Inspect the offset. |
| `getJoinRequests` | User | Page through pending applicants. |
| `decideJoinRequest` | Both | Approve or reject one applicant. |
| `getAdminLog` | User | Read events newest first. Continue with the last event ID as `max_id`. |
