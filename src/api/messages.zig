//! Bounded text-message requests backed by full-schema codecs.

const tl = @import("../tl/root.zig");
const api = @import("generated.zig");
const response = @import("response_tl.zig");

/// Message-bearing responses allow up to 4096 four-byte UTF-8 scalars per string.
/// Blob sizes, vector lengths and nesting retain the general decoder bounds.
pub const response_limits: response.Limits = .{ .max_string_bytes = 16 * 1024 };

const PeerReference = struct { id: i64, access_hash: i64 };
pub const InputPeer = union(enum) {
    self,
    user: PeerReference,
    chat: i64,
    channel: PeerReference,

    pub fn toTl(self: InputPeer) api.full.InputPeer {
        return switch (self) {
            .self => .{ .inputPeerSelf = .{} },
            .user => |peer| .{ .inputPeerUser = .{ .user_id = peer.id, .access_hash = peer.access_hash } },
            .chat => |id| .{ .inputPeerChat = .{ .chat_id = id } },
            .channel => |peer| .{ .inputPeerChannel = .{ .channel_id = peer.id, .access_hash = peer.access_hash } },
        };
    }

    pub fn encode(self: InputPeer, writer: *tl.Writer) response.Error!void {
        try self.toTl().encode(writer);
    }
};

pub const SendMessage = struct {
    peer: InputPeer,
    message: []const u8,
    /// Generate once per logical message and preserve across deliberate retries.
    random_id: i64,
    no_webpage: bool = false,
    silent: bool = false,

    /// The generated request borrows message text. A reply always targets the same dialog.
    pub fn query(self: SendMessage, reply_to_id: ?i32) response.Error!api.full.MessagesSendMessage {
        if (self.random_id == 0 or self.message.len == 0) return error.InvalidLength;
        if (self.message.len > response_limits.max_string_bytes) return error.LengthLimit;
        var flags: u32 = 0;
        if (self.no_webpage) flags |= 1 << 1;
        if (self.silent) flags |= 1 << 5;
        if (reply_to_id) |id| {
            if (id <= 0) return error.InvalidLength;
            flags |= 1;
        }
        return .{
            .flags = flags,
            .no_webpage = self.no_webpage,
            .silent = self.silent,
            .peer = self.peer.toTl(),
            .reply_to = if (reply_to_id) |id| .{ .inputReplyToMessage = .{
                .flags = 0,
                .reply_to_msg_id = id,
            } } else null,
            .message = self.message,
            .random_id = self.random_id,
        };
    }

    /// Input slices must stay valid during encoding. Errors leave the writer position unchanged.
    pub fn encode(self: SendMessage, writer: *tl.Writer) response.Error!void {
        try (try self.query(null)).encode(writer);
    }
};

pub const GetState = api.full.UpdatesGetState;
pub const State = api.full.UpdatesState;
pub const Updates = @import("updates.zig").Updates;
