//! Bounded text-message requests and selected Updates objects for layer 232.

const tl = @import("../tl/root.zig");
const api = @import("generated.zig");

const PeerReference = struct { id: i64, access_hash: i64 };
pub const InputPeer = union(enum) {
    self,
    user: PeerReference,
    chat: i64,
    channel: PeerReference,

    pub fn encode(self: InputPeer, writer: *tl.Writer) tl.Error!void {
        switch (self) {
            .self => try writer.writeInt(u32, api.constructor_ids.inputPeerSelf),
            .chat => |id| {
                try writer.writeInt(u32, api.constructor_ids.inputPeerChat);
                try writer.writeInt(i64, id);
            },
            inline .user, .channel => |value, tag| {
                try writer.writeInt(u32, if (tag == .user) api.constructor_ids.inputPeerUser else api.constructor_ids.inputPeerChannel);
                try writer.writeInt(i64, value.id);
                try writer.writeInt(i64, value.access_hash);
            },
        }
    }
};

pub const SendMessage = struct {
    peer: InputPeer,
    message: []const u8,
    /// Generate once per logical message and preserve across deliberate retries.
    random_id: i64,
    no_webpage: bool = false,
    silent: bool = false,

    /// Text-only subset: reply markup, scheduling, paid and rich messages omitted.
    /// Input slices must remain valid during encoding; discard output on error.
    pub fn encode(self: SendMessage, writer: *tl.Writer) tl.Error!void {
        if (self.random_id == 0 or self.message.len == 0) return error.InvalidLength;
        if (self.message.len > 16384) return error.LengthLimit;
        const flags: u32 = (if (self.no_webpage) @as(u32, 2) else 0) | (if (self.silent) @as(u32, 32) else 0);
        try writer.writeInt(u32, api.constructor_ids.@"messages.sendMessage");
        try writer.writeInt(u32, flags);
        try self.peer.encode(writer);
        try writer.writeString(self.message);
        try writer.writeInt(i64, self.random_id);
    }
};

pub const GetState = struct {
    pub fn encode(_: GetState, writer: *tl.Writer) tl.Error!void {
        try writer.writeInt(u32, api.constructor_ids.@"updates.getState");
    }
};

pub const State = struct {
    pts: i32,
    qts: i32,
    date: i32,
    seq: i32,
    unread_count: i32,

    pub fn decode(body: []const u8) tl.Error!State {
        var reader: tl.Reader = .{ .input = body };
        const value = try decodePrefix(&reader);
        try reader.finish();
        return value;
    }

    pub fn decodePrefix(reader: *tl.Reader) tl.Error!State {
        var next = reader.*;
        if (try next.readInt(u32) != api.constructor_ids.@"updates.state") return error.UnexpectedConstructor;
        const value: State = .{
            .pts = try next.readInt(i32),
            .qts = try next.readInt(i32),
            .date = try next.readInt(i32),
            .seq = try next.readInt(i32),
            .unread_count = try next.readInt(i32),
        };
        reader.* = next;
        return value;
    }
};

pub const Updates = @import("updates.zig").Updates;
