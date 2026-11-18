const mox = @import("mox_io");
const zmtproto = @import("zmtproto");
const abridged = zmtproto.transport.abridged;
const intermediate = zmtproto.transport.intermediate;

pub const Kind = enum { abridged, intermediate };
pub const Error = error{FrameTooLarge} || abridged.Error || intermediate.Error || mox.Error;

/// A thin completion-driven TCP adapter. The caller owns Loop, buffers, and poll/completion handling.
/// Completion records must be passed to the matching mox_io complete method before reuse or close.
pub fn Connection(comptime Loop: type) type {
    return struct {
        const Self = @This();
        const Tcp = mox.net.Tcp(Loop);

        tcp: Tcp,
        kind: Kind,
        marker_sent: bool = false,

        pub fn init(loop: *Loop, handle: mox.types.Handle, kind: Kind) Self {
            return .{ .tcp = .{ .loop = loop, .handle = handle }, .kind = kind };
        }

        /// Frames and submits one payload. Keep payload and scratch unchanged until its completion.
        /// The returned OpId is valid until its terminal completion is consumed.
        /// Payload and scratch must not overlap. A successful first submission commits the marker.
        pub fn sendPayload(
            self: *Self,
            payload: []const u8,
            scratch: []u8,
            options: mox.types.SubmitOptions,
        ) Error!mox.types.OpId {
            const prefix: usize = if (self.marker_sent) 0 else switch (self.kind) {
                .abridged => abridged.marker.len,
                .intermediate => intermediate.marker.len,
            };
            if (scratch.len < prefix) return error.FrameTooLarge;

            const frame = switch (self.kind) {
                .abridged => try abridged.encodeFrame(payload, scratch[prefix..], abridged.default_max_frame_bytes),
                .intermediate => try intermediate.encodeFrame(payload, scratch[prefix..], intermediate.default_max_frame_bytes),
            };
            if (prefix != 0) switch (self.kind) {
                .abridged => @memcpy(scratch[0..prefix], &abridged.marker),
                .intermediate => @memcpy(scratch[0..prefix], &intermediate.marker),
            };
            const bytes = scratch[0 .. prefix + frame.len];
            const id = try self.tcp.sendAll(bytes, options);
            self.marker_sent = true;
            return id;
        }

        /// Submits a raw receive into caller storage. Frame accumulation remains the caller's job.
        pub fn recv(self: *Self, output: []u8, options: mox.types.SubmitOptions) Error!mox.types.OpId {
            return self.tcp.recv(output, options);
        }

        pub fn recvExact(self: *Self, output: []u8, options: mox.types.SubmitOptions) Error!mox.types.OpId {
            return self.tcp.recvExact(output, options);
        }

        pub fn close(self: *Self, mode: mox.types.CloseMode, tag: usize) Error!void {
            return self.tcp.close(mode, tag);
        }
    };
}
