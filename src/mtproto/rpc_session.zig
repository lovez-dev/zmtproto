//! Transactional composition of authenticated session validation and RPC correlation.

const client = @import("client_session.zig");
const rpc = @import("rpc.zig");
const encrypted = @import("encrypted.zig");

pub const Error = client.Error || rpc.Error;
pub const Event = struct {
    message: client.Event,
    response: ?rpc.Response = null,
};

/// Serialize calls on one instance. Keys, plaintext buffers, transport operations,
/// and monotonic clock ticks belong to the caller. No automatic resend is performed.
pub fn State(comptime replay_capacity: usize, comptime sent_capacity: usize, comptime ack_capacity: usize, comptime request_capacity: usize) type {
    return struct {
        const Self = @This();
        pub const Session = client.State(replay_capacity, sent_capacity, ack_capacity);
        pub const Requests = rpc.Tracker(request_capacity);

        session: Session,
        requests: Requests,

        pub fn init(session_id: u64, salt: u64, server_time: u32, local_now: client.Time) Error!Self {
            return .{
                .session = try Session.init(session_id, salt, server_time, local_now),
                .requests = try Requests.init(),
            };
        }

        /// Allocates a content-related header and registers its local deadline atomically.
        /// Encode and reserve transport capacity before this call when possible. If a
        /// send cannot be submitted, cancel its local wait and abandon the session:
        /// discarding a header would leave a content-sequence gap. An accepted send
        /// keeps its buffers alive until terminal I/O completion. Cancellation of the
        /// local wait never changes these transport or sequencing obligations.
        pub fn allocateRequest(self: *Self, local_now: client.Time, monotonic_now: u64, deadline: u64) Error!encrypted.Header {
            var next_session = self.session;
            var next_requests = self.requests;
            const header = try next_session.allocateSend(local_now, true);
            try next_requests.register(header.message_id.value, deadline, monotonic_now);
            self.session = next_session;
            self.requests = next_requests;
            return header;
        }

        /// Validates the entire authenticated packet, then correlates RPC replies.
        /// Both state machines commit together; any error preserves both. Scratch,
        /// output, state, and plaintext storage must be disjoint. Ignore scratch and
        /// output on error. Returned messages and outcomes borrow view.body until
        /// the caller overwrites its plaintext.
        /// Service and API-update events have response=null; unmatched RPCs are still ACKed normally.
        pub fn receiveAuthenticated(self: *Self, view: encrypted.View, local_now: client.Time, monotonic_now: u64, scratch: []client.Event, output: []Event) Error![]Event {
            return self.receiveAuthenticatedWithStorage(view, local_now, monotonic_now, &.{}, scratch, output);
        }

        /// Expanded payloads retain storage until every returned event is consumed.
        pub fn receiveAuthenticatedWithStorage(self: *Self, view: encrypted.View, local_now: client.Time, monotonic_now: u64, storage: []u8, scratch: []client.Event, output: []Event) Error![]Event {
            var next_session = self.session;
            var next_requests = self.requests;
            const messages = try next_session.receiveAuthenticatedWithStorage(view, local_now, storage, scratch);
            if (output.len < messages.len) return error.EventCapacity;
            for (messages, output[0..messages.len]) |message, *event| {
                event.* = .{ .message = message };
                if (message.message == .rpc_result) {
                    const result = message.message.rpc_result;
                    event.response = try next_requests.accept(result.request_message_id, result.result, monotonic_now);
                }
            }
            self.session = next_session;
            self.requests = next_requests;
            return output[0..messages.len];
        }

        /// Only removes a local wait. It does not cancel I/O or remote execution.
        pub fn cancel(self: *Self, request_id: u64, monotonic_now: u64) Error!void {
            try self.requests.cancel(request_id, monotonic_now);
        }

        /// Returns the IDs of local waits that have expired. They are not resent.
        pub fn expire(self: *Self, monotonic_now: u64, output: []u64) Error![]u64 {
            return self.requests.expire(monotonic_now, output);
        }

        pub fn nextDeadline(self: *const Self) ?u64 {
            return self.requests.nextDeadline();
        }

        pub fn pendingCount(self: *const Self) usize {
            return self.requests.pendingCount();
        }
    };
}
