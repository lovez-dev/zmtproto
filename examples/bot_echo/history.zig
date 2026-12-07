//! Transactional bridge between bounded ID scans and the encrypted bot snapshot.
//! Add `history: State = .{}` to Snapshot and encode/decode it in the SAME atomic
//! checkpoint as updates, flow dedup and uncertain sends. Save after begin and
//! each apply; publish the candidate only after Store.save succeeds. Never send
//! while a page callback is running. RPC deadlines belong to Client.call.

const std = @import("std");
const zmt = @import("zmtproto");
const history = zmt.history;

pub const State = history.State;
pub const Bounds = history.Bounds;
pub const Page = history.Page;
pub const Request = history.Request;

/// Mutates only a candidate with value-owned history/updates/flow fields. Even
/// callback/cancellation errors leave it unchanged. Flow copies message text and
/// retains its existing dedup, queue, random IDs and unknown-delivery state.
/// Returning true completes recovery. A finished scan with a qts gap retains
/// its checkpoint for authoritative difference catchup. Persist before publishing.
pub fn apply(candidate: anytype, io: std.Io, page: Page) !bool {
    try io.checkCancel();
    const old = candidate.updates orelse return error.MissingUpdateState;
    if (!candidate.history.active) return error.NoHistoryRequest;
    if (!std.meta.eql(old, candidate.history.old)) return error.HistoryCursorChanged;
    // A channel scan cannot justify replacing the account-wide updates cursor.
    // Channel owners must commit their own pts after State.advance completes.
    if (candidate.history.bounds.scope == .channel)
        return error.ChannelRecoveryRequiresChannelCursor;
    var next_candidate = candidate.*;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&next_candidate));
    const done = try next_candidate.history.advance(page);

    var users = page.users.iterator();
    while (try users.next()) |user| {
        try io.checkCancel();
        next_candidate.flow.learn(user);
    }
    // The full schema validates service messages. The configured echo application
    // intentionally produces no effects for service, media or deleted messages.
    var items = page.messages.iterator();
    var scratch: [64 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    while (try items.next()) |item| {
        try io.checkCancel();
        if (item != .message) continue;
        const message = try history.updateMessage(item, &scratch);
        try next_candidate.flow.message(io, message);
    }
    try io.checkCancel();
    if (done) {
        // History cannot resolve an ambiguous send. Its queue and uncertain bit
        // survive this assignment; only correlated server evidence may clear it.
        var mixed = next_candidate.history.baseline;
        mixed.qts = old.qts;
        next_candidate.updates = mixed;
        if (mixed.qts == next_candidate.history.baseline.qts) {
            next_candidate.history.clear();
        } else {
            next_candidate.history.old = mixed;
        }
    }
    candidate.* = next_candidate;
    return done and !candidate.history.active;
}

/// Apply one borrowed difference within this call. A cloned snapshot keeps all
/// callbacks transactional; no response views survive publication or failure.
/// Clear the finished checkpoint only after a final full state proves the target.
pub fn qtsDifference(candidate: anytype, io: std.Io, value: zmt.api.update_sync.Difference) !bool {
    try io.checkCancel();
    const old = candidate.updates orelse return error.MissingUpdateState;
    if (!candidate.history.finished()) return error.NoHistoryRequest;
    _ = try candidate.history.next();
    if (candidate.history.bounds.scope == .channel)
        return error.ChannelRecoveryRequiresChannelCursor;
    if (!std.meta.eql(old, candidate.history.old)) return error.HistoryCursorChanged;
    const target = candidate.history.baseline.qts;
    switch (value) {
        .too_long => return error.DifferenceTooLong,
        // differenceEmpty has no authoritative qts, even after a target slice.
        .empty => return error.NoProgress,
        .complete, .slice => |page| {
            try zmt.api.update_sync.validate(page.state);
            if (page.state.pts < old.pts or page.state.qts < old.qts or
                page.state.date < old.date or
                (value == .complete and page.state.seq < old.seq))
                return error.RegressingUpdateState;
            const progressed = page.state.pts > old.pts or page.state.qts > old.qts or
                page.state.date > old.date or
                (value == .complete and page.state.seq > old.seq);
            if (!progressed and (value == .slice or page.state.qts < target))
                return error.NoProgress;
        },
    }
    var next = candidate.*;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&next));
    const final = try next.difference(io, value);
    try io.checkCancel();
    const current = next.updates.?;
    const done = final and current.qts >= target;
    if (done) {
        next.history.clear();
    } else {
        next.history.old = current;
        next.history.baseline.pts = @max(next.history.baseline.pts, current.pts);
        next.history.baseline.date = @max(next.history.baseline.date, current.date);
        next.history.baseline.seq = @max(next.history.baseline.seq, current.seq);
    }
    candidate.* = next;
    return done;
}

test {
    _ = @import("qts_test.zig");
    _ = @import("history_test.zig");
}
