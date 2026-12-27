//! Shared, strictly framed RPC receipts. Ordering metadata is never a cursor commit.
const zmt = @import("zmtproto");
const full = zmt.api.full;

pub fn boolean(body: []const u8) !bool {
    var reader: zmt.tl.Reader = .{ .input = body };
    const result = try full.readValue(bool, &reader, .{});
    try reader.finish();
    return result;
}

pub fn affectedMessages(body: []const u8) !full.MessagesAffectedMessages {
    return affected(full.MessagesAffectedMessages, body);
}

pub fn affectedHistory(body: []const u8) !full.MessagesAffectedHistory {
    const result = try affected(full.MessagesAffectedHistory, body);
    if (result.offset < 0) return error.InvalidOffset;
    return result;
}

fn affected(comptime T: type, body: []const u8) !T {
    const result = try T.decode(body, .{});
    if (result.pts < 0 or result.pts_count < 0 or result.pts_count > result.pts)
        return error.InvalidAffectedPts;
    return result;
}
