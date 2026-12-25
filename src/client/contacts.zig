//! Validated high-level requests and bounded decoders for contact operations.
const std = @import("std");
const zmt = @import("zmtproto");
const api = zmt.api;
const full = api.full;
const peers = @import("peers.zig");

pub const List = @FieldType(full.ContactsContacts, "contacts");
const max_response_bytes = 16 * 1024 * 1024;
const max_vector_items: u32 = 100_000;
const decode_limits: api.ResponseLimits = .{
    .max_string_bytes = 1 * 1024 * 1024,
    .max_blob_bytes = 1 * 1024 * 1024,
    .max_vector_items = max_vector_items,
};

/// Decodes the full contacts response; NotModified and negative saved counts are rejected.
/// Returned vectors borrow `body`, which must remain alive and unchanged.
pub fn decodeList(body: []const u8) !List {
    if (body.len > max_response_bytes) return error.ContactResponseTooLarge;
    const decoded = try full.ContactsContacts.decode(body, decode_limits);
    const value = switch (decoded) {
        .contacts => |contacts| contacts,
        .contactsNotModified => return error.IncompleteContactsList,
    };
    if (value.saved_count < 0) return error.InvalidSavedCount;
    return value;
}

pub const Search = struct {
    query: []const u8,
    limit: i32 = 50,

    pub fn request(self: Search) !full.ContactsSearch {
        try validateText(self.query, 256, true);
        if (self.limit < 1 or self.limit > 100) return error.InvalidContactSearchLimit;
        return .{ .flags = 0, .q = self.query, .limit = self.limit };
    }
};

/// Returned vectors borrow `body`, which must remain alive and unchanged.
pub fn decodeSearch(body: []const u8) !full.ContactsFound {
    if (body.len > max_response_bytes) return error.ContactResponseTooLarge;
    return full.ContactsFound.decode(body, decode_limits);
}

pub const Add = struct {
    user: api.messages.InputPeer,
    first_name: []const u8,
    last_name: []const u8 = "",
    phone: []const u8 = "",

    pub fn request(self: Add, own_id: i64) !full.ContactsAddContact {
        if (own_id <= 0) return error.InvalidAccountId;
        try validateText(self.first_name, 256, true);
        try validateText(self.last_name, 256, false);
        try validateText(self.phone, 64, false);
        if (self.user != .user or self.user.user.id == own_id) return error.InvalidUser;
        const user = try peers.inputUser(self.user);
        return .{
            .flags = 0,
            .id = user,
            .first_name = self.first_name,
            .last_name = self.last_name,
            .phone = self.phone,
        };
    }
};

/// The returned vector borrows `storage`; keep it alive through TL encoding.
pub fn deleteRequest(
    users: []const api.messages.InputPeer,
    own_id: i64,
    storage: *[100]full.InputUser,
) !full.ContactsDeleteContacts {
    if (own_id <= 0) return error.InvalidAccountId;
    if (users.len == 0 or users.len > storage.len) return error.InvalidContactCount;
    for (users, 0..) |peer, index| {
        if (peer != .user or peer.user.id == own_id) return error.InvalidUser;
        for (users[0..index]) |previous| {
            if (previous.user.id == peer.user.id) return error.DuplicateContact;
        }
        storage[index] = try peers.inputUser(peer);
    }
    return .{ .id = try full.Vector(full.InputUser).fromSlice(storage[0..users.len], .{}) };
}

fn validateText(value: []const u8, max_bytes: usize, required: bool) !void {
    if ((required and value.len == 0) or value.len > max_bytes) return error.InvalidContactText;
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidUtf8;
}

test "contact requests validate bounds, UTF-8 and account scope" {
    const user: api.messages.InputPeer = .{ .user = .{ .id = 7, .access_hash = -9 } };
    const added = try (Add{ .user = user, .first_name = "Ada" }).request(8);
    try std.testing.expectEqual(@as(i64, 7), added.id.inputUser.user_id);
    try std.testing.expect(!added.add_phone_privacy_exception);
    const add: Add = .{ .user = user, .first_name = "Ada" };
    try std.testing.expectError(error.InvalidAccountId, add.request(0));
    try std.testing.expectError(error.InvalidUser, add.request(7));
    try std.testing.expectError(
        error.InvalidContactText,
        (Add{ .user = user, .first_name = "" }).request(8),
    );
    try std.testing.expectError(
        error.InvalidUtf8,
        (Add{ .user = user, .first_name = &.{0xff} }).request(8),
    );
    try std.testing.expectError(error.InvalidContactSearchLimit, (Search{
        .query = "Ada",
        .limit = 0,
    }).request());
    try std.testing.expectError(error.InvalidContactText, (Search{ .query = "" }).request());
}

test "delete request enforces count, user kind, self and uniqueness" {
    var storage: [100]full.InputUser = undefined;
    const first: api.messages.InputPeer = .{ .user = .{ .id = 7, .access_hash = 10 } };
    const second: api.messages.InputPeer = .{ .user = .{ .id = 9, .access_hash = 11 } };
    const request = try deleteRequest(&.{ first, second }, 8, &storage);
    try std.testing.expectEqual(@as(u32, 2), request.id.count);
    try std.testing.expectError(error.InvalidContactCount, deleteRequest(&.{}, 8, &storage));
    try std.testing.expectError(
        error.DuplicateContact,
        deleteRequest(&.{ first, first }, 8, &storage),
    );
    try std.testing.expectError(error.InvalidUser, deleteRequest(&.{first}, 7, &storage));
    try std.testing.expectError(error.InvalidUser, deleteRequest(&.{.self}, 8, &storage));
    try std.testing.expectError(error.InvalidUser, deleteRequest(&.{.{ .chat = 4 }}, 8, &storage));
}

fn encodeContacts(body: []u8, saved_count: i32) ![]const u8 {
    var writer: zmt.tl.Writer = .{ .output = body };
    try writer.writeInt(u32, 0xeae87e42);
    try writer.writeVectorHeader(0);
    try writer.writeInt(i32, saved_count);
    try writer.writeVectorHeader(0);
    return writer.written();
}

test "contact decoders reject incomplete and invalid result variants" {
    var body: [64]u8 = undefined;
    const valid = try encodeContacts(&body, 0);
    try std.testing.expectEqual(@as(u32, 0), (try decodeList(valid)).contacts.count);
    try std.testing.expectError(error.InvalidSavedCount, decodeList(try encodeContacts(&body, -1)));
    const not_modified = [_]u8{ 0xd2, 0xa9, 0x4b, 0xb7 };
    try std.testing.expectError(error.IncompleteContactsList, decodeList(&not_modified));
    try std.testing.expectError(error.UnexpectedConstructor, decodeSearch(&not_modified));
}
