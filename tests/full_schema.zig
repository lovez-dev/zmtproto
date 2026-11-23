const std = @import("std");
const zmt = @import("zmtproto");
const options = @import("full_schema_options");

test "full-schema codecs reject truncated IDs and compile their encoders" {
    @setEvalBranchQuota(1000000);
    var checked: usize = 0;
    inline for (@typeInfo(zmt.api.full).@"struct".decls, 0..) |declaration, index| {
        if (comptime index % options.shard_count != options.shard_index) continue;
        const T = @field(zmt.api.full, declaration.name);
        if (comptime @TypeOf(T) != type) continue;
        try std.testing.expectError(error.EndOfInput, T.decode("", .{}));
        var bytes: [1]u8 = undefined;
        var writer: zmt.tl.Writer = .{ .output = &bytes };
        const candidate: ?T = T.decode("", .{}) catch null;
        if (candidate) |value| try value.encode(&writer);
        checked += 1;
    }
    try std.testing.expect(checked != 0);
}
