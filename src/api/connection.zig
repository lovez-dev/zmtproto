//! Minimal API connection initialization for the pinned schema layer.

const tl = @import("../tl/root.zig");

pub const layer: i32 = 238;
pub const max_metadata_bytes = 256;
const invoke_with_layer: u32 = 0xda9b0d0d;
const init_connection: u32 = 0xc1cd5ea9;

pub const Init = struct {
    api_id: i32,
    device_model: []const u8,
    system_version: []const u8,
    /// Defaults to the SDK version. Applications can supply their own release string.
    app_version: []const u8 = @import("../root.zig").version,
    system_lang_code: []const u8 = "en",
    lang_pack: []const u8 = "",
    lang_code: []const u8 = "en",

    /// Wrap a boxed API request in invokeWithLayer(initConnection(query)). The
    /// query must provide encode(*tl.Writer) and returns its usual result type
    /// on the wire. Proxy and JSON parameters are omitted. Metadata only needs
    /// to remain valid for this call. Discard the output on any encoding error.
    pub fn encode(self: Init, writer: *tl.Writer, query: anytype) @import("response_tl.zig").Error!void {
        const metadata = [_][]const u8{
            self.device_model,     self.system_version, self.app_version,
            self.system_lang_code, self.lang_pack,      self.lang_code,
        };
        if (self.api_id <= 0) return error.InvalidLength;
        for (metadata) |value| if (value.len > max_metadata_bytes) return error.LengthLimit;

        try writer.writeInt(u32, invoke_with_layer);
        try writer.writeInt(i32, layer);
        try writer.writeInt(u32, init_connection);
        try writer.writeInt(u32, 0);
        try writer.writeInt(i32, self.api_id);
        for (metadata) |value| try writer.writeString(value);
        try query.encode(writer);
    }
};
