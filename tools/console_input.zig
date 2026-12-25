//! Masked Windows edit control for interactive login. Never read stdin or the clipboard directly.
const std = @import("std");
const builtin = @import("builtin");
const Handle = *anyopaque;
const wide = std.unicode.utf8ToUtf16LeStringLiteral;

pub const Console = struct {
    pub fn init() !Console {
        if (builtin.os.tag != .windows) return error.UnsupportedConsole;
        // Keep unattended or redirected runs from opening a login prompt.
        for ([_]i32{ -10, -12 }) |id| {
            const handle = GetStdHandle(@bitCast(id)) orelse return error.UnsupportedConsole;
            var mode: u32 = undefined;
            if (GetConsoleMode(handle, &mode) == 0) return error.UnsupportedConsole;
        }
        return .{};
    }

    /// A separate opt-in for actions that outlive the disposable login probe.
    pub fn confirm(_: *Console, prompt: []const u8) !void {
        if (builtin.os.tag != .windows) return error.UnsupportedConsole;
        var label: [384]u16 = undefined;
        const size = try std.unicode.utf8ToUtf16Le(label[0 .. label.len - 1], prompt);
        label[size] = 0;
        // MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2: Enter defaults to No.
        const result = MessageBoxW(null, label[0..size :0].ptr, wide("zmtproto - Telegram"), 0x124);
        if (result == 0) return error.LoginDialogFailed;
        if (result != 6) return error.LoginCanceled;
    }

    /// Returns UTF-8 in output, preserving spaces. The caller must wipe output after use.
    pub fn read(_: *Console, prompt: []const u8, output: []u8) ![]const u8 {
        if (builtin.os.tag != .windows) return error.UnsupportedConsole;
        errdefer std.crypto.secureZero(u8, output);
        var label: [160]u16 = undefined;
        if (prompt.len >= label.len) return error.PromptTooLong;
        const len = try std.unicode.utf8ToUtf16Le(&label, prompt);
        label[len] = 0;
        var field: Field = .{ .label = label[0..len :0].ptr, .output = output };
        const result = DialogBoxParamW(null, 101, null, dialogProc, @intFromPtr(&field));
        return switch (result) {
            ok => output[0..field.used],
            cancel => error.LoginCanceled,
            else => error.LoginDialogFailed,
        };
    }
};

const Field = struct {
    label: [*:0]const u16,
    output: []u8,
    used: usize = 0,
};

const ok = 1;
const cancel = 2;
const input_id = 1002;
const field_key = wide("zmtproto.input");

fn dialogProc(hwnd: Handle, msg: u32, wparam: usize, lparam: usize) callconv(.winapi) isize {
    switch (msg) {
        0x0110 => { // WM_INITDIALOG
            const field: *Field = @ptrFromInt(lparam);
            if (SetPropW(hwnd, field_key, field) == 0 or
                SetDlgItemTextW(hwnd, 1001, field.label) == 0)
            {
                _ = EndDialog(hwnd, -1);
            }
            return 1;
        },
        0x0111 => { // WM_COMMAND
            const command: u16 = @truncate(wparam);
            if (command == cancel) return closeDialog(hwnd, cancel);
            if (command != ok) return 0;
            const raw = GetPropW(hwnd, field_key) orelse return closeDialog(hwnd, -1);
            const field: *Field = @ptrCast(@alignCast(raw));
            // Read one extra code unit beyond the largest UTF-8 budget to detect
            // oversized pastes rather than accepting a silently truncated prefix.
            var buffer: [1026]u16 = undefined;
            defer std.crypto.secureZero(u16, &buffer);
            const count = GetDlgItemTextW(hwnd, input_id, &buffer, buffer.len);
            if (count == 0) return invalid(hwnd, wide("Enter a value or press Esc to cancel."));
            const value = decodeField(buffer[0..count], field.output) catch {
                return invalid(hwnd, wide("Invalid or too long. Paste a single value and try again."));
            };
            field.used = value.len;
            return closeDialog(hwnd, ok);
        },
        0x0010 => return closeDialog(hwnd, cancel), // WM_CLOSE
        0x0002 => { // WM_DESTROY
            _ = RemovePropW(hwnd, field_key);
            return 0;
        },
        else => return 0,
    }
}

fn invalid(hwnd: Handle, message: [*:0]const u16) isize {
    _ = SetDlgItemTextW(hwnd, input_id, wide(""));
    _ = SetDlgItemTextW(hwnd, 1003, message);
    return 1;
}

fn closeDialog(hwnd: Handle, result: isize) isize {
    _ = SetDlgItemTextW(hwnd, input_id, wide(""));
    _ = EndDialog(hwnd, result);
    return 1;
}

extern "user32" fn MessageBoxW(owner: ?Handle, text: [*:0]const u16, title: [*:0]const u16, style: u32) callconv(.winapi) i32;
extern "kernel32" fn GetStdHandle(id: u32) callconv(.winapi) ?Handle;
extern "kernel32" fn GetConsoleMode(handle: Handle, mode: *u32) callconv(.winapi) i32;
extern "user32" fn DialogBoxParamW(
    module: ?Handle,
    resource: usize,
    owner: ?Handle,
    callback: *const @TypeOf(dialogProc),
    param: usize,
) callconv(.winapi) isize;
extern "user32" fn EndDialog(hwnd: Handle, result: isize) callconv(.winapi) i32;
extern "user32" fn SetPropW(hwnd: Handle, name: [*:0]const u16, value: Handle) callconv(.winapi) i32;
extern "user32" fn GetPropW(hwnd: Handle, name: [*:0]const u16) callconv(.winapi) ?Handle;
extern "user32" fn RemovePropW(hwnd: Handle, name: [*:0]const u16) callconv(.winapi) ?Handle;
extern "user32" fn GetDlgItemTextW(
    hwnd: Handle,
    id: i32,
    value: [*]u16,
    size: i32,
) callconv(.winapi) u32;
extern "user32" fn SetDlgItemTextW(
    hwnd: Handle,
    id: i32,
    value: [*:0]const u16,
) callconv(.winapi) i32;

fn decodeField(content: []const u16, output: []u8) ![]const u8 {
    errdefer std.crypto.secureZero(u8, output);
    var chars = std.unicode.Utf16LeIterator.init(content);
    var used: usize = 0;
    while (try chars.nextCodepoint()) |cp| {
        if (cp < 0x20 or (cp >= 0x7f and cp <= 0x9f)) return error.InvalidInputCharacter;
        const size = try std.unicode.utf8CodepointSequenceLength(cp);
        if (size > output.len - used) return error.InputTooLong;
        used += try std.unicode.utf8Encode(cp, output[used..]);
    }
    return output[0..used];
}

test "dialog accepts a pasted app hash without a line terminator and rejects overflow" {
    var output: [32]u8 = undefined;
    const value = "0123456789abcdef0123456789abcdef";
    try std.testing.expectEqualStrings(value, try decodeField(wide(value), &output));
    try std.testing.expectError(error.InputTooLong, decodeField(wide(value ++ "0"), &output));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &output);
}

test "input preserves spaces, combining characters and surrogate pairs at exact capacity" {
    const value = "  e\u{301} \u{4e2d}\u{1d11e} ";
    var output: [value.len]u8 = undefined;
    try std.testing.expectEqualStrings(value, try decodeField(wide(value), &output));
    try std.testing.expectEqualStrings("", try decodeField(wide(""), output[0..0]));
}

test "input rejects controls including embedded NUL" {
    var output: [16]u8 = undefined;
    for ([_][]const u16{
        wide("a\x00b"),
        wide("a\x03b"),
        wide("a\tb"),
        wide("a\r\nb"),
        wide("\x7f"),
        wide("\u{85}"),
    }) |line| {
        try std.testing.expectError(error.InvalidInputCharacter, decodeField(line, &output));
    }
}

test "input rejects malformed UTF-16 and wipes partial UTF-8 on overflow" {
    var output: [4]u8 = @splat(0xaa);
    var malformed = wide("ax").*;
    malformed[1] = std.mem.nativeToLittle(u16, 0xd800);
    try std.testing.expectError(error.DanglingSurrogateHalf, decodeField(&malformed, &output));
    try std.testing.expectEqualSlices(u8, &@as([4]u8, @splat(0)), &output);

    const too_long = wide("a\u{1d11e}");
    try std.testing.expectError(error.InputTooLong, decodeField(too_long, &output));
    try std.testing.expectEqualSlices(u8, &@as([4]u8, @splat(0)), &output);
}
