# zmtproto

An allocation-free library foundation for Telegram MTProto 2.0. It provides bounded TL primitives, authentication-key exchange TL types, Abridged and Intermediate framing, session and message-ID state, unencrypted envelopes, and an optional completion-driven TCP adapter for `mox_io`.

The crypto module includes SHA-1/SHA-256, AES-256-IGE, RSA_PAD and public-key fingerprints, `pq` factorization bounded to unsigned 64-bit inputs, checked DH using Telegram's published prime, and handshake/MTProto 2.0 key derivation. Fixed vectors cover the cryptographic operations independently of the socket backend.

The client handshake negotiates a permanent authorization key, and the message codec handles authenticated MTProto 2.0 encrypted envelopes. The bounded client session tracks replay, sequence numbers, and service acknowledgments. The opt-in probe exercises anonymous auth-key negotiation and encrypted ping/pong against a production DC.

## Installation

Use Zig 0.14.1; the build checks this exact compiler version. The default core tests need no external dependency or network. Enabling `-Dwith-mox=true` fetches the pinned `lovez-dev/mox` dependency if it is not already cached.

## Usage

Encode a TL body, wrap it in a plain MTProto envelope, then frame it for the Intermediate transport:

```zig
const zmtproto = @import("zmtproto");

var body_storage: [8]u8 = undefined;
var writer: zmtproto.tl.Writer = .{ .output = &body_storage };
try writer.writeInt(u32, 0x12345678);
try writer.writeInt(u32, 42);
const body = try writer.written();

var envelope_storage: [28]u8 = undefined;
const envelope = try zmtproto.mtproto.plain_envelope.encode(.{
    .message_id = .{ .value = 0x0000000100000004 },
    .body = body,
}, &envelope_storage);

var frame_storage: [64]u8 = undefined;
const frame = try zmtproto.transport.intermediate.encodeFrame(
    envelope,
    &frame_storage,
    1024,
);
```

See the [API reference](docs/api.md) for codecs, supported updates, session handling, buffer lifetimes and transport integration.

To run the persistent private-text Bot example after configuring the environment:

```sh
zig build run-bot-echo -Dwith-mox=true -Doptimize=ReleaseSafe -- --listen
```

Use `--echo` with `ZMTPROTO_ALLOWED_USER_ID` set to enable replies to one test user. See [Bot usage](docs/usage.md) for configuration, bounded runs, shutdown and delivery limits.

On Windows, `scripts/run-bot.ps1 -Echo` loads the local ignored `out/bot-test.env` and starts the example, saving encrypted recovery state under the user's local application data. Direct executable use requires `ZMTPROTO_STATE_DIR` or `--state-dir`. The example restores authorization, reconnects, and fills supported private-text update gaps; unknown send outcomes are retained without automatic resubmission.

### Anonymous production auth-key probe (opt-in)

An explicitly built and invoked probe can request a permanent MTProto auth key without account credentials. It connects over raw TCP/Abridged transport to the fixed production main DC 2 endpoint `149.154.167.51:443`, and performs only the auth-key handshake. It does not submit an API request, log in a user, create bot authorization, or use an API ID or token. Creating an auth key is not equivalent to user authorization, and the resulting secret must still be protected by the caller.

Both opt-in flags are required; the probe is not built or run by ordinary `zig build test`:

```sh
zig build build-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
zig build run-auth-key-probe -Dwith-mox=true -Dwith-auth-probe=true
```

To continue on the same connection with a bounded encrypted ping/pong exchange:

```sh
zig build run-encrypted-ping-probe -Dwith-mox=true -Dwith-auth-probe=true
```

The ping probe uses a fresh random session, checks the authenticated reply and both pong correlation IDs, and sends any required service acknowledgments. It does not authenticate an account or call an API method.

Both run steps make a live connection to Telegram production. Each uses bounded I/O and handshake attempts. The ping probe retries only a correlated salt rejection and stops on a message-time rejection or a failed send. Trust is limited to the pinned official main-DC RSA key. The probe clears the negotiated key during cleanup and keeps it in memory for the lifetime of the connection.

### Bot authorization and self-query probe (opt-in)

The bot probe performs `auth.importBotAuthorization` followed by `users.getUsers([inputUserSelf])` on a production main DC. It defaults to DC 2; set `ZMTPROTO_DC` to a main DC ID from 1 through 5 to select another endpoint. A 303 authorization error reports a validated numeric migration target; rerun with that DC selected. Both requests use `invokeWithoutUpdates`; the first also initializes the connection with the pinned API layer. It verifies that both replies identify the same bot. It sends no messages and persists no key or session.

Configure `ZMTPROTO_API_ID`, `ZMTPROTO_API_HASH`, and `ZMTPROTO_BOT_TOKEN` in the local process environment. Credentials are validated before opening a connection. Keep these values out of source files and command arguments. Then run:

```sh
zig build run-bot-self-probe -Dwith-mox=true -Dwith-auth-probe=true -Doptimize=ReleaseSafe
```

The bot probe has a 15-second deadline and at most 16 incoming packets per authorization/query request, a 4096-byte frame limit, and 16384 bytes of expansion storage. Gzip expansion verifies checksums, limits the total expanded bytes per packet, and allows at most two nested wrappers. It stops on salt/time rejection, DC migration, other RPC errors, unsupported service messages, or a failed send. It does not reconnect or resend. Diagnostics print error names, phase, and numeric RPC error codes only; reply bodies and credentials are not logged. Probe-owned plaintext, copied credentials, and key storage are erased during cleanup. Environment credentials remain controlled by the parent process; close or clear that environment after use.

## Testing

Run the dependency-free protocol tests with:

```sh
zig build test
```

Run the optional `mox_io` TCP loopback integration test with:

```sh
zig build test -Dwith-mox=true
```

Check deterministic API generation with:

```sh
zig build check-generated test-codegen
```

Compilation and offline tests use no credentials and make no production connection:

```sh
zig build build-auth-key-probe test-auth-probe-offline -Dwith-mox=true -Dwith-auth-probe=true
```

Use `-Doptimize=ReleaseSafe` to run these checks with safety-checked optimization. Production probes are opt-in and are not run by the test steps.

The [Offline checks workflow](.github/workflows/offline.yml) runs core tests and generated-code checks on native Linux, Windows, and macOS runners in Debug and ReleaseSafe with Zig 0.14.1. It also checks owned Zig source formatting and parses the PowerShell launcher without executing it. Run the formatting check locally with:

```sh
zig fmt --check build.zig build.zig.zon src tests tools examples --exclude src/api/generated.zig
```

Use **Run workflow** with `with_mox` enabled to add ReleaseSafe loopback tests, socket-free probe tests, and compilation of the Bot and auth-key probe examples on all three platforms. These checks use no credentials and make no Telegram connection. Runner setup downloads the toolchain, and optional mox builds may fetch the pinned dependency; the workflow does not enforce network isolation. Zig build caches are not restored or saved by the workflow.

## License

[MIT](LICENSE)
