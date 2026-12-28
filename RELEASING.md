# Release verification

Use a clean checkout of the candidate commit. Record the full commit ID,
Zig version, target, optimization mode and run URLs with each result.
Keep the verification record outside the source tree. Mark skipped tests,
cached runs and unavailable platforms explicitly.

## Review the candidate

- Compare the public API, exhaustive event switches, supported Telegram layer
  and checkpoint readers with the previous candidate. Document incompatible
  changes and downgrade steps in [CHANGELOG.md](CHANGELOG.md).
- Check that the intended version and compiler requirement match
  [build.zig.zon](build.zig.zon) and the [installation guide](README.md#installation).
  Verify the generated codecs against the [pinned schema](schema/provenance.md).
- Inspect the diff and the files in the distributed package. Exclude account
  data, private conversations, environment files, credentials, logs and local
  build output. Keep both MIT licenses. Run
  `git ls-files --cached --ignored --exclude-from=.gitignore` locally.
  Expect no output. Also inspect files with custom names that the ignore
  rules cannot identify.

## Reproduce the offline checks

Use [Offline checks](.github/workflows/offline.yml) for the platform matrix
and exact build steps. Confirm that the run targets the candidate commit.
Check Linux, Windows, Intel macOS and Apple Silicon separately. Inspect the
job steps for skipped or cancelled work. The Linux job installs an archive,
exercises the two account roles and runs the same native loopback suite.

Run the [schema comparison](.github/workflows/upstream-schema.yml) for the
candidate. It only runs automatically for certain paths and on a schedule.
Inspect reported layer differences even if the comparison passed.

Run the longer local checks from the repository root.

```sh
zig build test-soak -Dwith-mox=true -Dsoak-rounds=100 -j2
zig build bench-runtime -Dwith-mox=true -Doptimize=safe -j2
```

The soak must finish all 100 rounds. Compare repeated benchmark runs with
the previous candidate on the same host under similar load. Record the
range of elapsed times for 80,000 text callbacks and 200,000 encoded
requests. Measure process memory separately from static type sizes.

## Verify public installation

1. In a fresh directory, copy only `build.zig`, `consumer.zig` and `core.zig`
   from [examples/consumer](examples/consumer). Omit its local path manifest.
2. Replace `<commit>` with the full candidate ID and run the commands below.
   Compare the resulting package hash with the hash from the archived SDK
   step for the same commit. Both builds use only the local package directory.

```sh
zig fetch --pkg-dir packages --save=zmtproto 'https://github.com/lovez-dev/zmtproto/archive/<commit>.tar.gz'
zig build test --system packages -Doptimize=safe -j2
zig build test --system packages -Dcore-only=true -Doptimize=safe -j2
```

Check that the installed API index matches the public session methods and
event routes. Retain the exact URL and verified hash for consumers.

## Check live behavior separately

Use only an account and operations approved for the run. Review the
[read-only listener](examples/user_follow.zig) and its configuration in the
[recovery guide](README.md#following-global-and-channel-updates-across-disconnects).
Run a single listener per profile. Keep the existing login and cursors.
For a 24-hour observation, pass `--duration 86400 --progress` with the appropriate
profile option. Record the binary's source commit before starting.

- Verify restore, heartbeat progress, salt rotations, reconnect attempts,
  recoveries and any timeout or mismatch stages. Capture the actual exit
  status and elapsed time. An interrupted run gives partial coverage.
- Sample working set, private memory and handles during the run. Check
  growth after warm-up and around recovery. Keep only anonymous counts.
- Use encrypted loopback for writes unless live writes are explicitly
  approved. List unverified account types, operations and network conditions
  alongside the results. Never include raw updates or authorization state.

## Decide whether to publish

Resolve failures and explain any missing evidence. Recheck affected behavior
after fixes, including changes to packaging or release metadata. Verify that
the proposed tag, package version, changelog and tested commit agree before
publishing. Include installation instructions, compatibility notes and known
limitations in the release notes.
