# Agents.md

Guidance for coding agents working on DiskDelta.

## Project

DiskDelta is a Rust CLI for filesystem snapshots, diffs, stale-file reports, owner/team attribution, scheduling, watch mode, and growth baselines. It stores snapshots in SQLite via `rusqlite` (bundled SQLite) and targets **Linux, macOS, and Windows**.

CI (`.github/workflows/ci.yml`) builds and tests on `ubuntu-latest`, `macos-latest`, and `windows-latest`. A change is not complete unless it is expected to pass on all three.

## Build and test

```sh
cargo build --locked --all-targets
cargo test --locked
```

Run the full test suite, not just the test you changed. Before finishing, also review the diff for platform assumptions.

## Repository layout

- `src/scanner.rs` — parallel filesystem walk, entry metadata, path normalization, snapshot writing.
- `src/store.rs` — SQLite schema, migrations, snapshot metadata, directory rollups.
- `src/owners.rs` — Unix UID/GID and Windows SID resolution, optional LDAP fallback, team maps.
- `src/stale.rs` — stale-file analysis and terminal/CSV/HTML reports.
- `src/baseline.rs` — rolling-average growth baselines grouped by directory or owner.
- `src/schedule.rs` — cron, systemd timer, and Windows Task Scheduler output.
- `src/diff.rs`, `src/exclude.rs`, `src/synth.rs` — diffs, glob excludes, synthetic trees.
- `src/main.rs` — CLI parsing and command dispatch.
- `tests/stage*.rs` — end-to-end CLI/integration tests.
- `README.md` and `DiskDeltaRoadmap.md` — user-facing behavior and roadmap.

## Cross-platform requirements

Always consider Linux, macOS, and Windows for both implementation and tests.

### Ownership and identity

- Unix scans record numeric `uid`/`gid`; Windows scans record `uid = NULL`, `gid = NULL`, and an owner `sid` (`S-1-...`).
- Do not assume `uid` exists or that `geteuid()` works outside Unix. In tests, gate Unix APIs with `#[cfg(unix)]` or derive the actual key from the database.
- Team-map lookup precedence is SID, UID, GID, account name, group name, then default. Tests that verify team mapping must use the identity the current platform actually stores:
  - Unix: `uid:<current effective uid>`
  - Windows: `sid:<SID recorded in the snapshot>`
- Remember Windows SID/name lookups may return a domain-qualified name such as `DOMAIN\user`; do not assert an exact local username in cross-platform tests.
- Avoid relying on a specific UID/GID resolving to a predictable account name across CI environments.

### Paths and filesystem behavior

- Snapshot-relative paths are stored with `/` separators, even on Windows. Use `std::path::Path` for real filesystem paths and snapshot-relative strings for database/output paths.
- Build paths with `PathBuf::join`, never string concatenation with `/`.
- Windows paths may contain backslashes, drive prefixes, and spaces. Where output escapes paths for another system (for example systemd unit files), account for backslash escaping as well as quoting.
- Do not assume case-sensitive filenames, executable permission bits, symlinks, sparse files, hardlinks, or Unix mount-point behavior are available or identical on Windows. Gate OS-specific tests/features appropriately.
- Use `std::env::temp_dir()` and unique temporary directory names in tests; clean them up via `Drop`.
- Close or avoid holding file handles before removing temp directories, especially on Windows.
- Prefer `fs::read_to_string`/UTF-8-safe handling; avoid platform default encodings and text-mode newline assumptions.

### Process and environment assumptions

- Do not depend on external commands (`ldapsearch`, shell utilities, package managers) being installed unless the test explicitly isolates or mocks them. Tests should override lookup binaries via documented environment variables where available.
- Do not assume Unix shells, `/usr/local/bin`, `$HOME`, or POSIX permissions exist on Windows. Use test fixtures and explicit flags for generated scheduler files.
- Treat timestamps, durations, and elapsed-time math as platform-independent; avoid assumptions that scans are separated by at least one second.
- Use `#[cfg(unix)]`, `#[cfg(windows)]`, and `#[cfg(not(any(unix, windows)))]` branches deliberately. If a test exercises behavior common to all platforms, keep it cross-platform rather than silently skipping it on Windows.

### Output and tests

- CLI tests should parse/check stable text markers rather than brittle absolute paths or OS-specific formatting.
- When asserting generated scripts, XML, or reports, account for platform path separators and escaping.
- Database migrations and older snapshot compatibility matter: keep `store::has_entry_column`/version migration paths working when reading databases without newer columns such as `sid`.
- Keep platform-specific code behind `cfg` modules and keep the shared abstraction (`Owner`, `OwnerCache`, store schema, report labels) consistent across platforms.

## Change checklist

1. Identify any OS-specific behavior touched (filesystem metadata, ownership, paths, scheduling, processes, time).
2. Update implementation and tests for all supported platforms, not just the host OS.
3. Run `cargo build --locked --all-targets` and `cargo test --locked`.
4. Review changed tests for accidental Unix-only assumptions (UIDs, separators, symlinks, permissions, shell commands).
5. Update `README.md` when user-visible behavior or platform support changes.
