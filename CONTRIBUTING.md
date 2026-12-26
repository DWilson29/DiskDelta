# Contributing to DiskDelta

Thanks for helping improve DiskDelta. Bug reports, documentation fixes, and focused pull requests
are all welcome.

## Getting started

Requirements: a recent stable Rust toolchain. No system SQLite is needed; `rusqlite` builds its
bundled copy.

```sh
cargo build --locked --all-targets
cargo test --locked
```

Before opening a pull request, run both commands. If you changed formatting, `cargo fmt` keeps
the diff clean. The project does not currently require nightly Rust.

## Cross-platform expectations

CI builds and tests on Linux, macOS, and Windows. A change is not complete until it is expected
to pass on all three:

- Do not assume Unix-only APIs or permissions exist. Gate `geteuid`, symlinks, hardlinks, sparse
  files, and mount-point behavior with `#[cfg(unix)]` or handle them portably.
- Use `std::path::Path`/`PathBuf` for real filesystem paths and `/` separators for
  snapshot-relative strings. Never concatenate paths with `/`.
- Snapshot paths are relative to the scan root; tests should compare relative paths and stable
  output markers rather than absolute host paths.
- Ownership differs by platform: Unix records numeric `uid`/`gid`, Windows records a `sid`.
  Tests that map owners to teams must use the identity the current platform actually stores.
- Avoid depending on external commands (`ldapsearch`, shell utilities) unless a test mocks or
  overrides them via the documented environment variable.
- Use `std::env::temp_dir()` with a unique directory name and clean it up with `Drop`. Close
  database connections and file handles before removal, especially on Windows.
- Keep timestamps, durations, and elapsed-time assertions tolerant; scans in a test may finish
  within the same second.

See `Agents.md` for the full checklist used by maintainers.

## Tests

- Put unit tests in the module they cover (`#[cfg(test)] mod tests`).
- Put CLI/integration tests in `tests/stageN.rs` matching the roadmap stage they exercise.
- Add a regression test for every bug fix and a small test for new branches or parsing logic.
- Prefer hand-built fixtures with known exact answers for edge cases (hardlinks, sparse files,
  symlink loops, empty directories, moves, migration versions).
- Property tests for aggregation live in `src/store.rs`; keep them deterministic (fixed seeds) so
  failures are reproducible.

## Design and compatibility

- SQLite schema changes must bump `store::SCHEMA_VERSION`, migrate older databases in place where
  possible, and keep read-only older snapshots reportable. `store::has_entry_column` and the
  version-migration tests are the compatibility path.
- Do not break existing CLI flags or database files without documenting the change and a
  migration path.
- Prefer the standard library or an existing dependency over adding a new crate. If a dependency
  is necessary, explain why in the pull request.
- Keep changes focused. Update `README.md` when user-visible behavior, CLI output, or platform
  support changes, and update `DiskDeltaRoadmap.md` only when a stage milestone is actually met.
- Follow the existing structure: scanner and store stay shared across platforms; OS-specific code
  sits behind `cfg` modules.

## Reporting issues

Include the DiskDelta version (`diskdelta --help` or `Cargo.toml`), operating system, filesystem
type if relevant, the command you ran, and the full error output. For snapshot bugs, a minimal
reproduction using `diskdelta gen` is ideal. Do not attach real filenames or owner names you
cannot share; a synthetic fixture is usually enough.

## Pull requests

- Keep each pull request to one concern, with a short description of behavior changed and testing
  performed.
- Confirm `cargo build --locked --all-targets` and `cargo test --locked` pass, and note any
  platform you could not test on.
- By submitting a pull request you agree that your contribution is licensed under
  `GPL-3.0-only`, the same license as the project (see `LICENSE`).
