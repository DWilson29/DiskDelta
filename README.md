# DiskDelta

Fast filesystem snapshots that answer what grew, what is stale, and who owns it.

This repository has completed the **Stage 2 scanner-hardening** work from
[DiskDeltaRoadmap.md](DiskDeltaRoadmap.md): a parallel streaming scanner with hardlink
deduplication, sparse-file accounting, mount-boundary control, glob excludes, and non-fatal
error handling. The Stage 1 `scan`, `diff`, and `gen` commands are all still here.
Implementation notes and test coverage are recorded in
[STAGE2_SCANNER_HARDENING.md](STAGE2_SCANNER_HARDENING.md).

New to Rust? [STAGE1_EXPLAINED.md](STAGE1_EXPLAINED.md) walks through the Stage 1 changes and
the language features they use.

## Build

```sh
cargo build --release
# binary: target/release/diskdelta
```

## Usage

### `scan`

Write a snapshot of a tree to SQLite:

```sh
diskdelta scan /data/share --out snapshots.db
```

Append another snapshot to the same database later:

```sh
diskdelta scan /data/share --out snapshots.db
```

Without `--out`, `scan` prints one tab-separated line per entry instead:

```sh
diskdelta scan /data/share | head
# path    size_bytes    accessed_unix_seconds
```

Options:

| Option | Meaning |
|---|---|
| `--out <path>`, `-o`, `--db` | Snapshot database to append to |
| `--threads <n>` | Size of the traversal rayon pool |
| `--batch <n>` | Entries per writer batch (default 2048) |
| `--exclude <glob>` | Skip matching paths; repeatable (see below) |
| `--cross-mounts` | Walk onto other filesystems (default: stay on the root filesystem) |

Exclude patterns use shell-style globs. A pattern without `/` matches a file name at any
depth, so `--exclude '*.tmp'` and `--exclude node_modules` work as expected. A pattern with
`/` is anchored at the scan root, for example `--exclude 'data/cache/**'`. Directories that
match are pruned before their children are read, so an excluded subtree costs nothing.

Example summary:

```text
snapshot #2 written to snapshots.db
  entries:   102000
  bytes:     60.2 GB (64668294706 bytes)
  allocated: 58.1 GB (62387621888 bytes on disk)
  errors:    0
  hardlinks: 24 duplicate links collapsed
  elapsed:   0.81s (126525 entries/s)
  db size:   13.7 MB (141 bytes/entry)
  peak RSS:  29.9 MB
```

The summary is the measurement surface: throughput, database size per entry, peak RSS,
apparent versus allocated bytes, and how many hardlinks or mount points were collapsed.

### `diff`

Compare the newest snapshot in each database:

```sh
diskdelta diff before.db after.db
```

Compare two snapshots inside one database by id:

```sh
diskdelta diff snapshots.db snapshots.db --old-id 1 --new-id 2
```

```text
old: snapshot #1  root=/data/share  scanned_at=1796356361
new: snapshot #2  root=/data/share  scanned_at=1796356366
total: 60.2 GB -> 60.3 GB (+32.0 MB)

    +32.0 MB  .  (60.2 GB -> 60.3 GB)
      +32.0 MB  d000007  (1.8 GB -> 1.9 GB)
        +32.0 MB  d000062  (209.0 MB -> 241.0 MB)
          +32.0 MB  d000503  (23.4 MB -> 55.4 MB)
```

Directories are ranked by growth of the files **directly inside them**, not by cumulative
subtree totals. Cumulative totals always put a parent ahead of its children, which would hide
the specific directory where the bytes landed. Ancestors are still printed as context with
their cumulative totals.

Options:

| Option | Meaning |
|---|---|
| `--old-id <n>`, `--new-id <n>` | Select snapshots by id (default: newest in each db) |
| `--top <n>` | Number of changed directories to select (default 20, `0` = unlimited) |
| `--flat` | Emit CSV instead of a tree |

Flat CSV columns:

```csv
path,old_bytes,new_bytes,delta_bytes
```

Flat output is sorted by cumulative directory growth; snapshot metadata goes to stderr so
stdout stays machine-readable.

### `gen`

Generate a synthetic fixture tree with a realistic shape: many small files, a long tail of
large files, and a branching directory hierarchy.

```sh
diskdelta gen /tmp/diskdelta-tree --files 1M --depth 6 --seed 42
```

| Option | Meaning |
|---|---|
| `--files <n>` | Number of files to create (required) |
| `--depth <n>` | Maximum directory depth (default 6) |
| `--seed <n>` | Deterministic PRNG seed (default 42) |
| `--max-size <bytes>` | Cap for the largest files (default 64 MB) |
| `--force` | Allow generation into a non-empty directory |

Counts and sizes accept `k`, `M`, `G`, and `T` suffixes (powers of 1000). File contents are not
written; each file is sized with `set_len`, which is fast and sufficient for metadata scanning.
Files are created as the current user. To exercise multiple owners, chown the tree or run the
generator as a user that can do so; the scanner records whatever UID/GID the filesystem reports.

## How the scanner works

- Traversal uses `jwalk`, which reads directories in parallel on a rayon pool.
- Each entry records path, kind, apparent size, allocated size, mtime, atime, and UID/GID.
- Paths are stored **relative to the snapshot root** and normalized to `/` separators, with
  `"."` for the root. This lets snapshots of the same tree taken under different mount points
  still diff correctly.
- The walker pushes fixed-size batches through a bounded `sync_channel` to a dedicated writer
  thread that owns the SQLite connection. With the default batch size of 2048 and a queue depth
  of 16 batches, at most roughly 32k entries are buffered, so peak memory stays flat as the tree
  grows.
- Metadata is collected on the walker's rayon workers and passed to the writer through jwalk
  client state, so each entry is statted once.
- **Hidden files and directories are included.** Excludes are the only mechanism that skips
  entries.
- **Hardlinks are counted once per `(device, inode)` pair.** The first link visited keeps the
  full size; later links are still recorded as paths but contribute zero bytes. Only inodes with
  `nlink > 1` enter the tracking set, so memory scales with the number of hardlinks rather than
  the number of files.
- **Symlinks are recorded without being followed.** A link that points at an ancestor is stored
  as a symlink entry and never descended into, so symlink cycles cannot loop the walk.
- **Sparse files keep apparent and allocated size separately.** Apparent size is
  `metadata.len()`; allocated size is `st_blocks * 512` on Unix. On platforms without an
  allocated-size API the scanner falls back to apparent size rather than reporting a misleading
  zero.
- **Mount boundaries are respected by default.** A directory whose device differs from the scan
  root is recorded but its children are not read. Pass `--cross-mounts` to cross; when crossing,
  the scanner keeps a directory-identity set to detect and skip cycles.
- Unreadable or vanished entries are counted and logged, not fatal.
- If the database lives inside the scanned tree, the database, WAL, SHM, and journal files are
  skipped.

## Snapshot format

Each `scan --out` appends one row to `snapshot` and one row per filesystem entry to `entry`.
A snapshot is written in one transaction, so an interrupted scan leaves no partial snapshot.
The database uses WAL mode and is checkpointed after the scan so the reported size covers the
complete snapshot. `PRAGMA user_version` is the format version (currently `3`). Version 2
databases are migrated in place by adding the `allocated` column with default `0`.

```sql
CREATE TABLE snapshot (
    id           INTEGER PRIMARY KEY,
    root         TEXT NOT NULL,
    scanned_at   INTEGER NOT NULL,  -- unix seconds
    host         TEXT,
    tool_version TEXT NOT NULL,
    duration_ms  INTEGER NOT NULL,
    entry_count  INTEGER NOT NULL,
    total_bytes  INTEGER NOT NULL,
    error_count  INTEGER NOT NULL
);

CREATE TABLE entry (
    snapshot_id INTEGER NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,      -- relative to root, "." for root, "/" separators
    kind        INTEGER NOT NULL,   -- 0 file, 1 dir, 2 symlink, 3 other
    size        INTEGER NOT NULL,   -- apparent bytes
    allocated   INTEGER NOT NULL,   -- allocated bytes (st_blocks * 512 on Unix)
    mtime       INTEGER,            -- unix seconds
    atime       INTEGER,            -- unix seconds
    uid         INTEGER,            -- unix only
    gid         INTEGER             -- unix only
);

CREATE INDEX entry_snapshot_path ON entry(snapshot_id, path);
```

Useful queries:

```sh
sqlite3 snapshots.db 'SELECT id, root, entry_count, total_bytes FROM snapshot;'
sqlite3 snapshots.db \
  'SELECT path, size, allocated FROM entry WHERE snapshot_id = 1 ORDER BY size DESC LIMIT 10;'
```

## Diff semantics

- Entries are aggregated into per-directory totals at diff time. `own` is the size of entries
  directly inside a directory; `totals` includes all descendants.
- A directory's cumulative total does **not** include its own inode metadata size; that size is
  counted in its parent, matching the snapshot's flat entry sum.
- Directories present in only one snapshot are handled as added or removed.
- Empty directories and directories with no changed entries still appear when relevant.

## Tests

```sh
cargo test
```

Coverage includes:

- directory rollup and empty-directory handling;
- added, removed, and grown directories;
- top-selection and tree rendering;
- CSV escaping;
- synthetic generation;
- end-to-end scan + diff with the database inside the scanned tree;
- mtime, atime, and UID/GID recorded per entry;
- symlinks recorded without following, including self/parent cycles;
- diffing snapshots of the same relative tree under different roots;
- hidden files being included by default;
- glob excludes pruning files and directory subtrees;
- hardlinks counted once per device;
- sparse files recording apparent and allocated sizes separately;
- permission-denied directories counted without aborting the scan;
- multi-batch streaming through the bounded writer queue;
- schema migration from format version 2 to 3;
- CLI smoke tests for `scan` and `diff`.

## Stage 2 scanner hardening

Implemented from the roadmap's "Scanner hardening" checklist:

| Requirement | Implementation |
|---|---|
| Bounded memory | Fixed-size batches over a bounded `sync_channel`; only hardlinked inodes and (when crossing mounts) directory identities are tracked. |
| Hardlinks | Each `(device, inode)` with `nlink > 1` is counted once; duplicate paths record zero bytes. |
| Symlinks and cycles | Links are recorded without being followed, so symlink cycles cannot loop the walk. When `--cross-mounts` is enabled, repeated directory identities are pruned. |
| Sparse files | `entry.size` is apparent bytes; `entry.allocated` is `st_blocks * 512` on Unix. |
| Mount boundaries | The default stays on the root filesystem; `--cross-mounts` opts in. |
| Errors | Permission-denied and vanished entries are logged, counted, and omitted; the scan continues. |
| Excludes | Repeatable `--exclude` globs, matched against names or root-relative paths and pruned before descent. |

Still open in Stage 1/Stage 2 outside scanner hardening:

- **Storage-format decision.** SQLite is the current store. The roadmap calls for a benchmark
  against Parquet + DuckDB on a 10M-file tree, then a written decision with measured write
  throughput, bytes per million files, diff time, and multi-snapshot query behavior. That
  comparison and write-up have not been done yet.
- **Scale validation.** The design is bounded-memory, but this build has been sanity-checked on
  small fixtures, not yet on 10M or 50M trees. See
  [STAGE1_SCALE_TESTING.md](STAGE1_SCALE_TESTING.md).
- **Synthetic ownership.** The generator creates files as the current user; varied ownership
  needs root/chown.
- **Stored per-directory rollups and richer snapshot metadata.** These are the remaining Stage 2
  snapshot-format items; diffs still aggregate entries at diff time.

## Notes and limitations

- Paths are stored as UTF-8 text, so non-UTF-8 filenames are lossy.
- `atime` is recorded but may be unreliable on `relatime`/`noatime` mounts; stale-data reporting
  (Stage 3) must detect and explain this rather than silently mislabeling live data.
- With hardlinks, the first path the walk visits receives the bytes and later links get zero. This
  matches `du`, but which path "owns" the bytes can vary between runs.
- Allocated size is only measured directly on Unix. Other platforms fall back to apparent size.
- Mount-boundary detection compares device IDs, so it is enforced on Unix. On other platforms the
  option is accepted but cannot distinguish volumes.
- The diff loads entries for both snapshots to aggregate them. That is fine at POC scale; stored
  rollups are still a Stage 2 follow-up so diffs do not re-aggregate millions of rows.
- Owner resolution to names, teams, and stable display labels is Stage 3.
