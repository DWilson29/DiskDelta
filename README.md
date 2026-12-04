# DiskDelta

Fast filesystem snapshots that answer what grew, what is stale, and who owns it.

This repository is now at the **Stage 1 POC** from [DiskDeltaRoadmap.md](DiskDeltaRoadmap.md):
a parallel streaming scanner, a SQLite snapshot store, `scan` and `diff` commands, and a
synthetic tree generator for fixtures.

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

Example summary:

```text
snapshot #2 written to snapshots.db
  entries:   102000
  bytes:     60.2 GB (64668294706 bytes)
  errors:    0
  elapsed:   0.81s (126525 entries/s)
  db size:   13.7 MB (141 bytes/entry)
  peak RSS:  29.9 MB
```

The summary is the Stage 0/1 measurement surface: throughput, database size per entry, and
peak RSS.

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
- Each entry records path, kind, apparent size, mtime, atime, and UID/GID.
- Paths are stored **relative to the snapshot root** and normalized to `/` separators, with
  `"."` for the root. This lets snapshots of the same tree taken under different mount points
  still diff correctly.
- The walker pushes fixed-size batches through a bounded `sync_channel` to a dedicated writer
  thread that owns the SQLite connection. With the default batch size of 2048 and a queue depth
  of 16 batches, at most roughly 32k entries are buffered, so peak memory stays flat as the tree
  grows.
- Symlinks are recorded without being followed (jwalk's `follow_links` stays off).
- Unreadable or vanished entries are counted and logged, not fatal.
- If the database lives inside the scanned tree, the database, WAL, SHM, and journal files are
  skipped.

## Snapshot format

Each `scan --out` appends one row to `snapshot` and one row per filesystem entry to `entry`.
A snapshot is written in one transaction, so an interrupted scan leaves no partial snapshot.
The database uses WAL mode and is checkpointed after the scan so the reported size covers the
complete snapshot. `PRAGMA user_version` is the format version (currently `2`).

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
  'SELECT path, size FROM entry WHERE snapshot_id = 1 ORDER BY size DESC LIMIT 10;'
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
- symlinks recorded without following;
- diffing snapshots of the same relative tree under different roots;
- CLI smoke tests for `scan` and `diff`.

## Stage 1 status

Implemented:

- Streaming parallel scanner with a dedicated writer thread and bounded queue.
- `scan` command (SQLite snapshot or TSV).
- `diff` command (tree and flat CSV, snapshot-id selection).
- Synthetic tree generator.
- Unit and integration tests.

Still open in Stage 1:

- **Storage-format decision.** SQLite is the current store. The roadmap calls for a benchmark
  against Parquet + DuckDB on a 10M-file tree, then a written decision with measured write
  throughput, bytes per million files, diff time, and multi-snapshot query behavior. That
  comparison and write-up have not been done yet.
- **Scale validation.** The design is bounded-memory, but this build has been sanity-checked on
  a ~100k-entry fixture, not yet on 10M or 50M trees.
- **Synthetic ownership.** The generator creates files as the current user; varied ownership
  needs root/chown.

Stage 2 hardening is intentionally not started yet: hardlink deduplication, allocated-vs-apparent
sizes for sparse files, mount-boundary control, excludes, stored per-directory rollups, and richer
snapshot metadata.

## Notes and limitations

- Paths are stored as UTF-8 text, so non-UTF-8 filenames are lossy.
- `atime` is recorded but may be unreliable on `relatime`/`noatime` mounts; stale-data reporting
  (Stage 3) must detect and explain this rather than silently mislabeling live data.
- The diff loads entries for both snapshots to aggregate them. That is fine at POC scale; Stage 2
  stores rollups so diffs do not re-aggregate millions of rows.
- Owner resolution to names, teams, and stable display labels is Stage 3.
