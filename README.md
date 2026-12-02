# DiskDelta

Fast filesystem snapshots that answer what grew, what is stale, and who owns it.

This is the Stage 0 feasibility spike from [DiskDeltaRoadmap.md](DiskDeltaRoadmap.md): a small
parallel scanner built on `jwalk`, with an optional SQLite snapshot store.

## Usage

Print one tab-separated line per entry:

```sh
cargo run --release -- <directory>
```

Output is tab-separated on stdout:

```
path	size_bytes	accessed_unix_seconds
src/main.rs	16260	1796174450
```

Write the same scan to a SQLite snapshot instead:

```sh
cargo run --release -- <directory> --db /tmp/diskdelta.db
```

```text
snapshot #1 written to /tmp/diskdelta.db
  entries:   643
  bytes:     178.3 MB (186925630 bytes)
  errors:    0
  elapsed:   0.01s (60601 entries/s)
  db size:   76.0 KB (121 bytes/entry)
  peak RSS:  3.0 MB
```

The summary reports files/sec, peak RSS, and database size, which are the Stage 0 exit
measurements. Directories are included with their own metadata size. Entries that cannot be read
are logged and counted rather than aborting the scan, and symlinks are recorded without being
followed.

## SQLite schema

Each `--db` scan appends one row to `snapshot` and one row per filesystem entry to `entry`. The
whole scan is written in a single transaction, so an interrupted scan leaves no partial snapshot.
The database uses WAL mode with `synchronous = NORMAL`; the WAL is checkpointed after the scan so
the reported size covers the complete snapshot.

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
    path        TEXT NOT NULL,
    kind        INTEGER NOT NULL,  -- 0 file, 1 dir, 2 symlink, 3 other
    size        INTEGER NOT NULL,  -- apparent bytes
    mtime       INTEGER,           -- unix seconds
    atime       INTEGER,           -- unix seconds
    uid         INTEGER,           -- unix only
    gid         INTEGER            -- unix only
);
```

Example queries:

```sh
sqlite3 /tmp/diskdelta.db 'SELECT id, entry_count, total_bytes FROM snapshot;'
sqlite3 /tmp/diskdelta.db \
  'SELECT path, size FROM entry WHERE snapshot_id = 1 ORDER BY size DESC LIMIT 10;'
```

The schema is intentionally flat for the spike. Directory rollups, indexes for the diff command,
and format migrations come later in the roadmap.

## Notes and limitations

- Paths are stored as UTF-8 text, so non-UTF-8 filenames are lossy. A blob or platform-specific
  encoding is a later decision.
- Hardlink deduplication, allocated-vs-apparent (sparse file) sizes, mount boundaries, excludes,
  and the writer-thread batching described in Stage 1 are not implemented yet.
- SQLite was chosen for the spike; the Stage 1 decision still compares it against Parquet +
  DuckDB on a 10M-file tree.
