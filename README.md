# DiskDelta

Fast filesystem snapshots that answer what grew, what is stale, and who owns it.

This is the Stage 0 feasibility spike from [DiskDeltaRoadmap.md](DiskDeltaRoadmap.md): a small parallel scanner built on `jwalk`.

## Usage

```sh
cargo run --release -- <directory>
```

Output is tab-separated on stdout, one line per entry:

```
path	size_bytes	accessed_unix_seconds
src/main.rs	2735	1796076827
```

Directories are included with their own metadata size. The summary (entry count, total bytes, error count) goes to stderr. Entries that cannot be read are logged and skipped rather than aborting the scan, and symlinks are recorded without being followed.
