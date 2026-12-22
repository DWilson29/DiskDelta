---
tags:
  - project
  - llmgenerated
project_status: current
---

## Project B: DiskDelta

**Fast filesystem snapshots that answer what grew, what is stale, and who owns it.**

**Stack:** Rust (rayon, jwalk or ignore), SQLite or Parquet with DuckDB, optional Windows NTFS acceleration

### Overview

When a disk fills up, tools like ncdu and dust show what is large right now, but not what changed. Enterprise file shares add a second problem: terabytes of data that nobody has touched in years and nobody claims.

DiskDelta takes compact, repeatable snapshots of a filesystem and compares them over time. It reports the largest growers, identifies stale data, and attributes both to owners so storage cleanup becomes an actionable, per-team conversation.

### The Problem

- Point-in-time size views cannot explain growth.
- Stale data is invisible without last-access and ownership context.
- Enterprise shares hold tens of millions of files, which makes naive scanners slow enough to be unusable.
- Raw SIDs and UIDs are meaningless to the people who need to act on the report.

### Key Features

- **Parallel scanner:** Multithreaded directory traversal that records path, size, modification and access times, and owner per entry.
- **Compact snapshots:** Columnar or database-backed storage designed to keep many snapshots of a large tree cheaply.
- **Growth diff:** Compares any two snapshots and prints a tree of the top growers, so the answer to "what filled the disk this week?" takes seconds.
- **Stale-data reports:** Groups data untouched for a configurable period by owner, with estimated reclaimable capacity.
- **Owner resolution:** Maps Windows SIDs and Unix UIDs to users, with a pluggable mapping to teams or departments.
- **Watch mode:** Runs on a schedule and alerts when growth rate exceeds a baseline.

### Architecture

|   |   |
|---|---|
|Component|Responsibility|
|Scanner|Work-stealing parallel traversal with bounded memory use|
|Snapshot store|Persists entries in a compact, queryable format|
|Diff engine|Aggregates and compares directory trees between snapshots|
|Owner resolver|Translates SIDs and UIDs into people and teams|
|Reporter|Produces terminal, CSV, and HTML output, plus alert hooks|
|Windows fast path (stretch)|Reads the NTFS MFT or USN journal for near-instant scans and incremental updates|

### Engineering Highlights

- **Scan performance:** Designed to handle tens of millions of files, with benchmarks against common tools.
- **Memory discipline:** Streams entries to storage rather than holding the full tree in memory.
- **Cross-platform ownership:** One interface over very different identity models (NTFS ACLs versus POSIX ownership).
- **Incremental scanning:** The stretch goal uses the USN journal so repeat scans cost proportional to change, not to total size.

### Results

Benchmarked on [hardware description] against [dataset description].

- Scanned [N] million files in [N] seconds ([N] files per second)
- Snapshot size of [N] MB per million files
- Diff of two snapshots completed in [N] seconds
- Compared with ncdu and dust: [N]x faster or [N]x smaller footprint

The current `scan` and `diff` commands already print these measurements; the benchmark run and
the ncdu/dust comparison are still open.

### Roadmap

1. Scanner, snapshot format, and diff command (MVP)
2. Stale-data reports with owner attribution
3. Watch mode and alerting
4. NTFS MFT and USN journal fast path

### Current status

| Stage | Status | Notes |
|---|---|---|
| 0. Feasibility spike | Complete | `scan` writes SQLite snapshots and reports throughput, peak RSS, and database size. |
| 1. POC | Complete | Parallel scanner, synthetic generator, `scan`, and `diff` are implemented. The SQLite-versus-Parquet decision benchmark is still open. |
| 2. MVP | Complete | Scanner hardening, per-directory rollups, format versioning, move-aware diffs, and flat CSV are implemented. The 50M-tree validation and ncdu/dust comparison are still open. |
| 3. Stale data and owner attribution | Complete | Stale reports, cached Unix UID/GID resolution, optional LDAP fallback, Windows SID capture and lookup, team mapping, atime detection with mtime fallback, and terminal/CSV/HTML output are implemented. The 10M-tree validation run was deliberately skipped. |
| 4. Watch mode and alerting | In progress | Scheduling is implemented: `watch` repeats scans on an interval, and `schedule` generates cron, systemd (service + timer), and Windows Task Scheduler configuration. Baselines are implemented with configurable rolling-average growth rates by directory or owner, multiplier thresholds, and a minimum-growth guard. Alerts are implemented for JSON webhooks with Slack and email-relay wrappers, delivered from `baseline`, `alert`, and `watch`. Retention is implemented with age, count, and daily/weekly thinning rules. The week-long unattended validation run is still open. |
| 5. NTFS fast path | Optional, implemented | MFT reader with fixups, extension-record merging, deleted-record skipping, owner SID parsing, and path reconstruction; USN journal incremental replay with journal-id/wrap detection and full-scan fallback; graceful portable fallback without elevation or on non-NTFS filesystems; cross-platform `--ntfs-image` fixture tests. Live Windows-volume validation and benchmark against the portable scanner are still open. |
| 6. Release polish | Partially started | CI builds and tag-driven releases exist. Property tests, final benchmark documentation, and remaining packaging polish are open. |

### What has to be true at release

DiskDelta has to do four things:

1. Scan tens of millions of files quickly and within bounded memory.
2. Store repeated snapshots cheaply.
3. Diff any two snapshots into a "what grew" tree.
4. Attribute both growth and stale data to owners people can recognize.

The Windows NTFS fast path is explicitly a stretch goal in this roadmap, so I've treated it as optional.

### Stage 0: Feasibility spike (2–3 days)

**Build:**

- A throwaway binary that walks a directory with `jwalk` (and `ignore` for comparison), collecting path, size, and mtime.
- Write the entries to SQLite in a single transaction.
- Print files/sec, peak RSS, and database size.

**Learn:**

- Whether traversal or database writes are the bottleneck.
- How much of the time goes to `stat` calls versus directory reads.
- How `jwalk` and `ignore` compare on your hardware.

**Exit:** you have baseline numbers on a tree of at least 1M files, and you know which of the two is the bottleneck.

### Stage 1: POC (about 1 week)

**Build:**

- **Scanner:** records path, size, mtime, atime, and UID/GID per entry. It sends entries through a channel to a dedicated writer thread in batches, so the walk never blocks on the database.
- **Synthetic tree generator:** creates trees of 1M, 10M, and 50M files with realistic depth, size distribution, and ownership. This is your test fixture for everything after this stage.
- **`scan` command:** `diskdelta scan <path> --out snap.db`.
- **`diff` command:** takes two snapshots, aggregates size by directory in each, and prints the top growers as a tree.

**The key decision is the storage format.** Benchmark SQLite against Parquet with DuckDB on the 10M tree, measuring:

- Write throughput during the scan.
- Snapshot size on disk per million files.
- Diff time for two snapshots.
- Whether many snapshots can be queried together.

Write the decision down with the numbers. It becomes your "one hard design decision" write-up.

**Exit:** on the 10M tree, you can answer "what grew between these two snapshots?" in seconds, and the format is chosen.

### Stage 2: MVP (2–3 weeks)

This is roadmap item 1.

**Scanner hardening:**

- Bounded memory: peak RSS stays flat as tree size grows, verified on the 50M tree.
- Hardlinks: count each inode once per device so you don't double count.
- Symlinks: record them without following. Detect and skip cycles.
- Sparse files: record apparent size and allocated size separately.
- Mount boundaries: stay on one filesystem by default, with an opt-in to cross.
- Errors: permission denied and vanished files are logged and counted, not fatal.
- Excludes: glob patterns for paths to skip.

**Snapshot format:**

- Store per-directory rollups (total size, file count) alongside the entries so diffs don't re-aggregate millions of rows.
- Store snapshot metadata: root path, scan time, host, tool version, scan options.
- Add a format version so later changes can migrate old snapshots.

**Diff engine:**

- Compare any two snapshots.
- Handle added, removed, and moved directories sensibly.
- Output the top N growers as a tree, with an option for flat CSV.

**Benchmarks:**

- Compare against `ncdu` and `dust` on the same trees, measuring wall time and memory.
- Be honest about what each tool does. They don't do the same job, and a fair comparison is more credible than a flattering one.

**Exit:** the first three Results bullets in this roadmap (scan speed, snapshot size per million files, diff time) are filled with measured numbers.

### Stage 3: Stale data and owner attribution (about 2 weeks)

**Stale reports:**

- Configurable threshold, for example untouched for 365 days.
- Group by owner, then by top-level directory.
- Estimate reclaimable capacity.

**Owner resolver:**

- A common `Owner` interface over very different identity models.
- Unix: UID and GID resolved through the system user database, with an optional LDAP lookup.
- Windows: SID resolved to account name through the OS lookup, with a cache, since lookups are slow.
- Team mapping: a plain config file mapping users or groups to teams or departments, so the report reads "Finance: 3.2 TB stale" and not "S-1-5-21-…".
- Unresolvable owners (deleted accounts) are reported as their own group, since orphaned data is often the best cleanup target.

**Reporter:**

- Terminal output, CSV, and a static self-contained HTML report.

**The access-time problem.** Many systems mount with `noatime` or `relatime`, which makes atime unreliable. The tool should detect this where it can, fall back to mtime, and say so clearly in the report. A report that silently labels live data as stale would damage trust in the tool.

**Exit:** a report from the 10M synthetic tree that shows per-team stale capacity, and a documented explanation of the atime limitations.

### Stage 4: Watch mode and alerting (1–2 weeks)

- **Scheduling:** a `watch` command that scans on an interval, or a documented cron/systemd/Task Scheduler setup.
- **Baselines:** compute growth rate per directory or owner from recent snapshots. Start simple, for example a rolling average with a multiplier threshold, and make the method documented and configurable.
- **Alerts:** webhook first, then Slack and email as thin wrappers on the webhook.
- **Retention:** prune old snapshots by age or count, optionally thinning older ones (keep daily for a month, weekly after that). Snapshot history grows without bound otherwise.
- **Noise control:** minimum absolute growth in addition to the percentage threshold, so a 10 KB directory doubling doesn't fire an alert.

**Exit:** the tool runs unattended for a week against a changing test directory and sends sensible alerts without false alarms.

### Stage 5: NTFS fast path (3–5 weeks, stretch, highest risk)

This stage has three parts, and each is a decision point you can stop at.

1. **MFT reader (about 2 weeks).** Open the raw volume, parse MFT records, and reconstruct full paths from parent references. This needs administrator rights and careful handling of attribute lists, resident versus non-resident data, and records in use versus deleted. Validate every result against the normal scanner on the same volume. The two should agree.
2. **USN journal incremental (about 1–2 weeks).** Read changes since the last snapshot and apply them to produce the next one, so repeat scans cost proportional to change. Handle journal wrap-around and a changed journal ID by detecting it and falling back to a full scan.
3. **Hardening (about 1 week).** Graceful degradation when not elevated, clear errors, and benchmarks against the standard scanner.

Stopping after part 1 is a legitimate outcome: fast full scans alone are impressive. The incremental piece is the more complex one.

**Exit:** a Windows volume with [N] million files scans in a fraction of the portable scanner's time, and the results match.

### Stage 6: Release polish (about 1 week)

- Prebuilt binaries for Linux, macOS, and Windows through CI, plus `cargo install`.
- Tests: unit tests for diff and rollup logic, property tests for the aggregation, and an integration test that scans a generated tree and checks the diff.
- Docs: README with a terminal capture, architecture diagram, benchmark methodology, and the storage-format decision write-up.
- License and contribution notes.

### Timeline summary

Stages 0–4 plus Stage 6 form the portable release path. Stage 5 is optional and can be scheduled
before or after Stage 6.

|Stage|Effort|Cumulative|
|---|---|---|
|0. Spike|2–3 days|~0.5 wk|
|1. POC|~1 wk|~1.5 wk|
|2. MVP|2–3 wks|~4 wks|
|3. Stale and owners|~2 wks|~6 wks|
|4. Watch and alerts|1–2 wks|~7.5 wks|
|6. Release polish|~1 wk|~8.5 wks|
|5. NTFS (optional)|3–5 wks|~12–14 wks|

A complete release without NTFS takes roughly 8–9 weeks; with NTFS, roughly 12–14 weeks.

### Risks to watch

- **Storage format:** picking wrong costs a rewrite in Stage 2, which is why Stage 1 benchmarks on 10M files before committing.
- **Correctness of totals:** hardlinks, sparse files, and mount boundaries can silently make numbers wrong. Test these with small hand-built fixtures where you know the exact answer.
- **Owner resolution at scale:** resolving a SID or UID once per file would be far too slow. Resolve once per distinct owner and cache.
- **Benchmarks on the wrong data:** the cache state (cold or warm) changes scan times dramatically. Document it, and report both if you can.
- **Test data realism:** synthetic trees are good for scale but real file shares have odd patterns. If you can get access to a real share, even a modest one, use it for validation.

### Questions that would change the plan

- Is Windows a requirement from the start, or can the first release be Linux and macOS?
- Do you have a large real filesystem to benchmark on, or only synthetic data?
- Is this primarily a CLI tool, or do you also want a web or desktop front end? This roadmap only mentions terminal, CSV, and HTML output, so I assumed CLI only.
