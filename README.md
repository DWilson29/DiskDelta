# DiskDelta

Fast filesystem snapshots that answer what grew, what is stale, and who owns it.

This repository has completed the **Stage 2 MVP** work from
[DiskDeltaRoadmap.md](DiskDeltaRoadmap.md): scanner hardening plus the persisted snapshot
format and the diff engine. The scanner is parallel and streaming, with hardlink deduplication,
sparse-file accounting, mount-boundary control, glob excludes, and non-fatal error handling.
Snapshots store per-directory rollups and scan metadata, and diffs use those rollups to report
growth and detected directory moves. The Stage 1 `scan`, `diff`, and `gen` commands are all
still here.

The **Stage 3 stale-report and owner-resolver** slices are also implemented: a configurable age
threshold, grouping by owner and then top-level directory, reclaimable-capacity estimates, atime
reliability detection with an mtime fallback, terminal, CSV, and self-contained HTML output, and an
owner resolver with cached Unix UID/GID lookup, optional LDAP fallback, Windows SID capture and
lookup, and a team-map config file.
The 10M-tree validation has not been run.

**Stage 4 watch mode and alerting** is in progress. Scheduling is implemented: `watch` scans on an
interval in the foreground, and `schedule` generates ready-to-install cron, systemd timer, or
Windows Task Scheduler configuration from the same scan job. Baselines are implemented with a
configurable rolling-average growth-rate model per directory or owner and a minimum-absolute-growth
guard. Alerts are implemented for generic JSON webhooks, Slack incoming webhooks, and an email
relay webhook, delivered from `baseline`, `alert`, or `watch`. Retention is implemented: `retention`
prunes snapshots by age, by count, or by thinning older history to daily and weekly buckets. The
unattended week-long validation run is still open.

**Stage 5 NTFS fast path** is implemented as an opt-in Windows acceleration plus a cross-platform
raw-image reader used for fixture tests. Full scans parse the NTFS MFT directly and rebuild paths
from parent references; incremental scans replay the USN journal since the previous snapshot and
fall back to a full MFT scan on journal id changes, wrap-around, or incompatible checkpoints.
Without elevation or on non-NTFS filesystems, `--ntfs` warns and uses the portable scanner.
`--ntfs-image` scans a raw NTFS image on any platform. The live Windows-volume validation and
benchmark exit criterion has not been run on this host.

**Stage 6 release polish** covers testing, documentation, and contribution material: randomized
property tests for directory aggregation, an end-to-end test that generates a synthetic tree,
scans it, mutates it, and checks the diff, the architecture and benchmark methodology notes below,
a storage-format decision record in [docs/storage-format.md](docs/storage-format.md), and
[CONTRIBUTING.md](CONTRIBUTING.md). The CI release workflow builds prebuilt archives for Linux,
macOS, and Windows; `cargo install --path .` works from a checkout.

## Quick start

This capture was produced with the release binary on macOS against a generated tree:

```console
$ diskdelta gen demo --files 500 --depth 4 --seed 42 --max-size 1048576
generated 500 files in 10 directories (89.9 MB) in 0.05s
$ diskdelta scan demo --out snapshots.db
snapshot #1 written to snapshots.db
  entries:   510
  bytes:     89.9 MB (94275758 bytes)
  allocated: 0 B (0 bytes on disk)
  errors:    0
  elapsed:   0.01s (53980 entries/s)
  db size:   76.0 KB (153 bytes/entry)
  peak RSS:  3.6 MB
# Grow one file, add a directory and a file, then scan again:
$ head -c 131072 /dev/zero >> "$(find demo -type f | sort | head -1)"
$ mkdir -p demo/reports && head -c 65536 /dev/zero > demo/reports/q4.bin
$ diskdelta scan demo --out snapshots.db
snapshot #2 written to snapshots.db
  entries:   512
  bytes:     90.1 MB (94472494 bytes)
  allocated: 260.0 KB (266240 bytes on disk)
  errors:    0
  elapsed:   0.01s (73260 entries/s)
  db size:   128.0 KB (256 bytes/entry)
  peak RSS:  3.6 MB
$ diskdelta diff snapshots.db snapshots.db --old-id 1 --new-id 2
old: snapshot #1  root=demo  scanned_at=1798259538
new: snapshot #2  root=demo  scanned_at=1798259539
total: 89.9 MB -> 90.1 MB (+192.1 KB)

   +192.1 KB  .  (89.9 MB -> 90.1 MB)
     +128.0 KB  d000001  (18.6 MB -> 18.7 MB)
       +128.0 KB  d000009  (6.2 MB -> 6.3 MB)
      +64.0 KB  reports  (0 B -> 64.0 KB)
```

## Build

```sh
cargo build --release
# binary: target/release/diskdelta
```

## Releases

CI builds and tests on Linux, macOS, and Windows for every push to `main` and every pull
request. To publish a release, bump `version` in `Cargo.toml`, commit, and push a matching tag:

```sh
git tag v0.1.0
git push origin v0.1.0
```

The release workflow refuses tags that do not match the `Cargo.toml` version, creates a GitHub
Release with generated notes, and attaches prebuilt binaries for:

- Linux x86_64 and aarch64
- macOS x86_64 and aarch64 (Apple Silicon)
- Windows x86_64

Each archive includes the `diskdelta` binary, `LICENSE`, and `README.md`, with a SHA-256
checksum alongside it.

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

Snapshot-relative paths encode non-UTF-8 bytes losslessly (`%XX`, with literal `%` escaped as
`%25`) so distinct names cannot collide. TSV paths escape backslash and control characters
(`\t`, `\n`, `\r`, `\uXXXX`), and the access time column is empty when the filesystem does not
report one.

Options:

| Option | Meaning |
|---|---|
| `--out <path>`, `-o`, `--db` | Snapshot database to append to |
| `--threads <n>` | Size of the traversal rayon pool |
| `--batch <n>` | Entries per writer batch (default 2048) |
| `--exclude <glob>` | Skip matching paths; repeatable (see below) |
| `--cross-mounts` | Walk onto other filesystems (default: stay on the root filesystem) |
| `--ntfs`, `--fast-path` | Use the NTFS MFT fast path on a Windows drive path; falls back to the portable scanner when unavailable |
| `--incremental` | With `--ntfs`, apply the USN journal delta since the previous fast-path snapshot |
| `--ntfs-image <file>` | Read a raw NTFS image file instead of a live volume (the path argument is the directory inside the image, usually `/`) |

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

### NTFS fast path

On Windows, `--ntfs` reads the MFT of a local NTFS volume instead of walking directories and
stating every file. It requires administrator rights to open the raw volume:

```powershell
diskdelta scan C:\ --ntfs --out snapshots.db
```

Subdirectory roots work too (`diskdelta scan C:\Shares --ntfs --out snapshots.db`), in which case
only that subtree is written and paths are rebased to `.`. `--exclude` globs are applied after
rebasing, with the same pruning semantics as the portable scanner.

For repeat scans, enable the volume's USN journal (for example `fsutil usn createjournal m=1000
a=100 C:`) and pass `--incremental`:

```powershell
diskdelta scan C:\ --ntfs --incremental --out snapshots.db
diskdelta scan C:\ --ntfs --incremental --out snapshots.db
```

The first fast-path scan records the volume serial and USN journal checkpoint in
`snapshot.ntfs_state`, and every entry records its NTFS file id in `entry.file_id`. Incremental
scans copy the previous snapshot inside SQLite, replay USN records since the checkpoint, and
refresh only changed files from the MFT. If elevation or raw-volume access is missing, or the
filesystem is not NTFS, `--ntfs` prints a warning and writes the snapshot with the portable
scanner. If the journal id changes, the journal wraps past the saved checkpoint, the volume serial
changes, the previous snapshot lacks NTFS state, or scan options such as excludes changed, the
incremental path warns and does a full MFT scan.

Raw images can be scanned on any platform, which is also how the fixture tests exercise the MFT
and USN parsers without a Windows volume:

```sh
diskdelta scan / --ntfs-image volume.img --out snapshots.db
diskdelta scan /docs --ntfs-image volume.img --out docs.db
```

Known limits of this first implementation: extension records are merged by their base record id
(attribute-list entries are not walked individually), `$MFT`'s own run list is read only from its
base record, owner SIDs are read from resident `$SECURITY_DESCRIPTOR` attributes only, and raw
image files do not carry a USN journal so they always take the full MFT path. Full MFT scans
buffer the record metadata and reconstructed entries before streaming them to the writer, so
memory scales with the number of files on the volume. The live Windows-volume benchmark against
the portable scanner is still open.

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

Directories are ranked by growth of the regular files **directly inside them**, not by
cumulative subtree totals. Cumulative totals always put a parent ahead of its children, which
would hide the specific directory where the bytes landed. Ancestors are still printed as context
with their cumulative totals. Directory inode metadata is excluded from the ranking so moving a
subtree does not make its old and new parents look like growers.

When a directory disappears at one path and an identical subtree (same basename, byte total, and
file count) appears at another path, the diff reports a move instead of unrelated growth and
shrinkage:

```text
moved directories:
  data/project -> archive/project  (2.0 KB, 1 file)
```

Move matching must be unique in both directions; ambiguous matches are left as an add and a
remove. Nested matches are collapsed so a moved subtree is listed once. Moves are a summary in
the normal tree output; flat CSV still shows the raw relocation rows.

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

Flat output is sorted by cumulative directory growth; snapshot metadata and the move summary go
to stderr so stdout stays machine-readable. Flat rows are the raw per-directory diffs, including
both sides of a detected move.

### `stale`

Report files that have not been touched for a configurable period, grouped by owner and then by
top-level directory:

```sh
diskdelta stale snapshots.db --older-than 365d
```

Write a self-contained HTML report as well:

```sh
diskdelta stale snapshots.db --older-than 365d --team-map teams.conf --html stale.html
```

```text
snapshot #1  root=/data/share  scanned_at=1796356361
stale threshold: 365d (31536000s), evaluated at scan time
time field: mtime
atime: unreliable (/data is mounted relatime, so atime is updated only in limited cases)
  using mtime for staleness; this report does not silently trust atime
reclaimable: 3.2 TB allocated (3.6 TB apparent) across 482,193 files

teams:
  Finance                      2.1 TB  301,004 files
  unassigned                   1.1 TB  181,189 files

Finance: alice (uid 1003)  2.1 TB  301,004 files
  projects             1.5 TB  210,000 files
  archive            620.0 GB   91,004 files
Finance: uid:4042 [unresolved]  1.1 TB  181,189 files
  exports              1.1 TB  181,189 files
```

Options:

| Option | Meaning |
|---|---|
| `--id <n>` | Snapshot id to read (default: newest in the database) |
| `--older-than <age>` | Staleness threshold (default `365d`); accepts `d`, `w`, `m` (30 days), `y` (365 days) |
| `--time-field <field>` | Force `atime` or `mtime` instead of using the automatic choice |
| `--top <n>` | Number of owner groups to show (default 20, `0` = unlimited) |
| `--top-dirs <n>` | Top-level directories per owner (default 20, `0` = unlimited) |
| `--csv` | Emit one row per owner/directory group instead of the terminal summary |
| `--html <file>` | Write a self-contained static HTML report (in addition to terminal or CSV output) |
| `--team-map <file>` | Map account names, UIDs, GIDs, or SIDs to teams or departments |
| `--ldap-uri <uri>` | LDAP server for the optional `ldapsearch` fallback (requires `--ldap-base`) |
| `--ldap-base <dn>` | LDAP search base for the optional `ldapsearch` fallback (requires `--ldap-uri`) |

CSV columns:

```csv
owner,uid,resolved,top_dir,files,apparent_bytes,allocated_bytes,team
```

Snapshot metadata and atime warnings go to stderr in CSV mode, so stdout stays machine-readable.
CSV fields that begin with `=`, `+`, `-`, or `@` are prefixed with an apostrophe so spreadsheet
software does not interpret file or owner names as formulas. Only regular files are counted.
Reclaimable capacity uses allocated bytes, because sparse files can be much larger apparent than
the blocks they occupy; if a snapshot has no allocated sizes (for example a version-2 database),
the report falls back to apparent bytes and says so.

**Staleness is measured at the snapshot's scan time**, not at report time. A snapshot taken a
year ago keeps the meaning it had when it was written.

**Access-time caveat.** Many filesystems mount with `noatime`, `relatime`, or `nodiratime`, which
makes atime unreliable. On Linux the report checks `/proc/mounts` for the snapshot root's mount
options, and on macOS it checks `getmntinfo` for `noatime`; other platforms compare atime and
mtime across the sampled files (Windows additionally notes that last-access updates are often
deferred or disabled). Unless `--time-field atime` is forced, it falls back to mtime when atime
looks unreliable and prints the reason in the report.
The roadmap calls this out because silently labeling live data as stale would damage trust in the
tool.

**HTML report.** `--html report.html` writes a static, self-contained page: all styles are inline,
there are no scripts or external assets, and the file opens offline or can be published as-is. The
page shows summary cards, the atime reliability warning and mtime fallback, team totals, and a
table per owner with its top-level directories. Owner names, paths, SIDs, and team names are HTML
escaped, scan times are shown in UTC, and `--top`/`--top-dirs` limit what the page includes. The
HTML report can be combined with `--csv`; the confirmation line goes to stderr so stdout stays
machine-readable.

Owners are resolved once per distinct identity and cached. On Unix, UIDs and GIDs resolve through
the system user and group databases; when an account is missing, `--ldap-uri`/`--ldap-base` can
opt in to an `ldapsearch` fallback (set `DISKDELTA_LDAPSEARCH` to use a specific client binary and
`DISKDELTA_LDAP_TIMEOUT_SECS` to change the 10-second timeout).
Windows SIDs use the OS account lookup on Windows. An identity with no account entry is shown as
`uid:<n> [unresolved]` or `sid:<sid> [unresolved]`, keeping orphaned data visible as its own
cleanup target.

Team mapping is a plain-text file. One assignment per line, with `#` comments; keys may be bare
account names or typed:

```text
# A bare key matches a user or group account name.
alice = Finance
uid:1003 = Finance
gid:20 = Engineering
sid:S-1-5-21-1-2-3-1004 = Sales
group:research = Research
* = Unassigned
```

Team keys are applied most-specific first: SID, UID, GID, account name, group name, then the
default. The terminal report adds a team summary and prefixes each owner line with its team;
CSV emits the team in its own column.

### `baseline`

Compare the newest snapshot's growth with a rolling baseline built from recent snapshots:

```sh
diskdelta baseline snapshots.db
diskdelta baseline snapshots.db --group-by owner --window 7 --multiplier 2.5 --min-growth 100M
diskdelta baseline snapshots.db --csv
```

```text
baseline: snapshot #4  root=/data/share  scanned_at=1796615561
history: snapshots #1..#3 (3 snapshots, 2 baseline intervals)
method: rolling average per day, multiplier 2.00x, minimum growth 100.0 MB
grouping: directory  groups: 6  above baseline: 1

STATE  CURRENT       LATEST      RATE/DAY      BASE/DAY   RATIO  group
ABOVE   60.3 GB   +32.0 MB   +32.0 MB/day   +4.0 MB/day   8.00x  data/logs
ok      60.0 GB  +200.0 KB  +200.0 KB/day  +100.0 KB/day   2.00x  data/cache
```

The method is intentionally simple and fully configurable:

1. The newest snapshot (or `--id`) is the current snapshot.
2. Up to `--window` preceding snapshots (default 5) for the same root and host are loaded in
   order as history. At least two preceding snapshots are required, so a baseline needs at least
   three snapshots.
3. Growth for each consecutive interval is normalized to bytes per day using the snapshots'
   `scanned_at` timestamps, so irregular scan schedules do not distort rates. Intervals with
   non-monotonic timestamps are skipped rather than inflated to a one-second interval.
4. Each group's baseline is the arithmetic mean of its historical interval rates. The latest
   interval is compared with `baseline * multiplier`.
5. A group is marked `ABOVE` only when the latest growth is both greater than that threshold and
   strictly greater than `--min-growth`. A zero or negative historical baseline does not flag
   growth as above baseline.

Directory grouping reads the per-directory rollups, so it stays fast on large snapshots. Owner
grouping aggregates regular files by stored identity (SID, or UID/GID) before applying labels, so
two identities that resolve to the same display name remain separate. It uses the same cached
resolver, `--team-map`, and optional LDAP lookup as `stale`. Rows sort flagged groups first, then by
latest growth. CSV fields that could be interpreted as spreadsheet formulas are neutralized with a
leading apostrophe.

Options:

| Option | Meaning |
|---|---|
| `--id <n>` | Current snapshot id (default: newest in the database) |
| `--group-by <dir\|owner>` | Group by snapshot-relative directory path or resolved owner (default `dir`) |
| `--window <n>` | Number of preceding snapshots used as baseline history (default 5, minimum 2) |
| `--multiplier <x>` | Flag growth above baseline rate times this value (default 2.0) |
| `--min-growth <bytes>` | Minimum absolute latest growth required to flag a group (default 0; accepts `k`, `M`, `G`, `T`) |
| `--top <n>` | Number of groups to show (default 20, `0` = unlimited) |
| `--csv` | Emit CSV instead of the terminal table |
| `--team-map <file>` | Map accounts, UIDs, GIDs, or SIDs to teams for owner labels |
| `--ldap-uri <uri>`, `--ldap-base <dn>` | Optional `ldapsearch` fallback for owner names (given together) |
| `--webhook <url>` | POST a JSON alert containing the above-baseline groups |
| `--slack-webhook <url>`, `--slack <url>` | POST a Slack incoming-webhook `{"text": ...}` payload |
| `--email-webhook <url>`, `--email-to <addr>` | POST an email relay payload to an email webhook (given together; `--email-to` is repeatable and accepts comma-separated addresses) |

CSV columns:

```csv
status,group,current_bytes,latest_delta_bytes,latest_rate_bytes_per_day,baseline_rate_bytes_per_day,threshold_bytes_per_day,ratio
```

When an alert destination is configured, `baseline` delivers only the groups marked `ABOVE`
(the same multiplier and `--min-growth` decision shown in the table) and writes a one-line
confirmation to stderr, keeping stdout unchanged for terminal or CSV output. If no group is above
baseline, nothing is sent. Destinations can be combined; a failed delivery makes the command exit
nonzero after printing the report.

### `alert`

Evaluate a baseline and deliver notifications without printing the full baseline table. This is
the concise command to chain after a scheduled scan (for example `diskdelta scan ... && diskdelta
alert ...`):

```sh
diskdelta alert snapshots.db --slack-webhook https://hooks.slack.com/services/...
diskdelta alert snapshots.db --webhook https://ops.example.com/hooks/diskdelta
diskdelta alert snapshots.db --email-webhook https://relay.example.com/email \
  --email-to storage@example.com,oncall@example.com
```

`alert` accepts the same baseline selection options as `baseline` (`--id`, `--group-by`,
`--window`, `--multiplier`, `--min-growth`, `--team-map`, `--ldap-uri`, `--ldap-base`) plus the
alert destination options. At least one destination is required. It prints a summary such as
`alert: sent 1 above-baseline group(s) to slack` and exits nonzero if delivery fails or the
baseline has fewer than three snapshots.

Alert payloads:

- **Generic webhook:** `{"event":"diskdelta.alert","version":1,"root":...,"snapshot_id":...,
  "scanned_at":...,"group_by":...,"window":...,"multiplier":...,"min_growth_bytes":...,
  "above_baseline":N,"groups":[...]}` where each flagged group includes `group`,
  `current_bytes`, `previous_bytes`, `latest_delta_bytes`, `latest_rate_bytes_per_day`,
  `baseline_rate_bytes_per_day`, `threshold_bytes_per_day`, and `ratio`.
- **Slack:** `{"text":"DiskDelta alert: ..."}` with one line per flagged group. Point
  `--slack-webhook` at a Slack incoming webhook URL.
- **Email relay:** `{"type":"email","to":[...],"subject":...,"text":...,"event":...,
  "root":...,"snapshot_id":...,"groups":[...]}`. Slack and email are thin wrappers around the
  same webhook transport; the relay turns the email payload into a message.

`http://` webhooks are posted directly with a small standard-library client. `https://` URLs are
sent through `curl` (available on current Linux, macOS, and Windows hosts); set `DISKDELTA_CURL`
to use a different curl binary. Each delivery has a 10-second timeout and non-2xx responses are
reported as errors with the status code.

### `watch`

Scan immediately and keep appending snapshots on an interval:

```sh
diskdelta watch /data/share --out snapshots.db --every 24h
```

`--every` accepts `s`, `m`, `h`, `d`, and `w` units, including compound values such as `1h30m`.
Every scan uses the same `--threads`, `--batch`, `--exclude`, and `--cross-mounts` options as
`scan`. Scan summaries go to stdout and run progress goes to stderr. A failed scan is logged and
retried on the next interval; invalid roots or options fail before the loop starts. `--runs N`
stops after N scans (useful for smoke tests or one-shot wrappers).

```text
watch: scan 1 starting
watch: scan 1 complete
snapshot #1 written to snapshots.db
  entries:   102000
  ...
watch: sleeping 24h before the next scan
```

When alert destination flags are given to `watch`, each successful scan also evaluates the
baseline (using the same `--group-by`, `--window`, `--multiplier`, `--min-growth`, `--team-map`,
and LDAP options as `baseline`) and delivers an alert once at least three snapshots exist and a
group is above baseline. Repeated identical above-baseline results are suppressed until the
flagged groups or their growth change. Alert failures are logged and counted without aborting the
watch loop, and the final exit status is nonzero if any delivery failed. After a failed scan or
alert delivery, `watch` retries sooner (at most 5 seconds) instead of waiting the full interval.

For unattended operation, prefer a host scheduler over a long-lived foreground process: if the
host reboots, a cron entry, systemd timer, or Task Scheduler task keeps running without a manual
restart. `schedule` generates those configurations. To alert from a host scheduler, chain a
one-shot `alert` after the scheduled scan (for example `diskdelta scan ... && diskdelta alert ...`
in cron, or an `ExecStart` wrapper in systemd).

### `schedule`

Generate scheduler configuration for a recurring `diskdelta scan`:

```sh
# systemd user service + timer (the default on Linux)
diskdelta schedule /data/share --out /var/lib/diskdelta/snapshots.db \
  --every 1h --format systemd --output-dir ./scheduler

# cron (the default on macOS and other Unix)
diskdelta schedule /data/share --out /var/lib/diskdelta/snapshots.db \
  --every 15m --format cron --output-dir ./scheduler

# Windows Task Scheduler (the default on Windows)
diskdelta schedule C:\Data\Share --out C:\ProgramData\DiskDelta\snapshots.db ^
  --every 1h --format task-scheduler --name DiskDelta --output-dir .\scheduler
```

Without `--output-dir`, the generated configuration is printed to stdout. A single-file format
(cron or Task Scheduler) prints just the file contents, so it can be redirected; systemd prints
its service and timer with filename headers. With `--output-dir`, files are written and their
paths are printed; existing files are never overwritten (the command fails instead). Paths and
arguments containing control characters such as newlines are rejected when generating scheduler
configuration, and `%` characters are escaped in cron commands.

| Option | Meaning |
|---|---|
| `--every <interval>` | Scan cadence; required for systemd and Task Scheduler |
| `--cron <expr>` | Explicit validated five-field cron expression or documented `@macro` (`@reboot`, `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight`, `@hourly`; cron format only) |
| `--format <name>` | `cron`, `systemd`, or `task-scheduler` (default: platform-appropriate) |
| `--name <name>` | Unit/file/task name prefix (default `diskdelta`; letters, digits, `.`, `_`, `-`) |
| `--binary <path>` | Binary to invoke (default: path of the running `diskdelta` executable) |
| `--output-dir <dir>` | Write generated files here instead of printing them |
| `--threads`, `--batch`, `--exclude`, `--cross-mounts`, `--ntfs`, `--incremental`, `--ntfs-image` | Forwarded to each scheduled `scan` |

**systemd.** Writes `<name>.service` and `<name>.timer`. The timer starts one interval after
activation and repeats after each service run (`OnActiveSec` / `OnUnitActiveSec`), so scans do not
overlap. Install as a user unit with:

```sh
mkdir -p ~/.config/systemd/user
cp scheduler/diskdelta.service scheduler/diskdelta.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now diskdelta.timer
```

**cron.** Writes `<name>.cron` with a ready crontab line. Install with `crontab scheduler/diskdelta.cron`
(this replaces the current crontab) or merge the line into an existing crontab. Cron fields repeat
from their boundaries, so `--every` is accepted only when cron can express the interval exactly
(minutes that divide the hour, hours that divide the day, daily, or weekly). For other cadences
such as every 45 minutes or every 2 days, pass an explicit expression instead, for example
`--cron '30 2 * * *'` or `--cron '0 2 */2 * *'`. Cron does not prevent a slow scan from
overlapping the next tick; use systemd or Task Scheduler if scans can outlast the interval.

**Task Scheduler.** Writes `<name>.xml` with a repeating `TimeTrigger` and
`MultipleInstancesPolicy=IgnoreNew`. Import it with:

```bat
schtasks /Create /TN "DiskDelta" /XML scheduler\diskdelta.xml
```

The generated task runs as the current user with an interactive logon token. Adjust the task's
principal in Task Scheduler (or with `schtasks /RU` / `/RP`) if it needs to run while logged out or
with elevated access.

Intervals accept `s`, `m`, `h`, `d`, and `w`; plain integers are seconds. The scheduler invokes a
one-shot `diskdelta scan` per tick, so no daemon stays resident between runs.

### `retention`

Prune old snapshots so the database does not grow without bound:

```sh
diskdelta retention /var/lib/diskdelta/snapshots.db --older-than 90d
diskdelta retention /var/lib/diskdelta/snapshots.db --keep 30
diskdelta retention /var/lib/diskdelta/snapshots.db --thin --dry-run
```

| Option | Meaning |
|---|---|
| `--older-than <age>` | Remove snapshots scanned more than this age ago (`d`, `w`, `m` = 30 days, `y` = 365 days) |
| `--keep <n>` | Keep only the newest `n` snapshots (at least 1) |
| `--thin` | Keep one snapshot per day for the last 30 days and one per 7-day bucket older than that |
| `--dry-run` | List the snapshots that would be removed without deleting them |

Rules combine as a union, and at least one rule is required. The newest snapshot is always kept so
`diff`, `baseline`, and `stale` still have something to read. Thinning keeps the newest snapshot in
each day or week bucket. Deleted snapshots cascade to their entries and directory rollups. Row
deletions free space for later scans to reuse, but do not shrink the database file. Run `retention`
from the same cron/systemd/Task Scheduler job or schedule as `scan` and `alert` so old history is
pruned regularly. (`prune` is accepted as an alias for `retention`.)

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
| `--force` | Replace the contents of an existing non-empty target directory |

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
- On Windows, `--ntfs` bypasses directory traversal and reads the MFT through a raw volume
  handle (admin required). It skips NTFS metadata records (`$MFT`, `$Extend`, and the other
  reserved root files), shares the same bounded writer queue, excludes, snapshot schema, and
  rollup builder as the portable walker, and stamps each entry with its NTFS file id.

## Architecture

```mermaid
flowchart TD
    CLI["diskdelta CLI<br/>parse args + dispatch"] --> Scan["scanner<br/>jwalk/rayon walk, excludes, hardlink dedup"]
    CLI --> NTFS["ntfs<br/>MFT + USN journal fast path (Windows)"]
    Scan -->|"bounded sync_channel<br/>16 batches x 2048 entries"| Writer["writer thread<br/>SQLite transaction"]
    NTFS -->|"same batched writer"| Writer
    Writer --> DB[("SQLite snapshot.db<br/>snapshot / entry / directory_rollup")]
    DB --> Diff["diff<br/>rollups, moves, tree/CSV"]
    DB --> Stale["stale<br/>owners, teams, atime check"]
    DB --> Baseline["baseline<br/>rolling growth rates"]
    DB --> Alerts["alerts<br/>webhook / Slack / email"]
    DB --> Retention["retention<br/>age / count / thinning"]
    Baseline --> Alerts
    Schedule["schedule + watch"] --> Scan
    Synth["gen<br/>synthetic tree"] --> Scan
    Store["store<br/>schema, migrations, rollups"] --- DB
    Owners["owners<br/>UID/GID/SID cache, LDAP, team map"] --- Stale
    Owners --- Baseline
```

The scanner and NTFS reader share the same streaming writer, schema, and rollup builder. Reports
and diffs are read-only over the snapshot database, so they can run while another scan appends a
new snapshot. See [docs/storage-format.md](docs/storage-format.md) for the storage decision.

## Snapshot format

Each `scan --out` appends one row to `snapshot`, one row per filesystem entry to `entry`, and
one row per directory to `directory_rollup`. A snapshot is written in one transaction, so an
interrupted scan leaves no partial snapshot. The database uses WAL mode and is checkpointed after
the scan so the reported size covers the complete snapshot. `PRAGMA user_version` is the format
version (currently `6`).

The rollups are the fast path for `diff`. Each directory stores bytes and regular-file counts
directly inside it (`own_*`) and cumulatively for its subtree (`total_*`). `own_file_bytes`
deliberately excludes directory inode metadata so the diff ranking reflects file growth, not
metadata churn.

```sql
CREATE TABLE snapshot (
    id              INTEGER PRIMARY KEY,
    root            TEXT NOT NULL,
    scanned_at      INTEGER NOT NULL,  -- unix seconds
    host            TEXT,
    tool_version    TEXT NOT NULL,
    duration_ms     INTEGER NOT NULL,
    entry_count     INTEGER NOT NULL,
    total_bytes     INTEGER NOT NULL,
    total_allocated INTEGER NOT NULL,  -- allocated bytes across all entries
    error_count     INTEGER NOT NULL,
    scan_options    TEXT,              -- JSON: threads, batch_size, cross_mounts, excludes, ntfs, incremental
    ntfs_state      TEXT               -- JSON: volume_serial, journal_id, next_usn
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
    gid         INTEGER,            -- unix only
    sid         TEXT,               -- Windows owner SID
    file_id     TEXT                -- NTFS file id / record number (fast path only)
);

CREATE INDEX entry_snapshot_path ON entry(snapshot_id, path);
CREATE INDEX entry_snapshot_file_id ON entry(snapshot_id, file_id);

CREATE TABLE directory_rollup (
    snapshot_id    INTEGER NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
    path           TEXT NOT NULL,   -- snapshot-relative directory path
    own_bytes      INTEGER NOT NULL,
    total_bytes    INTEGER NOT NULL,
    own_files      INTEGER NOT NULL,
    total_files    INTEGER NOT NULL,
    own_file_bytes INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, path)
) WITHOUT ROWID;
```

Old versions are migrated in place when a database is opened for writing: version 2 gains the
`entry.allocated` column, versions 2 and 3 gain `total_allocated`, `scan_options`, and the rollup
table, versions 2 through 4 gain `entry.sid`, and versions 2 through 5 gain `entry.file_id` and
`snapshot.ntfs_state`. Snapshots that predate version 4 have no rollup
rows, so `diff` falls back to aggregating entries for them. Re-scan a tree to get the fast path;
nothing needs to be deleted first. Read-only version-4 snapshots remain reportable: `stale` detects
the missing SID column and treats it as NULL.

Useful queries:

```sh
sqlite3 snapshots.db 'SELECT id, root, entry_count, total_bytes, scan_options FROM snapshot;'
sqlite3 snapshots.db \
  'SELECT path, size, allocated FROM entry WHERE snapshot_id = 1 ORDER BY size DESC LIMIT 10;'
sqlite3 snapshots.db \
  'SELECT path, own_bytes, total_bytes, own_files, total_files
     FROM directory_rollup WHERE snapshot_id = 1 ORDER BY total_bytes DESC LIMIT 10;'
```

## Diff semantics

- Diffs read the per-directory rollups written at scan time. Snapshots older than format version 4
  fall back to aggregating `entry` rows, which is correct but slower.
- `own` is the size of entries directly inside a directory; `totals` includes all descendants.
- A directory's cumulative total does **not** include its own inode metadata size; that size is
  counted in its parent, matching the snapshot's flat entry sum.
- The tree is ranked by `own_file_bytes`, the apparent bytes of regular files directly inside each
  directory. Symlinks and special files still contribute to cumulative totals but not to ranking.
- Directories present in only one snapshot are handled as added or removed.
- A directory that vanished at one path and reappeared unchanged elsewhere is reported as a move
  when the basename, byte total, and file count match uniquely in both directions. Nested matches
  are collapsed so a moved subtree is listed once.
- Empty directories and directories with no changed entries still appear when relevant.

## Tests

```sh
cargo test
```

Coverage includes:

- directory rollups, file counts, and empty-directory handling;
- rollups matching the entry-aggregation fallback, and diffs still working after `entry` rows are
  removed;
- added, removed, grown, and moved directories;
- ambiguous move rejection and top-level collapsing of nested moves;
- top-selection and tree rendering;
- CSV escaping;
- snapshot metadata including serialized scan options;
- schema migration from format versions 2 through 5 to 6, with old snapshots still diffable and
  reportable;
- synthetic generation;
- end-to-end scan + diff with the database inside the scanned tree;
- mtime, atime, UID/GID, and Windows owner SIDs recorded per entry;
- symlinks recorded without following, including self/parent cycles;
- diffing snapshots of the same relative tree under different roots;
- hidden files being included by default;
- glob excludes pruning files and directory subtrees;
- hardlinks counted once per device;
- sparse files recording apparent and allocated sizes separately;
- permission-denied directories counted without aborting the scan;
- multi-batch streaming through the bounded writer queue;
- stale reports grouping by owner and top-level directory at a configurable threshold;
- atime selection with per-entry and whole-snapshot mtime fallback;
- reclaimable capacity using allocated bytes, falling back to apparent bytes;
- unresolved owners kept as their own group;
- HTML report generation, including escaping untrusted owner names, SIDs, and paths;
- CLI smoke tests for `scan`, `diff`, and `stale` (terminal, CSV, and HTML);
- watch-mode interval parsing, repeated scans, and `--runs` termination;
- scheduler generation for cron, systemd, and Task Scheduler, including quoting, XML escaping,
  explicit cron expressions, and unsupported-interval rejection;
- baseline rolling-average growth rates, window limits, multiplier thresholds, minimum-growth
  noise suppression, directory and owner grouping, CSV output, and insufficient-history errors;
- alert payload generation, URL parsing, HTTP delivery success/failure handling, Slack and email
  wrapper payloads, minimum-growth suppression, and CLI delivery through `baseline` and `alert`;
- NTFS boot-sector parsing, data run decoding, MFT fixups, resident and non-resident attributes,
  extension-record merging, DOS-name filtering, deleted-record skipping, SID parsing, path
  reconstruction, root rebasing, excludes, and hardlink dedup;
- USN v2/v3 record parsing, incremental create/rename/delete replay, journal checkpoint state,
  and fallback on a changed journal id;
- end-to-end `scan --ntfs-image` snapshots, subdirectory rebasing, clear image errors, and
  graceful `--ntfs` fallback to the portable scanner;
- randomized property tests checking that SQLite rollups and the entry-aggregation fallback match
  an independent reference aggregation, including empty directories, symlinks, special files, and
  file counts;
- an end-to-end generated-tree test that scans a deterministic synthetic tree, mutates it, scans
  again, and checks both the library diff and the `diff` CLI output.

The suite runs on Linux, macOS, and Windows in CI with `cargo build --locked --all-targets` and
`cargo test --locked`.

## Benchmark methodology

Benchmarks are meant to be reproducible rather than a headline number. The fixture is generated
with a fixed seed, and every run records the tool version and machine:

```sh
cargo build --release
diskdelta gen /tmp/diskdelta-bench --files 1000000 --depth 6 --seed 42
/usr/bin/time -v ./target/release/diskdelta scan /tmp/diskdelta-bench --out /tmp/bench.db
/usr/bin/time -v ./target/release/diskdelta scan /tmp/diskdelta-bench --out /tmp/bench.db
./target/release/diskdelta diff /tmp/bench.db /tmp/bench.db --old-id 1 --new-id 2
```

On macOS `/usr/bin/time -l` reports peak RSS instead of `-v`. Measure and report:

- **Throughput:** entries/s and apparent bytes/s from the scan summary, with thread count,
  batch size, excludes, and whether `--cross-mounts` was set.
- **Database cost:** bytes per entry and total DB size after one snapshot, then after a second
  snapshot so history overhead is visible; keep the database outside the scanned tree.
- **Memory:** peak RSS from the summary or `/usr/bin/time`; the streaming design should keep this
  roughly flat as the file count grows.
- **Diff and report time:** wall time for `diff`, `stale`, and `baseline` separately from scan.
- **Cache state:** state whether the tree and database were cold or warm. On Linux drop caches
  with `sync && echo 3 | sudo tee /proc/sys/vm/drop_caches` before a cold run; on macOS and
  Windows report that a true cold-cache drop was not performed. Run each case at least three
  times and report the median, not the best run.
- **Real-world caveat:** `gen` sizes files with `set_len`, so it exercises metadata scanning and
  SQLite writes, not data-block allocation. Treat synthetic throughput as a scanner ceiling and
  validate on a real share when possible. NTFS fast-path benchmarks must name the volume, whether
  it was elevated, and compare against the portable scanner on the same volume.

Recorded storage numbers and the SQLite-versus-alternatives decision are in
[docs/storage-format.md](docs/storage-format.md). The 10M/50M-file validation runs are still open.

## Stage 2 implementations

Scanner hardening, from the roadmap's checklist:

| Requirement | Implementation |
|---|---|
| Bounded memory | Fixed-size batches over a bounded `sync_channel`; only hardlinked inodes and (when crossing mounts) directory identities are tracked. |
| Hardlinks | Each `(device, inode)` with `nlink > 1` is counted once; duplicate paths record zero bytes. |
| Symlinks and cycles | Links are recorded without being followed, so symlink cycles cannot loop the walk. When `--cross-mounts` is enabled, repeated directory identities are pruned. |
| Sparse files | `entry.size` is apparent bytes; `entry.allocated` is `st_blocks * 512` on Unix. |
| Mount boundaries | The default stays on the root filesystem; `--cross-mounts` opts in. |
| Errors | Permission-denied and vanished entries are logged, counted, and omitted; the scan continues. |
| Excludes | Repeatable `--exclude` globs, matched against names or root-relative paths and pruned before descent. |

Snapshot format and diff engine, from the rest of Stage 2:

| Requirement | Implementation |
|---|---|
| Per-directory rollups | `directory_rollup` stores own and cumulative bytes plus regular-file counts for every directory, including empty leaves, inside the snapshot transaction. |
| Snapshot metadata | `snapshot` records root, scan time, host, tool version, duration, entry/error counts, apparent and allocated totals, and JSON scan options (threads, batch size, cross-mounts, excludes). |
| Format versioning | `PRAGMA user_version` is 6. Versions 2 through 5 migrate in place; old snapshots without rollups still diff via the entry fallback, and read-only version-4 snapshots stay reportable. |
| Diff any two snapshots | Compare newest snapshots across two databases, or select snapshots by id in one database. |
| Added, removed, and moved directories | Added/removed directories are zero-filled; unchanged relocated subtrees are detected as moves with unique matching and nested-match collapsing. |
| Top N tree or flat CSV | Tree selection ranks by direct regular-file growth, with `--top` and `--flat` CSV output. |

Still open in Stage 1/Stage 2 outside these implementations:

- **Storage-format decision.** SQLite is the chosen store; the decision, alternatives, measured
  20k-entry storage numbers, and revisit triggers are written up in
  [docs/storage-format.md](docs/storage-format.md). The head-to-head benchmark against
  Parquet + DuckDB on a 10M-file tree has not been run.
- **Scale validation.** The design is bounded-memory, but this build has been sanity-checked on
  small fixtures, not yet on 10M or 50M trees.
- **Synthetic ownership.** The generator creates files as the current user; varied ownership
  needs root/chown.
- **Benchmarks against ncdu and dust.** The roadmap's Stage 2 tool comparison has not been run
  yet.

## Stage 3 implementations

The stale-report slice from the roadmap:

| Requirement | Implementation |
|---|---|
| Configurable threshold | `--older-than` accepts `d`, `w`, `m` (30 days), and `y` (365 days); the default is `365d`. Ages are measured at the snapshot's scan time. |
| Group by owner, then top-level directory | One snapshot query streams stale regular files into per-identity groups, each with per-first-path-component subgroups; terminal output shows a two-level report and CSV emits one row per group. |
| Estimate reclaimable capacity | Sums allocated bytes, which reflects blocks actually freed; falls back to apparent bytes with a note when the snapshot has no allocated sizes. |
| Common owner interface | One `Owner` value represents Unix UID/GID ownership, Windows SID ownership, or unknown ownership. Numeric identities stay stable when names cannot be resolved. |
| Unix and Windows lookup | UIDs and GIDs resolve once each through `getpwuid_r`/`getgrgid_r`; the Windows scanner records each entry's owner SID through `GetNamedSecurityInfoW`, and names resolve through `LookupAccountSidW` with the same cache. |
| Optional LDAP | `--ldap-uri`/`--ldap-base` run an `ldapsearch` lookup only when the system account database has no entry. |
| Team mapping | `--team-map` reads a plain-text map from account names, UIDs, GIDs, or SIDs to teams. The report adds a team summary and prefixes owner lines with the team. |
| Unresolvable owners | Orphaned UIDs and SIDs become `uid:<n> [unresolved]` and `sid:<sid> [unresolved]` groups; missing ownership becomes `unknown owner`. |
| Atime caveat | Reads `/proc/mounts` on Linux for `noatime`/`relatime`/`lazytime`/`strictatime`; otherwise compares atime with mtime across the snapshot. Falls back to mtime unless `--time-field` overrides it, and prints the reason. |
| Terminal and CSV output | Human-readable summary or machine-readable CSV, with metadata and warnings on stderr in CSV mode. |
| HTML report | `--html` writes a self-contained static page with inline styles, summary cards, team totals, and per-owner directory tables; all dynamic text is escaped and scan times are shown in UTC. |

Still open in Stage 3:

- **10M-tree validation.** The report streams files instead of holding them in memory, but it has
  only been exercised on small fixtures so far. The roadmap's exit criterion calls for a report
  from a 10M synthetic tree; that validation run has not been done.
- **Atime detection breadth.** Mount-option detection is Linux-only. Other platforms use the
  atime-versus-mtime heuristic and label the result as a suspicion rather than a proven mount
  fact.

## Stage 4 implementations

Scheduling, baselines, alert delivery, and retention are implemented.

| Requirement | Implementation |
|---|---|
| Scheduling | `watch` scans immediately and repeats on `--every` until stopped or `--runs` is reached. `schedule` generates cron, systemd service+timer, or Windows Task Scheduler XML for a one-shot `diskdelta scan` per tick, forwarding scan options and quoting arguments for each format. |
| Baselines | `baseline` computes a rolling mean growth rate per day from up to `--window` preceding snapshots and compares the latest interval against `baseline * --multiplier`. Supports `--group-by dir` (rollup totals) or `--group-by owner` (cached owner/team resolution), optional `--id`, and terminal or CSV output. |
| Alerts | Generic webhook delivery POSTs a JSON alert with the flagged groups. Slack (`{"text": ...}`) and email (`to`/`subject`/`text` relay payload) are thin wrappers over the same transport. Delivery is available from `baseline`, `alert`, and `watch`; only `ABOVE` groups are sent, with non-2xx responses reported as errors. |
| Retention | `retention <snapshot.db>` prunes snapshots by `--older-than AGE`, `--keep N`, or `--thin` (one per day for the last 30 days, then one per 7-day bucket); rules combine, the newest snapshot is always kept, and `--dry-run` previews removals. |
| Noise control | `--min-growth` sets a minimum absolute latest growth; groups are marked `ABOVE` only when both the multiplier threshold and the absolute guard are exceeded, and alert delivery reuses this guard. |

Still open in Stage 4:

- **Unattended validation.** The roadmap's exit check — running unattended for a week against a
  changing tree — has not been run.

## Notes and limitations

- Paths are stored as UTF-8 text, so non-UTF-8 filenames are lossy.
- `atime` is recorded but may be unreliable on `relatime`/`noatime` mounts. `stale` detects this
  from the Linux mount table or from the atime-versus-mtime distribution, falls back to mtime by
  default, and states the reason in the report rather than silently mislabeling live data.
- With hardlinks, the first path the walk visits receives the bytes and later links get zero. This
  matches `du`, but which path "owns" the bytes can vary between runs.
- Allocated size is only measured directly on Unix. Other platforms fall back to apparent size,
  and `stale` reports reclaimable capacity as apparent bytes when allocated sizes are absent.
- Windows scans capture the owner SID with one `GetNamedSecurityInfoW` call per entry. SID-to-name
  lookup is cached per distinct owner, but the per-entry security lookup is inherently more
  expensive than reading Unix ownership from metadata.
- Mount-boundary detection compares device IDs, so it is enforced on Unix. On other platforms the
  option is accepted but cannot distinguish volumes.
- Diff ranking uses regular-file bytes directly inside each directory. Symlink and special-file
  sizes still count toward cumulative totals but do not affect which directories are selected.
- Move detection is conservative: it requires a unique basename/byte/file-count match and does
  not detect renames that also changed the subtree.
- `stale` counts regular files only; symlinks and special files are not included in reclaimable
  capacity. Unresolved owners stay visible under their numeric identity rather than being dropped
  or silently merged into another group.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the build and test
commands, cross-platform requirements, and review expectations. In short: run
`cargo test --locked` on Linux, macOS, and Windows where possible, keep path/ownership/process
assumptions portable, and add a test for behavior changes.

## License

DiskDelta is licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). See [LICENSE](LICENSE). By contributing, you agree that your contributions are
licensed under the same terms.
