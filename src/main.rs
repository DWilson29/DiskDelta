use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use diskdelta::alerts::{self, AlertOptions};
use diskdelta::baseline::{self, BaselineOptions, GroupBy, DEFAULT_MULTIPLIER, DEFAULT_TOP, DEFAULT_WINDOW};
use diskdelta::owners::{LdapConfig, OwnerCache, TeamMap};
use diskdelta::retention::{self, RetentionOptions};
use diskdelta::ntfs;
use diskdelta::scanner::{self, ScanOptions, ScanStats};
use diskdelta::schedule::{self, ScheduleSpec, Scheduler};
use diskdelta::stale::{self, StaleOptions, TimeField, DEFAULT_OLDER_THAN_DAYS};
use diskdelta::synth::{self, GenOptions};
use diskdelta::{diff, store, human_bytes, human_bytes_signed};

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("{message}");
            eprintln!();
            eprintln!("{}", usage());
            return ExitCode::from(2);
        }
    };

    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Help => {
            println!("{}", usage());
            Ok(())
        }
        Command::Scan(command) => run_scan(command),
        Command::Diff(command) => run_diff(command),
        Command::Stale(command) => run_stale(command),
        Command::Baseline(command) => run_baseline(command),
        Command::Alert(command) => run_alert(command),
        Command::Watch(command) => run_watch(command),
        Command::Schedule(command) => run_schedule(command),
        Command::Retention(command) => run_retention(command),
        Command::Gen(command) => run_gen(command),
    }
}

fn usage() -> &'static str {
    r#"usage:
  diskdelta scan <path> [--out <snapshot.db>] [--threads N] [--batch N]
                [--exclude GLOB]... [--cross-mounts]
                [--ntfs [--incremental]] [--ntfs-image FILE]
  diskdelta diff <old.db> <new.db> [--old-id N] [--new-id N] [--top N] [--flat]
  diskdelta stale <snapshot.db> [--id N] [--older-than AGE] [--time-field FIELD]
                  [--top N] [--top-dirs N] [--csv] [--html FILE]
                  [--team-map FILE] [--ldap-uri URI --ldap-base DN]
  diskdelta baseline <snapshot.db> [--id N] [--group-by dir|owner]
                    [--window N] [--multiplier X] [--min-growth BYTES]
                    [--top N] [--csv]
                    [--team-map FILE] [--ldap-uri URI --ldap-base DN]
                    [--webhook URL] [--slack-webhook URL]
                    [--email-webhook URL --email-to ADDR]...
  diskdelta alert <snapshot.db> [--id N] [--group-by dir|owner]
                 [--window N] [--multiplier X] [--min-growth BYTES]
                 [--team-map FILE] [--ldap-uri URI --ldap-base DN]
                 [--webhook URL] [--slack-webhook URL]
                 [--email-webhook URL --email-to ADDR]...
  diskdelta watch <path> --out <snapshot.db> --every INTERVAL [--runs N]
                  [--threads N] [--batch N] [--exclude GLOB]... [--cross-mounts]
                  [--ntfs [--incremental]] [--ntfs-image FILE]
                  [--group-by dir|owner] [--window N] [--multiplier X]
                  [--min-growth BYTES] [--team-map FILE]
                  [--ldap-uri URI --ldap-base DN]
                  [--webhook URL] [--slack-webhook URL]
                  [--email-webhook URL --email-to ADDR]...
  diskdelta schedule <path> --out <snapshot.db>
                  [--every INTERVAL | --cron EXPR]
                  [--format cron|systemd|task-scheduler] [--name NAME]
                  [--binary PATH] [--output-dir DIR]
                  [--threads N] [--batch N] [--exclude GLOB]... [--cross-mounts]
                  [--ntfs [--incremental]] [--ntfs-image FILE]
  diskdelta retention <snapshot.db> [--older-than AGE] [--keep N]
                  [--thin] [--dry-run]
  diskdelta gen <path> --files N [--depth N] [--seed N] [--max-size BYTES] [--force]
  diskdelta help

scan writes a snapshot to --out, or prints one TSV line per entry without it.
diff compares the newest snapshots in two databases, or the snapshots selected
with --old-id and --new-id. --top 0 means no limit.

stale reports regular files untouched for --older-than (default 365d), grouped
by owner and then top-level directory. AGE accepts d, w, m (30 days), and y
(365 days). --time-field may be atime or mtime; by default the report detects
whether atime is reliable and falls back to mtime when it is not. --html writes
a self-contained static HTML report in addition to the terminal or CSV output.

--team-map reads a plain-text map from account or group names to teams, for
example 'alice = Finance' or 'uid:1003 = Finance'. --ldap-uri and --ldap-base
opt in to an ldapsearch fallback when the system user database has no entry.

baseline compares the newest snapshot's growth with a rolling average of
recent snapshots, grouped by directory (default) or owner. --window N is the
number of preceding snapshots used as history (default 5, at least 2 required).
Each interval's growth is normalized to bytes per day; a group is marked ABOVE
when its latest growth exceeds the historical mean multiplied by --multiplier
(default 2.0) and exceeds --min-growth (default 0). --top 0 means no limit.

--webhook POSTs a JSON alert containing the above-baseline groups to URL.
--slack-webhook sends a Slack incoming-webhook {"text": ...} payload, and
--email-webhook with --email-to sends a relay-webhook email payload. Slack and
email are thin wrappers over the webhook transport; https URLs use curl (set
DISKDELTA_CURL to override it). baseline only delivers when at least one group
is above baseline; alert delivers without printing the full baseline table.

watch scans immediately and then repeats every INTERVAL while the process runs,
appending a snapshot each time. INTERVAL accepts s, m, h, d, and w units (for
example 30m, 24h, or 1h30m). --runs N stops after N scans (default: unlimited);
scan errors are logged and retried on the next interval. When a webhook is
configured, watch evaluates the baseline after each scan and alerts once at
least three snapshots exist and a group is above baseline.

schedule writes ready-to-install scheduler configuration for the same scan job
instead of running a long-lived process. --format defaults to systemd on Linux,
Task Scheduler on Windows, and cron elsewhere. --every is required for systemd
and Task Scheduler; cron accepts --every when cron can express the interval
exactly, or an explicit five-field --cron expression (for example '0 2 * * *').
--binary defaults to the current executable. Without --output-dir the generated
file is printed to stdout (systemd prints its service and timer files with
headers); with --output-dir the files are written there.

retention prunes snapshots from a database. --older-than removes snapshots
scanned more than AGE ago (d, w, m, y), --keep N keeps only the newest N, and
--thin keeps one snapshot per day for the last 30 days and one per week before
that. Rules combine, at least one is required, and the newest snapshot is
always kept. --dry-run lists what would be removed without deleting it.

--exclude may be repeated. A pattern without / matches a file name at any
depth (for example '*.tmp' or 'node_modules'); a pattern with / matches the
snapshot-relative path (for example 'data/cache/**').
--cross-mounts opts in to walking across filesystem boundaries; the default
stays on the root filesystem.

--ntfs opts in to the Windows NTFS MFT fast path on a local drive path (for
example C:\). --incremental replays the USN journal since the previous
fast-path snapshot and falls back to a full MFT scan when the journal id
changes or wraps. Without elevation the fast path prints a warning and falls
back to the portable scanner. --ntfs-image reads a raw NTFS image file instead
of a live volume (the path is the directory inside the image, usually /).

counts and sizes accept suffixes: 1M, 10M, 1G (powers of 1000)."#
}

enum Command {
    Help,
    Scan(ScanCommand),
    Diff(DiffCommand),
    Stale(StaleCommand),
    Baseline(BaselineCommand),
    Alert(AlertCommand),
    Watch(WatchCommand),
    Schedule(ScheduleCommand),
    Retention(RetentionCommand),
    Gen(GenCommand),
}

struct ScanCommand {
    root: PathBuf,
    out: Option<PathBuf>,
    threads: Option<usize>,
    batch_size: Option<usize>,
    excludes: Vec<String>,
    cross_mounts: bool,
    ntfs: bool,
    incremental: bool,
    ntfs_image: Option<PathBuf>,
}

struct DiffCommand {
    old_db: PathBuf,
    new_db: PathBuf,
    old_id: Option<i64>,
    new_id: Option<i64>,
    top: usize,
    flat: bool,
}

struct StaleCommand {
    db: PathBuf,
    id: Option<i64>,
    older_than_seconds: i64,
    time_field: Option<TimeField>,
    top_owners: usize,
    top_dirs: usize,
    csv: bool,
    html: Option<PathBuf>,
    team_map: Option<PathBuf>,
    ldap_uri: Option<String>,
    ldap_base: Option<String>,
}

struct BaselineCommand {
    db: PathBuf,
    id: Option<i64>,
    group_by: GroupBy,
    window: usize,
    multiplier: f64,
    min_growth_bytes: u64,
    top: usize,
    csv: bool,
    team_map: Option<PathBuf>,
    ldap_uri: Option<String>,
    ldap_base: Option<String>,
    alerts: AlertOptions,
}

struct AlertCommand {
    db: PathBuf,
    id: Option<i64>,
    group_by: GroupBy,
    window: usize,
    multiplier: f64,
    min_growth_bytes: u64,
    team_map: Option<PathBuf>,
    ldap_uri: Option<String>,
    ldap_base: Option<String>,
    alerts: AlertOptions,
}

struct WatchCommand {
    scan: ScanCommand,
    interval_seconds: u64,
    runs: Option<u64>,
    group_by: GroupBy,
    window: usize,
    multiplier: f64,
    min_growth_bytes: u64,
    team_map: Option<PathBuf>,
    ldap_uri: Option<String>,
    ldap_base: Option<String>,
    alerts: AlertOptions,
}

struct ScheduleCommand {
    scan: ScanCommand,
    scheduler: Scheduler,
    interval_seconds: Option<u64>,
    cron_expression: Option<String>,
    name: String,
    binary: String,
    output_dir: Option<PathBuf>,
}

struct RetentionCommand {
    db: PathBuf,
    older_than_seconds: Option<i64>,
    keep: Option<usize>,
    thin: bool,
    dry_run: bool,
}

struct GenCommand {
    options: GenOptions,
}

fn parse_command(args: &[OsString]) -> Result<Command, String> {
    if args.is_empty() {
        return Err("error: missing command".to_string());
    }

    let first = args[0].to_str().unwrap_or("");
    match first {
        "help" | "-h" | "--help" => Ok(Command::Help),
        "scan" => parse_scan(&args[1..]),
        "diff" => parse_diff(&args[1..]),
        "stale" => parse_stale(&args[1..]),
        "baseline" => parse_baseline(&args[1..]),
        "alert" | "alerts" => parse_alert(&args[1..]),
        "watch" => parse_watch(&args[1..]),
        "schedule" => parse_schedule(&args[1..]),
        "retention" | "prune" => parse_retention(&args[1..]),
        "gen" | "generate" => parse_gen(&args[1..]),
        // Keep the Stage 0 invocation working: `diskdelta <path>` scans.
        _ => parse_scan(args),
    }
}

fn parse_scan(args: &[OsString]) -> Result<Command, String> {
    let mut root: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut threads: Option<usize> = None;
    let mut batch_size: Option<usize> = None;
    let mut excludes: Vec<String> = Vec::new();
    let mut cross_mounts = false;
    let mut ntfs = false;
    let mut incremental = false;
    let mut ntfs_image: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--") => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| "error: -- requires a directory".to_string())?;
                set_once(&mut root, PathBuf::from(value), "directory")?;
                index += 2;
                continue;
            }
            Some("--out") | Some("-o") | Some("--db") => {
                let value = take_value(args, &mut index, "--out")?;
                set_once(&mut out, PathBuf::from(value), "output")?;
            }
            Some(value) if value.starts_with("--out=") || value.starts_with("-o=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --out requires a path".to_string());
                }
                set_once(&mut out, PathBuf::from(path), "output")?;
            }
            Some(value) if value.starts_with("--db=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --db requires a path".to_string());
                }
                set_once(&mut out, PathBuf::from(path), "output")?;
            }
            Some("--threads") => {
                let value = take_value(args, &mut index, "--threads")?;
                threads = Some(parse_positive_usize(value, "--threads")?);
            }
            Some(value) if value.starts_with("--threads=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                threads = Some(parse_positive_usize(OsStr::new(value), "--threads")?);
            }
            Some("--batch") => {
                let value = take_value(args, &mut index, "--batch")?;
                batch_size = Some(parse_positive_usize(value, "--batch")?);
            }
            Some(value) if value.starts_with("--batch=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                batch_size = Some(parse_positive_usize(OsStr::new(value), "--batch")?);
            }
            Some("--exclude") => {
                let value = take_value(args, &mut index, "--exclude")?;
                excludes.push(parse_glob(value, "--exclude")?);
            }
            Some(value) if value.starts_with("--exclude=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                excludes.push(parse_glob(OsStr::new(value), "--exclude")?);
            }
            Some("--cross-mounts") => cross_mounts = true,
            Some("--ntfs") | Some("--fast-path") => ntfs = true,
            Some("--incremental") => {
                ntfs = true;
                incremental = true;
            }
            Some("--ntfs-image") => {
                let value = take_value(args, &mut index, "--ntfs-image")?;
                ntfs = true;
                set_once(&mut ntfs_image, PathBuf::from(value), "NTFS image")?;
            }
            Some(value) if value.starts_with("--ntfs-image=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --ntfs-image requires a path".to_string());
                }
                ntfs = true;
                set_once(&mut ntfs_image, PathBuf::from(path), "NTFS image")?;
            }
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut root, PathBuf::from(arg), "directory")?,
        }

        index += 1;
    }

    let root = root.ok_or_else(|| "error: missing directory".to_string())?;
    Ok(Command::Scan(ScanCommand {
        root,
        out,
        threads,
        batch_size,
        excludes,
        cross_mounts,
        ntfs,
        incremental,
        ntfs_image,
    }))
}

fn parse_diff(args: &[OsString]) -> Result<Command, String> {
    let mut databases: Vec<PathBuf> = Vec::new();
    let mut old_id: Option<i64> = None;
    let mut new_id: Option<i64> = None;
    let mut top: usize = 20;
    let mut flat = false;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--old-id") => {
                let value = take_value(args, &mut index, "--old-id")?;
                old_id = Some(parse_snapshot_id(value, "--old-id")?);
            }
            Some(value) if value.starts_with("--old-id=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                old_id = Some(parse_snapshot_id(OsStr::new(value), "--old-id")?);
            }
            Some("--new-id") => {
                let value = take_value(args, &mut index, "--new-id")?;
                new_id = Some(parse_snapshot_id(value, "--new-id")?);
            }
            Some(value) if value.starts_with("--new-id=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                new_id = Some(parse_snapshot_id(OsStr::new(value), "--new-id")?);
            }
            Some("--top") => {
                let value = take_value(args, &mut index, "--top")?;
                top = parse_usize(value, "--top")?;
            }
            Some(value) if value.starts_with("--top=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                top = parse_usize(OsStr::new(value), "--top")?;
            }
            Some("--flat") => flat = true,
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => databases.push(PathBuf::from(arg)),
        }

        index += 1;
    }

    if databases.len() != 2 {
        return Err("error: diff requires exactly two snapshot databases".to_string());
    }

    Ok(Command::Diff(DiffCommand {
        old_db: databases.remove(0),
        new_db: databases.remove(0),
        old_id,
        new_id,
        top,
        flat,
    }))
}

fn parse_stale(args: &[OsString]) -> Result<Command, String> {
    let mut db: Option<PathBuf> = None;
    let mut id: Option<i64> = None;
    let mut older_than_seconds: i64 = (DEFAULT_OLDER_THAN_DAYS * 86_400) as i64;
    let mut time_field: Option<TimeField> = None;
    let mut top_owners: usize = 20;
    let mut top_dirs: usize = 20;
    let mut csv = false;
    let mut html: Option<PathBuf> = None;
    let mut team_map: Option<PathBuf> = None;
    let mut ldap_uri: Option<String> = None;
    let mut ldap_base: Option<String> = None;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--id") => {
                let value = take_value(args, &mut index, "--id")?;
                id = Some(parse_snapshot_id(value, "--id")?);
            }
            Some(value) if value.starts_with("--id=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                id = Some(parse_snapshot_id(OsStr::new(value), "--id")?);
            }
            Some("--older-than") => {
                let value = take_value(args, &mut index, "--older-than")?;
                older_than_seconds = parse_age_seconds(value, "--older-than")?;
            }
            Some(value) if value.starts_with("--older-than=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                older_than_seconds = parse_age_seconds(OsStr::new(value), "--older-than")?;
            }
            Some("--time-field") => {
                let value = take_value(args, &mut index, "--time-field")?;
                time_field = Some(parse_time_field(value, "--time-field")?);
            }
            Some(value) if value.starts_with("--time-field=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                time_field = Some(parse_time_field(OsStr::new(value), "--time-field")?);
            }
            Some("--top") => {
                let value = take_value(args, &mut index, "--top")?;
                top_owners = parse_usize(value, "--top")?;
            }
            Some(value) if value.starts_with("--top=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                top_owners = parse_usize(OsStr::new(value), "--top")?;
            }
            Some("--top-dirs") => {
                let value = take_value(args, &mut index, "--top-dirs")?;
                top_dirs = parse_usize(value, "--top-dirs")?;
            }
            Some(value) if value.starts_with("--top-dirs=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                top_dirs = parse_usize(OsStr::new(value), "--top-dirs")?;
            }
            Some("--csv") => csv = true,
            Some("--html") => {
                let value = take_value(args, &mut index, "--html")?;
                set_once(&mut html, PathBuf::from(value), "HTML output")?;
            }
            Some(value) if value.starts_with("--html=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --html requires a path".to_string());
                }
                set_once(&mut html, PathBuf::from(path), "HTML output")?;
            }
            Some("--team-map") => {
                let value = take_value(args, &mut index, "--team-map")?;
                set_once(&mut team_map, PathBuf::from(value), "team map")?;
            }
            Some(value) if value.starts_with("--team-map=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --team-map requires a path".to_string());
                }
                set_once(&mut team_map, PathBuf::from(path), "team map")?;
            }
            Some("--ldap-uri") => {
                let value = take_value(args, &mut index, "--ldap-uri")?;
                set_once(
                    &mut ldap_uri,
                    parse_text(value, "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some(value) if value.starts_with("--ldap-uri=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_uri,
                    parse_text(OsStr::new(text), "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some("--ldap-base") => {
                let value = take_value(args, &mut index, "--ldap-base")?;
                set_once(
                    &mut ldap_base,
                    parse_text(value, "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with("--ldap-base=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_base,
                    parse_text(OsStr::new(text), "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut db, PathBuf::from(arg), "snapshot database")?,
        }

        index += 1;
    }

    let db = db.ok_or_else(|| "error: stale requires a snapshot database".to_string())?;
    if ldap_uri.is_some() != ldap_base.is_some() {
        return Err(
            "error: --ldap-uri and --ldap-base must be given together".to_string(),
        );
    }

    Ok(Command::Stale(StaleCommand {
        db,
        id,
        older_than_seconds,
        time_field,
        top_owners,
        top_dirs,
        csv,
        html,
        team_map,
        ldap_uri,
        ldap_base,
    }))
}

fn parse_baseline(args: &[OsString]) -> Result<Command, String> {
    let mut db: Option<PathBuf> = None;
    let mut id: Option<i64> = None;
    let mut group_by: Option<GroupBy> = None;
    let mut window: Option<usize> = None;
    let mut multiplier: Option<f64> = None;
    let mut min_growth_bytes: Option<u64> = None;
    let mut top: Option<usize> = None;
    let mut csv = false;
    let mut team_map: Option<PathBuf> = None;
    let mut ldap_uri: Option<String> = None;
    let mut ldap_base: Option<String> = None;
    let mut alerts = AlertOptions::default();
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        if parse_alert_flag(args, &mut index, text, &mut alerts)? {
            index += 1;
            continue;
        }

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--id") => {
                let value = take_value(args, &mut index, "--id")?;
                set_once(&mut id, parse_snapshot_id(value, "--id")?, "snapshot id")?;
            }
            Some(value) if value.starts_with("--id=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut id,
                    parse_snapshot_id(OsStr::new(value), "--id")?,
                    "snapshot id",
                )?;
            }
            Some("--group-by") | Some("--by") => {
                let flag = if text == Some("--by") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = take_value(args, &mut index, flag)?;
                set_once(&mut group_by, parse_group_by(value, flag)?, "grouping")?;
            }
            Some(value) if value.starts_with("--group-by=") || value.starts_with("--by=") => {
                let flag = if value.starts_with("--by=") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut group_by,
                    parse_group_by(OsStr::new(value), flag)?,
                    "grouping",
                )?;
            }
            Some("--window") => {
                let value = take_value(args, &mut index, "--window")?;
                set_once(&mut window, parse_window(value)?, "window")?;
            }
            Some(value) if value.starts_with("--window=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(&mut window, parse_window(OsStr::new(value))?, "window")?;
            }
            Some("--multiplier") => {
                let value = take_value(args, &mut index, "--multiplier")?;
                set_once(
                    &mut multiplier,
                    parse_multiplier(value, "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some(value) if value.starts_with("--multiplier=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut multiplier,
                    parse_multiplier(OsStr::new(value), "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some("--min-growth") => {
                let value = take_value(args, &mut index, "--min-growth")?;
                set_once(
                    &mut min_growth_bytes,
                    parse_count(value, "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some(value) if value.starts_with("--min-growth=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut min_growth_bytes,
                    parse_count(OsStr::new(value), "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some("--top") => {
                let value = take_value(args, &mut index, "--top")?;
                set_once(&mut top, parse_usize(value, "--top")?, "top")?;
            }
            Some(value) if value.starts_with("--top=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(&mut top, parse_usize(OsStr::new(value), "--top")?, "top")?;
            }
            Some("--csv") => csv = true,
            Some("--team-map") => {
                let value = take_value(args, &mut index, "--team-map")?;
                set_once(&mut team_map, PathBuf::from(value), "team map")?;
            }
            Some(value) if value.starts_with("--team-map=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --team-map requires a path".to_string());
                }
                set_once(&mut team_map, PathBuf::from(path), "team map")?;
            }
            Some("--ldap-uri") => {
                let value = take_value(args, &mut index, "--ldap-uri")?;
                set_once(
                    &mut ldap_uri,
                    parse_text(value, "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some(value) if value.starts_with("--ldap-uri=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_uri,
                    parse_text(OsStr::new(text), "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some("--ldap-base") => {
                let value = take_value(args, &mut index, "--ldap-base")?;
                set_once(
                    &mut ldap_base,
                    parse_text(value, "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with("--ldap-base=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_base,
                    parse_text(OsStr::new(text), "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut db, PathBuf::from(arg), "snapshot database")?,
        }

        index += 1;
    }

    let db = db.ok_or_else(|| "error: baseline requires a snapshot database".to_string())?;
    if ldap_uri.is_some() != ldap_base.is_some() {
        return Err(
            "error: --ldap-uri and --ldap-base must be given together".to_string(),
        );
    }
    alerts.validate().map_err(|err| format!("error: {err}"))?;

    Ok(Command::Baseline(BaselineCommand {
        db,
        id,
        group_by: group_by.unwrap_or(GroupBy::Directory),
        window: window.unwrap_or(DEFAULT_WINDOW),
        multiplier: multiplier.unwrap_or(DEFAULT_MULTIPLIER),
        min_growth_bytes: min_growth_bytes.unwrap_or(0),
        top: top.unwrap_or(DEFAULT_TOP),
        csv,
        team_map,
        ldap_uri,
        ldap_base,
        alerts,
    }))
}

fn parse_alert(args: &[OsString]) -> Result<Command, String> {
    let mut db: Option<PathBuf> = None;
    let mut id: Option<i64> = None;
    let mut group_by: Option<GroupBy> = None;
    let mut window: Option<usize> = None;
    let mut multiplier: Option<f64> = None;
    let mut min_growth_bytes: Option<u64> = None;
    let mut team_map: Option<PathBuf> = None;
    let mut ldap_uri: Option<String> = None;
    let mut ldap_base: Option<String> = None;
    let mut alerts = AlertOptions::default();
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        if parse_alert_flag(args, &mut index, text, &mut alerts)? {
            index += 1;
            continue;
        }

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--id") => {
                let value = take_value(args, &mut index, "--id")?;
                set_once(&mut id, parse_snapshot_id(value, "--id")?, "snapshot id")?;
            }
            Some(value) if value.starts_with("--id=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut id,
                    parse_snapshot_id(OsStr::new(value), "--id")?,
                    "snapshot id",
                )?;
            }
            Some("--group-by") | Some("--by") => {
                let flag = if text == Some("--by") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = take_value(args, &mut index, flag)?;
                set_once(&mut group_by, parse_group_by(value, flag)?, "grouping")?;
            }
            Some(value) if value.starts_with("--group-by=") || value.starts_with("--by=") => {
                let flag = if value.starts_with("--by=") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut group_by,
                    parse_group_by(OsStr::new(value), flag)?,
                    "grouping",
                )?;
            }
            Some("--window") => {
                let value = take_value(args, &mut index, "--window")?;
                set_once(&mut window, parse_window(value)?, "window")?;
            }
            Some(value) if value.starts_with("--window=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(&mut window, parse_window(OsStr::new(value))?, "window")?;
            }
            Some("--multiplier") => {
                let value = take_value(args, &mut index, "--multiplier")?;
                set_once(
                    &mut multiplier,
                    parse_multiplier(value, "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some(value) if value.starts_with("--multiplier=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut multiplier,
                    parse_multiplier(OsStr::new(value), "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some("--min-growth") => {
                let value = take_value(args, &mut index, "--min-growth")?;
                set_once(
                    &mut min_growth_bytes,
                    parse_count(value, "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some(value) if value.starts_with("--min-growth=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut min_growth_bytes,
                    parse_count(OsStr::new(value), "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some("--team-map") => {
                let value = take_value(args, &mut index, "--team-map")?;
                set_once(&mut team_map, PathBuf::from(value), "team map")?;
            }
            Some(value) if value.starts_with("--team-map=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --team-map requires a path".to_string());
                }
                set_once(&mut team_map, PathBuf::from(path), "team map")?;
            }
            Some("--ldap-uri") => {
                let value = take_value(args, &mut index, "--ldap-uri")?;
                set_once(
                    &mut ldap_uri,
                    parse_text(value, "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some(value) if value.starts_with("--ldap-uri=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_uri,
                    parse_text(OsStr::new(text), "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some("--ldap-base") => {
                let value = take_value(args, &mut index, "--ldap-base")?;
                set_once(
                    &mut ldap_base,
                    parse_text(value, "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with("--ldap-base=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_base,
                    parse_text(OsStr::new(text), "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut db, PathBuf::from(arg), "snapshot database")?,
        }

        index += 1;
    }

    let db = db.ok_or_else(|| "error: alert requires a snapshot database".to_string())?;
    if ldap_uri.is_some() != ldap_base.is_some() {
        return Err(
            "error: --ldap-uri and --ldap-base must be given together".to_string(),
        );
    }
    alerts.validate().map_err(|err| format!("error: {err}"))?;
    if !alerts.is_configured() {
        return Err(
            "error: alert requires --webhook, --slack-webhook, or --email-webhook".to_string(),
        );
    }

    Ok(Command::Alert(AlertCommand {
        db,
        id,
        group_by: group_by.unwrap_or(GroupBy::Directory),
        window: window.unwrap_or(DEFAULT_WINDOW),
        multiplier: multiplier.unwrap_or(DEFAULT_MULTIPLIER),
        min_growth_bytes: min_growth_bytes.unwrap_or(0),
        team_map,
        ldap_uri,
        ldap_base,
        alerts,
    }))
}

/// Parse the alert destination flags shared by `baseline`, `alert`, and
/// `watch`. Returns `true` when the current argument was consumed.
fn parse_alert_flag(
    args: &[OsString],
    index: &mut usize,
    text: Option<&str>,
    alerts: &mut AlertOptions,
) -> Result<bool, String> {
    match text {
        Some("--webhook") => {
            let value = take_value(args, index, "--webhook")?;
            set_once(
                &mut alerts.webhook,
                parse_text(value, "--webhook")?,
                "webhook",
            )?;
            Ok(true)
        }
        Some(value) if value.starts_with("--webhook=") => {
            let value = value.splitn(2, '=').nth(1).unwrap_or("");
            set_once(
                &mut alerts.webhook,
                parse_text(OsStr::new(value), "--webhook")?,
                "webhook",
            )?;
            Ok(true)
        }
        Some("--slack-webhook") | Some("--slack") => {
            let flag = if text == Some("--slack") {
                "--slack"
            } else {
                "--slack-webhook"
            };
            let value = take_value(args, index, flag)?;
            set_once(
                &mut alerts.slack_webhook,
                parse_text(value, flag)?,
                "Slack webhook",
            )?;
            Ok(true)
        }
        Some(value) if value.starts_with("--slack-webhook=") || value.starts_with("--slack=") => {
            let flag = if value.starts_with("--slack=") {
                "--slack"
            } else {
                "--slack-webhook"
            };
            let value = value.splitn(2, '=').nth(1).unwrap_or("");
            set_once(
                &mut alerts.slack_webhook,
                parse_text(OsStr::new(value), flag)?,
                "Slack webhook",
            )?;
            Ok(true)
        }
        Some("--email-webhook") => {
            let value = take_value(args, index, "--email-webhook")?;
            set_once(
                &mut alerts.email_webhook,
                parse_text(value, "--email-webhook")?,
                "email webhook",
            )?;
            Ok(true)
        }
        Some(value) if value.starts_with("--email-webhook=") => {
            let value = value.splitn(2, '=').nth(1).unwrap_or("");
            set_once(
                &mut alerts.email_webhook,
                parse_text(OsStr::new(value), "--email-webhook")?,
                "email webhook",
            )?;
            Ok(true)
        }
        Some("--email-to") | Some("--email") => {
            let flag = if text == Some("--email") {
                "--email"
            } else {
                "--email-to"
            };
            let value = take_value(args, index, flag)?;
            parse_email_recipients(value, flag, &mut alerts.email_to)?;
            Ok(true)
        }
        Some(value) if value.starts_with("--email-to=") || value.starts_with("--email=") => {
            let flag = if value.starts_with("--email=") {
                "--email"
            } else {
                "--email-to"
            };
            let value = value.splitn(2, '=').nth(1).unwrap_or("");
            parse_email_recipients(OsStr::new(value), flag, &mut alerts.email_to)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_email_recipients(
    value: &OsStr,
    flag: &str,
    recipients: &mut Vec<String>,
) -> Result<(), String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires valid UTF-8"))?;
    let mut added = 0;
    for part in text.split(',') {
        let recipient = part.trim();
        if recipient.is_empty() {
            continue;
        }
        if !recipient.contains('@') {
            return Err(format!(
                "error: {flag} requires an email address (got '{recipient}')"
            ));
        }
        recipients.push(recipient.to_string());
        added += 1;
    }
    if added == 0 {
        return Err(format!("error: {flag} requires an email address"));
    }
    Ok(())
}

fn parse_watch(args: &[OsString]) -> Result<Command, String> {
    let mut interval_seconds: Option<u64> = None;
    let mut runs: Option<u64> = None;
    let mut group_by: Option<GroupBy> = None;
    let mut window: Option<usize> = None;
    let mut multiplier: Option<f64> = None;
    let mut min_growth_bytes: Option<u64> = None;
    let mut team_map: Option<PathBuf> = None;
    let mut ldap_uri: Option<String> = None;
    let mut ldap_base: Option<String> = None;
    let mut alerts = AlertOptions::default();
    let mut scan_args: Vec<OsString> = Vec::new();
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        if parse_alert_flag(args, &mut index, text, &mut alerts)? {
            index += 1;
            continue;
        }

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--every") => {
                let value = take_value(args, &mut index, "--every")?;
                let seconds = parse_interval_flag(value, "--every")?;
                if interval_seconds.replace(seconds).is_some() {
                    return Err("error: --every given more than once".to_string());
                }
            }
            Some(value) if value.starts_with("--every=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let seconds = parse_interval_flag(OsStr::new(value), "--every")?;
                if interval_seconds.replace(seconds).is_some() {
                    return Err("error: --every given more than once".to_string());
                }
            }
            Some("--runs") => {
                let value = take_value(args, &mut index, "--runs")?;
                runs = Some(parse_positive_u64(value, "--runs")?);
            }
            Some(value) if value.starts_with("--runs=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                runs = Some(parse_positive_u64(OsStr::new(value), "--runs")?);
            }
            Some("--group-by") | Some("--by") => {
                let flag = if text == Some("--by") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = take_value(args, &mut index, flag)?;
                set_once(&mut group_by, parse_group_by(value, flag)?, "grouping")?;
            }
            Some(value) if value.starts_with("--group-by=") || value.starts_with("--by=") => {
                let flag = if value.starts_with("--by=") {
                    "--by"
                } else {
                    "--group-by"
                };
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut group_by,
                    parse_group_by(OsStr::new(value), flag)?,
                    "grouping",
                )?;
            }
            Some("--window") => {
                let value = take_value(args, &mut index, "--window")?;
                set_once(&mut window, parse_window(value)?, "window")?;
            }
            Some(value) if value.starts_with("--window=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(&mut window, parse_window(OsStr::new(value))?, "window")?;
            }
            Some("--multiplier") => {
                let value = take_value(args, &mut index, "--multiplier")?;
                set_once(
                    &mut multiplier,
                    parse_multiplier(value, "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some(value) if value.starts_with("--multiplier=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut multiplier,
                    parse_multiplier(OsStr::new(value), "--multiplier")?,
                    "multiplier",
                )?;
            }
            Some("--min-growth") => {
                let value = take_value(args, &mut index, "--min-growth")?;
                set_once(
                    &mut min_growth_bytes,
                    parse_count(value, "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some(value) if value.starts_with("--min-growth=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut min_growth_bytes,
                    parse_count(OsStr::new(value), "--min-growth")?,
                    "minimum growth",
                )?;
            }
            Some("--team-map") => {
                let value = take_value(args, &mut index, "--team-map")?;
                set_once(&mut team_map, PathBuf::from(value), "team map")?;
            }
            Some(value) if value.starts_with("--team-map=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --team-map requires a path".to_string());
                }
                set_once(&mut team_map, PathBuf::from(path), "team map")?;
            }
            Some("--ldap-uri") => {
                let value = take_value(args, &mut index, "--ldap-uri")?;
                set_once(
                    &mut ldap_uri,
                    parse_text(value, "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some(value) if value.starts_with("--ldap-uri=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_uri,
                    parse_text(OsStr::new(text), "--ldap-uri")?,
                    "LDAP URI",
                )?;
            }
            Some("--ldap-base") => {
                let value = take_value(args, &mut index, "--ldap-base")?;
                set_once(
                    &mut ldap_base,
                    parse_text(value, "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            Some(value) if value.starts_with("--ldap-base=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut ldap_base,
                    parse_text(OsStr::new(text), "--ldap-base")?,
                    "LDAP base DN",
                )?;
            }
            _ => scan_args.push(arg.clone()),
        }

        index += 1;
    }

    let interval_seconds =
        interval_seconds.ok_or_else(|| "error: watch requires --every INTERVAL".to_string())?;
    if ldap_uri.is_some() != ldap_base.is_some() {
        return Err(
            "error: --ldap-uri and --ldap-base must be given together".to_string(),
        );
    }
    alerts.validate().map_err(|err| format!("error: {err}"))?;
    let scan = match parse_scan(&scan_args)? {
        Command::Scan(scan) => scan,
        Command::Help => return Ok(Command::Help),
        _ => unreachable!("parse_scan only returns scan or help"),
    };
    if scan.out.is_none() {
        return Err("error: watch requires --out <snapshot.db>".to_string());
    }

    Ok(Command::Watch(WatchCommand {
        scan,
        interval_seconds,
        runs,
        group_by: group_by.unwrap_or(GroupBy::Directory),
        window: window.unwrap_or(DEFAULT_WINDOW),
        multiplier: multiplier.unwrap_or(DEFAULT_MULTIPLIER),
        min_growth_bytes: min_growth_bytes.unwrap_or(0),
        team_map,
        ldap_uri,
        ldap_base,
        alerts,
    }))
}

fn parse_schedule(args: &[OsString]) -> Result<Command, String> {
    let mut scheduler: Option<Scheduler> = None;
    let mut interval_seconds: Option<u64> = None;
    let mut cron_expression: Option<String> = None;
    let mut name: Option<String> = None;
    let mut binary: Option<String> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut scan_args: Vec<OsString> = Vec::new();
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--format") => {
                let value = take_value(args, &mut index, "--format")?;
                let parsed = parse_scheduler(value, "--format")?;
                set_once(&mut scheduler, parsed, "format")?;
            }
            Some(value) if value.starts_with("--format=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let parsed = parse_scheduler(OsStr::new(value), "--format")?;
                set_once(&mut scheduler, parsed, "format")?;
            }
            Some("--every") => {
                let value = take_value(args, &mut index, "--every")?;
                let seconds = parse_interval_flag(value, "--every")?;
                set_once(&mut interval_seconds, seconds, "interval")?;
            }
            Some(value) if value.starts_with("--every=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let seconds = parse_interval_flag(OsStr::new(value), "--every")?;
                set_once(&mut interval_seconds, seconds, "interval")?;
            }
            Some("--cron") => {
                let value = take_value(args, &mut index, "--cron")?;
                let expression = parse_text(value, "--cron")?;
                set_once(&mut cron_expression, expression, "cron expression")?;
            }
            Some(value) if value.starts_with("--cron=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let expression = parse_text(OsStr::new(value), "--cron")?;
                set_once(&mut cron_expression, expression, "cron expression")?;
            }
            Some("--name") => {
                let value = take_value(args, &mut index, "--name")?;
                let name_value = parse_schedule_name(value)?;
                set_once(&mut name, name_value, "schedule name")?;
            }
            Some(value) if value.starts_with("--name=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let name_value = parse_schedule_name(OsStr::new(value))?;
                set_once(&mut name, name_value, "schedule name")?;
            }
            Some("--binary") => {
                let value = take_value(args, &mut index, "--binary")?;
                let path = parse_text(value, "--binary")?;
                set_once(&mut binary, path, "binary path")?;
            }
            Some(value) if value.starts_with("--binary=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                let path = parse_text(OsStr::new(value), "--binary")?;
                set_once(&mut binary, path, "binary path")?;
            }
            Some("--output-dir") => {
                let value = take_value(args, &mut index, "--output-dir")?;
                set_once(&mut output_dir, PathBuf::from(value), "output directory")?;
            }
            Some(value) if value.starts_with("--output-dir=") => {
                let path = value.splitn(2, '=').nth(1).unwrap_or("");
                if path.is_empty() {
                    return Err("error: --output-dir requires a path".to_string());
                }
                set_once(&mut output_dir, PathBuf::from(path), "output directory")?;
            }
            _ => scan_args.push(arg.clone()),
        }

        index += 1;
    }

    let scheduler = scheduler.unwrap_or_else(Scheduler::default_for_platform);
    match scheduler {
        Scheduler::Cron => {
            if interval_seconds.is_some() && cron_expression.is_some() {
                return Err(
                    "error: give either --every or --cron for cron, not both".to_string(),
                );
            }
            if let Some(expression) = &cron_expression {
                let normalized = schedule::validate_cron_expression(expression)
                    .map_err(|err| format!("error: --cron: {err}"))?;
                cron_expression = Some(normalized);
            }
            if interval_seconds.is_none() && cron_expression.is_none() {
                return Err("error: cron format requires --every or --cron".to_string());
            }
        }
        _ => {
            if cron_expression.is_some() {
                return Err(format!(
                    "error: --cron is only valid with --format cron (got {scheduler})"
                ));
            }
            if interval_seconds.is_none() {
                return Err(format!("error: {scheduler} format requires --every INTERVAL"));
            }
        }
    }

    let scan = match parse_scan(&scan_args)? {
        Command::Scan(scan) => scan,
        Command::Help => return Ok(Command::Help),
        _ => unreachable!("parse_scan only returns scan or help"),
    };
    if scan.out.is_none() {
        return Err("error: schedule requires --out <snapshot.db>".to_string());
    }

    let binary = binary.unwrap_or_else(|| {
        env::current_exe()
            .ok()
            .and_then(|path| path.to_str().map(str::to_string))
            .unwrap_or_else(|| "diskdelta".to_string())
    });

    Ok(Command::Schedule(ScheduleCommand {
        scan,
        scheduler,
        interval_seconds,
        cron_expression,
        name: name.unwrap_or_else(|| "diskdelta".to_string()),
        binary,
        output_dir,
    }))
}

fn parse_retention(args: &[OsString]) -> Result<Command, String> {
    let mut db: Option<PathBuf> = None;
    let mut older_than_seconds: Option<i64> = None;
    let mut keep: Option<usize> = None;
    let mut thin = false;
    let mut dry_run = false;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--older-than") => {
                let value = take_value(args, &mut index, "--older-than")?;
                set_once(
                    &mut older_than_seconds,
                    parse_age_seconds(value, "--older-than")?,
                    "age threshold",
                )?;
            }
            Some(value) if value.starts_with("--older-than=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut older_than_seconds,
                    parse_age_seconds(OsStr::new(text), "--older-than")?,
                    "age threshold",
                )?;
            }
            Some("--keep") => {
                let value = take_value(args, &mut index, "--keep")?;
                set_once(&mut keep, parse_positive_usize(value, "--keep")?, "keep count")?;
            }
            Some(value) if value.starts_with("--keep=") => {
                let text = value.splitn(2, '=').nth(1).unwrap_or("");
                set_once(
                    &mut keep,
                    parse_positive_usize(OsStr::new(text), "--keep")?,
                    "keep count",
                )?;
            }
            Some("--thin") => thin = true,
            Some("--dry-run") => dry_run = true,
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut db, PathBuf::from(arg), "snapshot database")?,
        }

        index += 1;
    }

    let db = db.ok_or_else(|| "error: retention requires a snapshot database".to_string())?;
    if older_than_seconds.is_none() && keep.is_none() && !thin {
        return Err(
            "error: retention requires --older-than, --keep, or --thin".to_string(),
        );
    }

    Ok(Command::Retention(RetentionCommand {
        db,
        older_than_seconds,
        keep,
        thin,
        dry_run,
    }))
}

fn parse_gen(args: &[OsString]) -> Result<Command, String> {
    let mut root: Option<PathBuf> = None;
    let mut files: Option<u64> = None;
    let mut depth: usize = 6;
    let mut seed: u64 = 42;
    let mut max_size: u64 = 64 * 1024 * 1024;
    let mut force = false;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
            Some("--files") => {
                let value = take_value(args, &mut index, "--files")?;
                files = Some(parse_count(value, "--files")?);
            }
            Some(value) if value.starts_with("--files=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                files = Some(parse_count(OsStr::new(value), "--files")?);
            }
            Some("--depth") => {
                let value = take_value(args, &mut index, "--depth")?;
                depth = parse_usize(value, "--depth")?;
            }
            Some(value) if value.starts_with("--depth=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                depth = parse_usize(OsStr::new(value), "--depth")?;
            }
            Some("--seed") => {
                let value = take_value(args, &mut index, "--seed")?;
                seed = parse_u64(value, "--seed")?;
            }
            Some(value) if value.starts_with("--seed=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                seed = parse_u64(OsStr::new(value), "--seed")?;
            }
            Some("--max-size") => {
                let value = take_value(args, &mut index, "--max-size")?;
                max_size = parse_count(value, "--max-size")?;
            }
            Some(value) if value.starts_with("--max-size=") => {
                let value = value.splitn(2, '=').nth(1).unwrap_or("");
                max_size = parse_count(OsStr::new(value), "--max-size")?;
            }
            Some("--force") => force = true,
            Some(value) if value.starts_with('-') && value != "-" => {
                return Err(format!("error: unknown option {value}"));
            }
            _ => set_once(&mut root, PathBuf::from(arg), "directory")?,
        }

        index += 1;
    }

    let root = root.ok_or_else(|| "error: gen requires a destination directory".to_string())?;
    let files = files.ok_or_else(|| "error: gen requires --files N".to_string())?;
    if max_size == 0 {
        return Err("error: --max-size must be greater than zero".to_string());
    }

    Ok(Command::Gen(GenCommand {
        options: GenOptions {
            root,
            files,
            depth,
            seed,
            max_size,
            force,
        },
    }))
}

fn take_value<'a>(
    args: &'a [OsString],
    index: &mut usize,
    flag: &str,
) -> Result<&'a OsStr, String> {
    *index += 1;
    args.get(*index)
        .map(|value| value.as_os_str())
        .ok_or_else(|| format!("error: {flag} requires a value"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, label: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        Err(format!("error: {label} given more than once"))
    } else {
        Ok(())
    }
}

fn parse_positive_usize(value: &OsStr, flag: &str) -> Result<usize, String> {
    let parsed = parse_usize(value, flag)?;
    if parsed == 0 {
        Err(format!("error: {flag} must be greater than zero"))
    } else {
        Ok(parsed)
    }
}

fn parse_usize(value: &OsStr, flag: &str) -> Result<usize, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a number"))?;
    text.parse::<usize>()
        .map_err(|_| format!("error: {flag} requires a non-negative integer"))
}

fn parse_u64(value: &OsStr, flag: &str) -> Result<u64, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a number"))?;
    text.parse::<u64>()
        .map_err(|_| format!("error: {flag} requires a non-negative integer"))
}

fn parse_positive_u64(value: &OsStr, flag: &str) -> Result<u64, String> {
    let parsed = parse_u64(value, flag)?;
    if parsed == 0 {
        Err(format!("error: {flag} must be greater than zero"))
    } else {
        Ok(parsed)
    }
}

fn parse_interval_flag(value: &OsStr, flag: &str) -> Result<u64, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a duration"))?;
    schedule::parse_duration(text).map_err(|err| format!("error: {flag}: {err}"))
}

fn parse_scheduler(value: &OsStr, flag: &str) -> Result<Scheduler, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires cron, systemd, or task-scheduler"))?;
    Scheduler::parse(text).map_err(|err| format!("error: {flag}: {err}"))
}

fn parse_schedule_name(value: &OsStr) -> Result<String, String> {
    let name = parse_text(value, "--name")?;
    schedule::validate_name(&name).map_err(|err| format!("error: --name: {err}"))?;
    Ok(name)
}

fn parse_snapshot_id(value: &OsStr, flag: &str) -> Result<i64, String> {
    let parsed = parse_u64(value, flag)?;
    if parsed == 0 {
        return Err(format!("error: {flag} must be greater than zero"));
    }
    i64::try_from(parsed).map_err(|_| format!("error: {flag} is too large"))
}

fn parse_time_field(value: &OsStr, flag: &str) -> Result<TimeField, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires atime or mtime"))?;
    TimeField::parse(text)
        .ok_or_else(|| format!("error: {flag} must be atime or mtime (got '{text}')"))
}

fn parse_group_by(value: &OsStr, flag: &str) -> Result<GroupBy, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires dir or owner"))?;
    GroupBy::parse(text)
        .ok_or_else(|| format!("error: {flag} must be dir or owner (got '{text}')"))
}

fn parse_window(value: &OsStr) -> Result<usize, String> {
    let parsed = parse_usize(value, "--window")?;
    if parsed < 2 {
        return Err("error: --window must be at least 2 snapshots".to_string());
    }
    Ok(parsed)
}

fn parse_multiplier(value: &OsStr, flag: &str) -> Result<f64, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a number"))?;
    let parsed: f64 = text
        .trim()
        .parse()
        .map_err(|_| format!("error: {flag} requires a number"))?;
    if !parsed.is_finite() || parsed <= 0.0 {
        return Err(format!("error: {flag} must be greater than zero"));
    }
    Ok(parsed)
}

/// Parse an age such as `365`, `90d`, `12w`, `18m`, or `2y`. Months are 30
/// days and years are 365 days, matching the roadmap's example semantics.
fn parse_age_seconds(value: &OsStr, flag: &str) -> Result<i64, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires an age"))?
        .trim()
        .to_ascii_lowercase();
    if text.is_empty() {
        return Err(format!("error: {flag} requires an age"));
    }

    let split = text
        .find(|ch: char| ch.is_ascii_alphabetic())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);

    let multiplier: u64 = match unit {
        "" | "d" | "day" | "days" => 86_400,
        "w" | "wk" | "week" | "weeks" => 604_800,
        "m" | "mo" | "month" | "months" => 2_592_000,
        "y" | "yr" | "year" | "years" => 31_536_000,
        other => {
            return Err(format!(
                "error: {flag} has unknown unit '{other}' (use d, w, m, or y)"
            ));
        }
    };

    let number: u64 = number
        .parse()
        .map_err(|_| format!("error: {flag} requires a non-negative integer"))?;
    if number == 0 {
        return Err(format!("error: {flag} must be greater than zero"));
    }

    let seconds = number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("error: {flag} is too large"))?;
    i64::try_from(seconds).map_err(|_| format!("error: {flag} is too large"))
}

fn parse_text(value: &OsStr, flag: &str) -> Result<String, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires valid UTF-8"))?
        .trim();
    if text.is_empty() {
        return Err(format!("error: {flag} requires a value"));
    }
    Ok(text.to_string())
}

fn parse_glob(value: &OsStr, flag: &str) -> Result<String, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a valid UTF-8 pattern"))?;
    if text.is_empty() {
        return Err(format!("error: {flag} requires a non-empty pattern"));
    }
    Ok(text.to_string())
}

fn parse_count(value: &OsStr, flag: &str) -> Result<u64, String> {
    let text = value
        .to_str()
        .ok_or_else(|| format!("error: {flag} requires a number"))?
        .trim();

    if text.is_empty() {
        return Err(format!("error: {flag} requires a number"));
    }

    let (number, multiplier) = match text.chars().last().unwrap() {
        'k' | 'K' => (&text[..text.len() - 1], 1_000u64),
        'm' | 'M' => (&text[..text.len() - 1], 1_000_000u64),
        'g' | 'G' => (&text[..text.len() - 1], 1_000_000_000u64),
        't' | 'T' => (&text[..text.len() - 1], 1_000_000_000_000u64),
        _ => (text, 1u64),
    };

    let number: u64 = number
        .parse()
        .map_err(|_| format!("error: {flag} requires a non-negative integer"))?;
    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("error: {flag} is too large"))
}

fn scan_once(options: &ScanOptions) -> diskdelta::Result<ScanStats> {
    if options.ntfs {
        match ntfs::scan(options) {
            Ok(stats) => Ok(stats),
            Err(err) if options.ntfs_image.is_none() => {
                eprintln!(
                    "warning: NTFS fast path unavailable ({err}); falling back to the portable scanner"
                );
                scanner::scan(options)
            }
            Err(err) => Err(err),
        }
    } else {
        scanner::scan(options)
    }
}

fn run_scan(command: ScanCommand) -> Result<(), String> {
    if command.ntfs_image.is_none() && !command.root.is_dir() {
        return Err(format!("{} is not a directory", command.root.display()));
    }

    match command.out {
        Some(out) => {
            let mut options = ScanOptions::new(command.root, out);
            options.threads = command.threads;
            options.excludes = command.excludes;
            options.cross_mounts = command.cross_mounts;
            options.ntfs = command.ntfs;
            options.ntfs_incremental = command.incremental;
            options.ntfs_image = command.ntfs_image.clone();
            if let Some(batch_size) = command.batch_size {
                options.batch_size = batch_size;
            }

            let stats = scan_once(&options).map_err(|err| err.to_string())?;
            print_snapshot_summary(&options.db_path, &stats);
            Ok(())
        }
        None => {
            if command.ntfs {
                return Err("--ntfs requires --out <snapshot.db>".to_string());
            }
            scanner::scan_tsv_with(&command.root, &command.excludes, command.cross_mounts)
                .map_err(|err| err.to_string())?;
            Ok(())
        }
    }
}

fn run_diff(command: DiffCommand) -> Result<(), String> {
    let old_connection = store::open_read(&command.old_db)
        .map_err(|err| format!("{}: {err}", command.old_db.display()))?;
    let new_connection = store::open_read(&command.new_db)
        .map_err(|err| format!("{}: {err}", command.new_db.display()))?;

    let old_meta = store::read_snapshot(&old_connection, command.old_id).map_err(|e| e.to_string())?;
    let new_meta = store::read_snapshot(&new_connection, command.new_id).map_err(|e| e.to_string())?;

    let old_sizes = store::load_dir_sizes(&old_connection, old_meta.id).map_err(|e| e.to_string())?;
    let new_sizes = store::load_dir_sizes(&new_connection, new_meta.id).map_err(|e| e.to_string())?;
    let changes = diff::compute_changes(&old_sizes, &new_sizes);

    let moves = diff::render_moves(&changes);
    // Moves have a delta on both sides but no net change; they should not keep
    // a tree of unrelated zero-delta ancestors on screen.
    let has_growth = changes
        .iter()
        .any(|change| {
            change.delta != 0 && change.moved_from.is_none() && change.moved_to.is_none()
        });

    if command.flat {
        eprintln!(
            "old: snapshot #{}  root={}  scanned_at={}",
            old_meta.id, old_meta.root, old_meta.scanned_at
        );
        eprintln!(
            "new: snapshot #{}  root={}  scanned_at={}",
            new_meta.id, new_meta.root, new_meta.scanned_at
        );
        // Keep stdout machine-readable; move notes go to stderr.
        if !moves.is_empty() {
            eprint!("{moves}");
        }
        print!("{}", diff::render_flat(&changes, command.top));
        return Ok(());
    }

    println!(
        "old: snapshot #{}  root={}  scanned_at={}",
        old_meta.id, old_meta.root, old_meta.scanned_at
    );
    println!(
        "new: snapshot #{}  root={}  scanned_at={}",
        new_meta.id, new_meta.root, new_meta.scanned_at
    );

    if let Some(root) = changes.iter().find(|change| change.path == ".") {
        println!(
            "total: {} -> {} ({})",
            human_bytes(root.old_bytes),
            human_bytes(root.new_bytes),
            human_bytes_signed(root.delta),
        );
    }
    println!();

    if !has_growth && moves.is_empty() {
        println!("no size changes between these snapshots");
        return Ok(());
    }

    if !moves.is_empty() {
        print!("{moves}");
        if has_growth {
            println!();
        }
    }

    if has_growth {
        print!("{}", diff::render_tree(&changes, command.top));
    }
    Ok(())
}

fn run_stale(command: StaleCommand) -> Result<(), String> {
    let connection = store::open_read(&command.db)
        .map_err(|err| format!("{}: {err}", command.db.display()))?;
    let meta = store::read_snapshot(&connection, command.id).map_err(|e| e.to_string())?;
    let options = StaleOptions {
        threshold_seconds: command.older_than_seconds,
        time_field: command.time_field,
    };

    let mut owners = OwnerCache::new();
    if let Some(path) = &command.team_map {
        let team_map = TeamMap::load(path).map_err(|e| e.to_string())?;
        owners.set_team_map(team_map);
    }
    if let (Some(uri), Some(base)) = (&command.ldap_uri, &command.ldap_base) {
        owners.set_ldap(LdapConfig::new(uri.clone(), base.clone()));
    }

    let report = stale::compute_with_cache(&connection, &meta, &options, &mut owners)
        .map_err(|e| e.to_string())?;

    if let Some(path) = &command.html {
        let html = stale::render_html(&report, command.top_owners, command.top_dirs);
        std::fs::write(path, html)
            .map_err(|err| format!("{}: {err}", path.display()))?;
        // Keep stdout machine-readable in CSV mode and consistent in terminal
        // mode: the confirmation belongs on stderr.
        eprintln!("html report written to {}", path.display());
    }

    if command.csv {
        eprintln!(
            "snapshot #{}  root={}  scanned_at={}",
            report.snapshot_id, report.root, report.scanned_at
        );
        eprintln!(
            "threshold={}s  time_field={}  atime={:?}",
            report.threshold_seconds, report.time_field.as_str(), report.atime.reliability
        );
        if !matches!(
            report.atime.reliability,
            stale::AtimeReliability::Reliable | stale::AtimeReliability::NoFiles
        ) {
            eprintln!("warning: {}", report.atime.reason);
        }
        print!("{}", stale::render_csv(&report));
        return Ok(());
    }

    print!(
        "{}",
        stale::render_terminal(&report, command.top_owners, command.top_dirs)
    );
    Ok(())
}

fn build_owner_cache(
    team_map: &Option<PathBuf>,
    ldap_uri: &Option<String>,
    ldap_base: &Option<String>,
) -> Result<OwnerCache, String> {
    let mut owners = OwnerCache::new();
    if let Some(path) = team_map {
        let team_map = TeamMap::load(path).map_err(|e| e.to_string())?;
        owners.set_team_map(team_map);
    }
    if let (Some(uri), Some(base)) = (ldap_uri, ldap_base) {
        owners.set_ldap(LdapConfig::new(uri.clone(), base.clone()));
    }
    Ok(owners)
}

fn run_baseline(command: BaselineCommand) -> Result<(), String> {
    let connection = store::open_read(&command.db)
        .map_err(|err| format!("{}: {err}", command.db.display()))?;
    let options = BaselineOptions {
        group_by: command.group_by,
        window: command.window,
        multiplier: command.multiplier,
        min_growth_bytes: command.min_growth_bytes,
    };

    let mut owners = build_owner_cache(&command.team_map, &command.ldap_uri, &command.ldap_base)?;
    let report = baseline::compute_with_cache(&connection, command.id, &options, &mut owners)
        .map_err(|e| e.to_string())?;

    if command.csv {
        print!("{}", baseline::render_csv(&report, command.top));
    } else {
        print!("{}", baseline::render_terminal(&report, command.top));
    }

    if command.alerts.is_configured() {
        if report.above_baseline() == 0 {
            eprintln!("alert: no groups above baseline; nothing sent");
        } else {
            let summary = alerts::deliver(&report, &command.alerts)
                .map_err(|err| err.to_string())?;
            eprintln!(
                "alert: sent {} above-baseline group(s) to {}",
                summary.groups,
                summary.destinations.join(", ")
            );
        }
    }
    Ok(())
}

fn run_alert(command: AlertCommand) -> Result<(), String> {
    let connection = store::open_read(&command.db)
        .map_err(|err| format!("{}: {err}", command.db.display()))?;
    let options = BaselineOptions {
        group_by: command.group_by,
        window: command.window,
        multiplier: command.multiplier,
        min_growth_bytes: command.min_growth_bytes,
    };
    let mut owners = build_owner_cache(&command.team_map, &command.ldap_uri, &command.ldap_base)?;
    let report = baseline::compute_with_cache(&connection, command.id, &options, &mut owners)
        .map_err(|e| e.to_string())?;

    if report.above_baseline() == 0 {
        println!("alert: no groups above baseline; nothing sent");
        return Ok(());
    }
    let summary = alerts::deliver(&report, &command.alerts).map_err(|err| err.to_string())?;
    println!(
        "alert: sent {} above-baseline group(s) to {}",
        summary.groups,
        summary.destinations.join(", ")
    );
    Ok(())
}

fn alert_fingerprint(report: &baseline::BaselineReport) -> String {
    let mut key = String::new();
    for group in report.groups.iter().filter(|group| group.exceeded) {
        key.push_str(&format!(
            "{}:{}:{}:{};",
            group.name, group.latest_delta, group.current_bytes, group.baseline_rate_per_day
        ));
    }
    key
}

fn evaluate_watch_alert(
    out: &std::path::Path,
    options: &BaselineOptions,
    alerts: &AlertOptions,
    owners: &mut OwnerCache,
    last_alert_key: &mut Option<String>,
) -> Result<Option<alerts::DeliverySummary>, String> {
    let connection = store::open_read(out)
        .map_err(|err| format!("{}: {err}", out.display()))?;
    let report = match baseline::compute_with_cache_optional(&connection, None, options, owners) {
        Ok(Some(report)) => report,
        Ok(None) => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    if report.above_baseline() == 0 {
        *last_alert_key = None;
        return Ok(None);
    }
    let key = alert_fingerprint(&report);
    if last_alert_key.as_deref() == Some(key.as_str()) {
        return Ok(None);
    }
    let summary = alerts::deliver(&report, alerts).map_err(|err| err.to_string())?;
    *last_alert_key = Some(key);
    Ok(Some(summary))
}

fn run_watch(command: WatchCommand) -> Result<(), String> {
    if command.scan.ntfs_image.is_none() && !command.scan.root.is_dir() {
        return Err(format!("{} is not a directory", command.scan.root.display()));
    }
    let out = command
        .scan
        .out
        .clone()
        .ok_or_else(|| "watch requires --out <snapshot.db>".to_string())?;

    let mut options = ScanOptions::new(command.scan.root.clone(), out.clone());
    options.threads = command.scan.threads;
    options.excludes = command.scan.excludes.clone();
    options.cross_mounts = command.scan.cross_mounts;
    options.ntfs = command.scan.ntfs;
    options.ntfs_incremental = command.scan.incremental;
    options.ntfs_image = command.scan.ntfs_image.clone();
    if let Some(batch_size) = command.scan.batch_size {
        options.batch_size = batch_size;
    }

    let alert_options = AlertOptions {
        webhook: command.alerts.webhook.clone(),
        slack_webhook: command.alerts.slack_webhook.clone(),
        email_webhook: command.alerts.email_webhook.clone(),
        email_to: command.alerts.email_to.clone(),
        timeout_seconds: command.alerts.timeout_seconds,
    };
    let baseline_options = BaselineOptions {
        group_by: command.group_by,
        window: command.window,
        multiplier: command.multiplier,
        min_growth_bytes: command.min_growth_bytes,
    };
    let mut alert_owners = if alert_options.is_configured() {
        build_owner_cache(&command.team_map, &command.ldap_uri, &command.ldap_base)?
    } else {
        OwnerCache::new()
    };

    let mut run = 0u64;
    let mut failures = 0u64;
    let mut alert_failures = 0u64;
    let mut last_alert_key: Option<String> = None;
    loop {
        run += 1;
        let mut failed_this_run = false;
        match &command.runs {
            Some(total) => eprintln!("watch: scan {run}/{total} starting"),
            None => eprintln!("watch: scan {run} starting"),
        }
        match scan_once(&options) {
            Ok(stats) => {
                println!("watch: scan {run} complete");
                print_snapshot_summary(&out, &stats);
                if alert_options.is_configured() {
                    match evaluate_watch_alert(
                        &out,
                        &baseline_options,
                        &alert_options,
                        &mut alert_owners,
                        &mut last_alert_key,
                    ) {
                        Ok(Some(summary)) => eprintln!(
                            "watch: alert sent for {} above-baseline group(s) to {}",
                            summary.groups,
                            summary.destinations.join(", ")
                        ),
                        Ok(None) => {}
                        Err(err) => {
                            failed_this_run = true;
                            alert_failures += 1;
                            eprintln!("watch: scan {run} alert failed: {err}");
                        }
                    }
                }
            }
            Err(err) => {
                failed_this_run = true;
                failures += 1;
                eprintln!("watch: scan {run} failed: {err}");
            }
        }

        if let Some(total) = command.runs {
            if run >= total {
                break;
            }
        }
        let sleep_seconds = if failed_this_run {
            command.interval_seconds.min(5)
        } else {
            command.interval_seconds
        };
        eprintln!(
            "watch: sleeping {} before the next scan",
            schedule::format_duration(sleep_seconds)
        );
        thread::sleep(Duration::from_secs(sleep_seconds));
    }

    if failures > 0 && alert_failures > 0 {
        Err(format!(
            "{failures} of {run} watch scans failed; {alert_failures} alert deliveries failed"
        ))
    } else if failures > 0 {
        Err(format!("{failures} of {run} watch scans failed"))
    } else if alert_failures > 0 {
        Err(format!("{alert_failures} alert deliveries failed"))
    } else {
        Ok(())
    }
}

fn schedule_path(path: &std::path::Path, label: &str) -> Result<String, String> {
    path.to_str().map(str::to_string).ok_or_else(|| {
        format!(
            "error: {label} path is not valid UTF-8 and cannot be embedded in scheduler config: {}",
            path.display()
        )
    })
}

fn run_schedule(command: ScheduleCommand) -> Result<(), String> {
    if command.scan.ntfs_image.is_none() && !command.scan.root.is_dir() {
        return Err(format!("{} is not a directory", command.scan.root.display()));
    }
    let out = command
        .scan
        .out
        .clone()
        .ok_or_else(|| "schedule requires --out <snapshot.db>".to_string())?;

    let root_text = schedule_path(&command.scan.root, "root")?;
    let out_text = schedule_path(&out, "--out")?;
    let mut args = vec!["scan".to_string()];
    if root_text.starts_with('-') {
        args.push("--".to_string());
    }
    args.push(root_text);
    args.push("--out".to_string());
    args.push(out_text);
    if let Some(threads) = command.scan.threads {
        args.push("--threads".to_string());
        args.push(threads.to_string());
    }
    if let Some(batch_size) = command.scan.batch_size {
        args.push("--batch".to_string());
        args.push(batch_size.to_string());
    }
    for pattern in &command.scan.excludes {
        args.push("--exclude".to_string());
        args.push(pattern.clone());
    }
    if command.scan.cross_mounts {
        args.push("--cross-mounts".to_string());
    }
    if command.scan.ntfs {
        args.push("--ntfs".to_string());
    }
    if command.scan.incremental {
        args.push("--incremental".to_string());
    }
    if let Some(image) = &command.scan.ntfs_image {
        args.push("--ntfs-image".to_string());
        args.push(schedule_path(image, "--ntfs-image")?);
    }

    let spec = ScheduleSpec {
        name: command.name,
        binary: command.binary,
        args,
        description: format!("DiskDelta snapshot of {}", command.scan.root.display()),
        interval_seconds: command.interval_seconds,
        cron_expression: command.cron_expression,
    };
    let files = schedule::generate(command.scheduler, &spec).map_err(|err| err.to_string())?;

    match &command.output_dir {
        Some(directory) => {
            let paths = schedule::write_files(directory, &files)
                .map_err(|err| format!("{}: {err}", directory.display()))?;
            for path in paths {
                println!("wrote {}", path.display());
            }
        }
        None if files.len() == 1 => print!("{}", files[0].contents),
        None => {
            for (index, file) in files.iter().enumerate() {
                if index > 0 {
                    println!();
                }
                println!("# ===== {} =====", file.filename);
                print!("{}", file.contents);
            }
        }
    }
    Ok(())
}

fn run_retention(command: RetentionCommand) -> Result<(), String> {
    if !command.db.exists() {
        return Err(format!("{}: snapshot database not found", command.db.display()));
    }
    // Dry runs use a read-only connection so they cannot migrate or otherwise
    // modify the database.
    let mut connection = if command.dry_run {
        store::open_read(&command.db)
            .map_err(|err| format!("{}: {err}", command.db.display()))?
    } else {
        let connection = rusqlite::Connection::open(&command.db)
            .map_err(|err| format!("{}: {err}", command.db.display()))?;
        store::configure_write(&connection).map_err(|err| err.to_string())?;
        store::ensure_schema(&connection).map_err(|err| err.to_string())?;
        connection
    };

    let options = RetentionOptions {
        older_than_seconds: command.older_than_seconds,
        keep: command.keep,
        thin: command.thin,
    };
    let plan = retention::plan(&connection, &options, diskdelta::unix_now())
        .map_err(|err| err.to_string())?;
    if plan.remove.is_empty() {
        println!(
            "retention: nothing to remove; {} snapshot(s) kept",
            plan.kept()
        );
        return Ok(());
    }
    if command.dry_run {
        println!(
            "retention: would remove {} of {} snapshot(s); {} kept",
            plan.remove.len(),
            plan.snapshots.len(),
            plan.kept()
        );
        for point in &plan.remove {
            println!("  #{} scanned_at={}", point.id, point.scanned_at);
        }
        return Ok(());
    }

    let removed = retention::apply(&mut connection, &plan.remove).map_err(|err| err.to_string())?;
    println!(
        "retention: removed {removed} of {} snapshot(s); {} kept",
        plan.snapshots.len(),
        plan.kept()
    );
    Ok(())
}

fn run_gen(command: GenCommand) -> Result<(), String> {
    let stats = synth::generate(&command.options).map_err(|err| err.to_string())?;
    println!(
        "generated {} files in {} directories ({}) in {:.2}s",
        stats.files,
        stats.dirs,
        human_bytes(stats.bytes),
        stats.elapsed.as_secs_f64(),
    );
    Ok(())
}

fn print_snapshot_summary(db_path: &std::path::Path, stats: &ScanStats) {
    let seconds = stats.elapsed.as_secs_f64();
    let entries_per_second = if seconds > 0.0 {
        stats.entries as f64 / seconds
    } else {
        0.0
    };
    let bytes_per_entry = if stats.entries > 0 {
        stats.db_bytes as f64 / stats.entries as f64
    } else {
        0.0
    };

    println!(
        "snapshot #{} written to {}",
        stats.snapshot_id,
        db_path.display()
    );
    println!("  entries:   {}", stats.entries);
    println!(
        "  bytes:     {} ({} bytes)",
        human_bytes(stats.total_bytes),
        stats.total_bytes
    );
    println!(
        "  allocated: {} ({} bytes on disk)",
        human_bytes(stats.total_allocated_bytes),
        stats.total_allocated_bytes
    );
    println!("  errors:    {}", stats.errors);
    if stats.hardlinks > 0 {
        println!("  hardlinks: {} duplicate links collapsed", stats.hardlinks);
    }
    if stats.mount_points_skipped > 0 {
        println!(
            "  mounts:    {} directories not crossed",
            stats.mount_points_skipped
        );
    }
    if stats.cycles_skipped > 0 {
        println!("  cycles:    {} directories skipped", stats.cycles_skipped);
    }
    println!("  elapsed:   {seconds:.2}s ({entries_per_second:.0} entries/s)");
    println!(
        "  db size:   {} ({bytes_per_entry:.0} bytes/entry)",
        human_bytes(stats.db_bytes)
    );
    match stats.peak_rss_bytes {
        Some(bytes) => println!("  peak RSS:  {}", human_bytes(bytes)),
        None => println!("  peak RSS:  unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn bare_path_defaults_to_scan() {
        let command = parse_command(&os(&["/tmp"])).unwrap();
        match command {
            Command::Scan(scan) => {
                assert_eq!(scan.root, PathBuf::from("/tmp"));
                assert!(scan.out.is_none());
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn scan_parses_out_alias_and_threads() {
        let command = parse_command(&os(&[
            "scan",
            "/tmp",
            "--db",
            "snap.db",
            "--threads",
            "4",
            "--batch=1000",
        ]))
        .unwrap();
        match command {
            Command::Scan(scan) => {
                assert_eq!(scan.out, Some(PathBuf::from("snap.db")));
                assert_eq!(scan.threads, Some(4));
                assert_eq!(scan.batch_size, Some(1000));
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn scan_parses_excludes_and_cross_mounts() {
        let command = parse_command(&os(&[
            "scan",
            "/tmp",
            "--exclude",
            "*.tmp",
            "--exclude=node_modules",
            "--cross-mounts",
        ]))
        .unwrap();
        match command {
            Command::Scan(scan) => {
                assert_eq!(scan.excludes, vec!["*.tmp", "node_modules"]);
                assert!(scan.cross_mounts);
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn scan_double_dash_allows_leading_dash_paths_and_keeps_options() {
        let command = parse_command(&os(&[
            "scan",
            "--out",
            "snap.db",
            "--",
            "-odd-root",
            "--cross-mounts",
        ]))
        .unwrap();
        match command {
            Command::Scan(scan) => {
                assert_eq!(scan.root, PathBuf::from("-odd-root"));
                assert_eq!(scan.out, Some(PathBuf::from("snap.db")));
                assert!(scan.cross_mounts);
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn diff_requires_two_databases() {
        assert!(parse_command(&os(&["diff", "one.db"])).is_err());
    }

    #[test]
    fn counts_accept_suffixes() {
        assert_eq!(parse_count(OsStr::new("10M"), "--files").unwrap(), 10_000_000);
        assert_eq!(parse_count(OsStr::new("2k"), "--files").unwrap(), 2_000);
    }

    #[test]
    fn stale_parses_defaults_and_options() {
        let command = parse_command(&os(&[
            "stale",
            "snap.db",
            "--older-than",
            "90d",
            "--time-field",
            "mtime",
            "--top=0",
            "--top-dirs",
            "5",
            "--csv",
            "--team-map",
            "teams.conf",
            "--html=report.html",
            "--ldap-uri=ldap://directory.example",
            "--ldap-base",
            "dc=example,dc=com",
        ]))
        .unwrap();
        match command {
            Command::Stale(stale) => {
                assert_eq!(stale.db, PathBuf::from("snap.db"));
                assert_eq!(stale.older_than_seconds, 90 * 86_400);
                assert_eq!(stale.time_field, Some(TimeField::Mtime));
                assert_eq!(stale.top_owners, 0);
                assert_eq!(stale.top_dirs, 5);
                assert!(stale.csv);
                assert_eq!(stale.html, Some(PathBuf::from("report.html")));
                assert_eq!(stale.team_map, Some(PathBuf::from("teams.conf")));
                assert_eq!(
                    stale.ldap_uri.as_deref(),
                    Some("ldap://directory.example")
                );
                assert_eq!(stale.ldap_base.as_deref(), Some("dc=example,dc=com"));
            }
            _ => panic!("expected stale"),
        }

        let command = parse_command(&os(&["stale", "snap.db"])).unwrap();
        match command {
            Command::Stale(stale) => {
                assert_eq!(stale.older_than_seconds, 365 * 86_400);
                assert_eq!(stale.time_field, None);
                assert_eq!(stale.top_owners, 20);
                assert_eq!(stale.top_dirs, 20);
                assert!(!stale.csv);
                assert_eq!(stale.html, None);
                assert_eq!(stale.team_map, None);
                assert_eq!(stale.ldap_uri, None);
                assert_eq!(stale.ldap_base, None);
            }
            _ => panic!("expected stale"),
        }
    }

    #[test]
    fn stale_requires_ldap_uri_and_base_together() {
        assert!(parse_command(&os(&[
            "stale",
            "snap.db",
            "--ldap-uri",
            "ldap://directory.example"
        ]))
        .is_err());
        assert!(parse_command(&os(&[
            "stale",
            "snap.db",
            "--ldap-base",
            "dc=example,dc=com"
        ]))
        .is_err());
    }

    #[test]
    fn stale_requires_one_database() {
        assert!(parse_command(&os(&["stale"])).is_err());
        assert!(parse_command(&os(&["stale", "a.db", "b.db"])).is_err());
    }

    #[test]
    fn baseline_parses_options_and_rejects_invalid_values() {
        let command = parse_command(&os(&[
            "baseline",
            "snap.db",
            "--id",
            "4",
            "--group-by",
            "owner",
            "--window",
            "3",
            "--multiplier=1.5",
            "--min-growth",
            "10M",
            "--top",
            "0",
            "--csv",
            "--team-map",
            "teams.conf",
            "--ldap-uri=ldap://directory.example",
            "--ldap-base",
            "dc=example,dc=com",
        ]))
        .unwrap();
        match command {
            Command::Baseline(baseline) => {
                assert_eq!(baseline.db, PathBuf::from("snap.db"));
                assert_eq!(baseline.id, Some(4));
                assert_eq!(baseline.group_by, GroupBy::Owner);
                assert_eq!(baseline.window, 3);
                assert_eq!(baseline.multiplier, 1.5);
                assert_eq!(baseline.min_growth_bytes, 10_000_000);
                assert_eq!(baseline.top, 0);
                assert!(baseline.csv);
                assert_eq!(baseline.team_map, Some(PathBuf::from("teams.conf")));
                assert_eq!(
                    baseline.ldap_uri.as_deref(),
                    Some("ldap://directory.example")
                );
                assert_eq!(baseline.ldap_base.as_deref(), Some("dc=example,dc=com"));
            }
            _ => panic!("expected baseline"),
        }

        let command = parse_command(&os(&["baseline", "snap.db"])).unwrap();
        match command {
            Command::Baseline(baseline) => {
                assert_eq!(baseline.group_by, GroupBy::Directory);
                assert_eq!(baseline.window, DEFAULT_WINDOW);
                assert_eq!(baseline.multiplier, DEFAULT_MULTIPLIER);
                assert_eq!(baseline.min_growth_bytes, 0);
                assert_eq!(baseline.top, DEFAULT_TOP);
                assert!(!baseline.csv);
            }
            _ => panic!("expected baseline"),
        }

        assert!(parse_command(&os(&["baseline"])).is_err());
        assert!(parse_command(&os(&["baseline", "a.db", "b.db"])).is_err());
        assert!(parse_command(&os(&["baseline", "snap.db", "--window", "1"])).is_err());
        assert!(parse_command(&os(&["baseline", "snap.db", "--multiplier", "0"])).is_err());
        assert!(parse_command(&os(&["baseline", "snap.db", "--multiplier", "nan"])).is_err());
        assert!(parse_command(&os(&["baseline", "snap.db", "--group-by", "team"])).is_err());
        assert!(parse_command(&os(&["baseline", "snap.db", "--by=dir"])).is_ok());
        assert!(parse_command(&os(&[
            "baseline",
            "snap.db",
            "--ldap-uri",
            "ldap://directory.example"
        ]))
        .is_err());
    }

    #[test]
    fn alert_and_baseline_parse_delivery_options_and_require_destinations() {
        let command = parse_command(&os(&[
            "alert",
            "snap.db",
            "--webhook",
            "http://example.com/hook",
            "--slack=https://hooks.example.com/slack",
            "--email-webhook",
            "https://relay.example.com/mail",
            "--email-to",
            "ops@example.com,oncall@example.com",
            "--email",
            "lead@example.com",
            "--group-by",
            "owner",
            "--min-growth",
            "10M",
        ]))
        .unwrap();
        match command {
            Command::Alert(alert) => {
                assert_eq!(alert.db, PathBuf::from("snap.db"));
                assert_eq!(alert.group_by, GroupBy::Owner);
                assert_eq!(alert.min_growth_bytes, 10_000_000);
                assert_eq!(
                    alert.alerts.webhook.as_deref(),
                    Some("http://example.com/hook")
                );
                assert_eq!(
                    alert.alerts.slack_webhook.as_deref(),
                    Some("https://hooks.example.com/slack")
                );
                assert_eq!(
                    alert.alerts.email_webhook.as_deref(),
                    Some("https://relay.example.com/mail")
                );
                assert_eq!(
                    alert.alerts.email_to,
                    vec![
                        "ops@example.com".to_string(),
                        "oncall@example.com".to_string(),
                        "lead@example.com".to_string()
                    ]
                );
            }
            _ => panic!("expected alert"),
        }

        assert!(parse_command(&os(&["alert", "snap.db"])).is_err());
        assert!(parse_command(&os(&[
            "alert",
            "snap.db",
            "--email-to",
            "ops@example.com"
        ]))
        .is_err());
        assert!(parse_command(&os(&[
            "alert",
            "snap.db",
            "--email-webhook",
            "https://relay.example.com/mail"
        ]))
        .is_err());
        assert!(parse_command(&os(&[
            "alert",
            "snap.db",
            "--webhook",
            "ftp://example.com/hook"
        ]))
        .is_err());

        let command = parse_command(&os(&[
            "baseline",
            "snap.db",
            "--webhook",
            "http://example.com/hook",
        ]))
        .unwrap();
        match command {
            Command::Baseline(baseline) => {
                assert!(baseline.alerts.is_configured());
                assert_eq!(
                    baseline.alerts.webhook.as_deref(),
                    Some("http://example.com/hook")
                );
            }
            _ => panic!("expected baseline"),
        }
    }

    #[test]
    fn watch_parses_interval_runs_and_scan_options() {
        let command = parse_command(&os(&[
            "watch",
            "/tmp",
            "--out",
            "snap.db",
            "--every=1h30m",
            "--runs",
            "3",
            "--exclude",
            "*.tmp",
            "--threads",
            "2",
            "--group-by",
            "owner",
            "--window",
            "3",
            "--multiplier",
            "3",
            "--min-growth",
            "1M",
            "--webhook",
            "http://example.com/hook",
        ]))
        .unwrap();
        match command {
            Command::Watch(watch) => {
                assert_eq!(watch.scan.root, PathBuf::from("/tmp"));
                assert_eq!(watch.scan.out, Some(PathBuf::from("snap.db")));
                assert_eq!(watch.scan.threads, Some(2));
                assert_eq!(watch.scan.excludes, vec!["*.tmp"]);
                assert_eq!(watch.interval_seconds, 5_400);
                assert_eq!(watch.runs, Some(3));
                assert_eq!(watch.group_by, GroupBy::Owner);
                assert_eq!(watch.window, 3);
                assert_eq!(watch.multiplier, 3.0);
                assert_eq!(watch.min_growth_bytes, 1_000_000);
                assert_eq!(
                    watch.alerts.webhook.as_deref(),
                    Some("http://example.com/hook")
                );
            }
            _ => panic!("expected watch"),
        }

        assert!(parse_command(&os(&["watch", "/tmp", "--out", "snap.db"])).is_err());
        assert!(parse_command(&os(&["watch", "/tmp", "--every", "1h"])).is_err());
        assert!(parse_command(&os(&["watch", "/tmp", "--out", "snap.db", "--every", "0s"])).is_err());
    }

    #[test]
    fn schedule_parses_formats_and_requires_cron_or_interval() {
        let command = parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--every",
            "1h",
            "--format",
            "task-scheduler",
            "--name",
            "myscan",
            "--binary",
            "/opt/diskdelta",
            "--output-dir",
            "out",
            "--cross-mounts",
        ]))
        .unwrap();
        match command {
            Command::Schedule(schedule) => {
                assert_eq!(schedule.scan.root, PathBuf::from("/tmp"));
                assert_eq!(schedule.scan.out, Some(PathBuf::from("snap.db")));
                assert!(schedule.scan.cross_mounts);
                assert_eq!(schedule.scheduler, Scheduler::TaskScheduler);
                assert_eq!(schedule.interval_seconds, Some(3_600));
                assert_eq!(schedule.name, "myscan");
                assert_eq!(schedule.binary, "/opt/diskdelta");
                assert_eq!(schedule.output_dir, Some(PathBuf::from("out")));
            }
            _ => panic!("expected schedule"),
        }

        // systemd/task scheduler need an interval; cron accepts an expression.
        assert!(parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--format",
            "systemd"
        ]))
        .is_err());
        assert!(parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--format",
            "systemd",
            "--cron",
            "0 2 * * *"
        ]))
        .is_err());
        assert!(parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--format",
            "cron",
            "--every",
            "1h",
            "--cron",
            "0 2 * * *"
        ]))
        .is_err());
        let command = parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--format",
            "cron",
            "--cron",
            "0 2 * * *"
        ]))
        .unwrap();
        match command {
            Command::Schedule(schedule) => {
                assert_eq!(schedule.cron_expression.as_deref(), Some("0 2 * * *"));
                assert_eq!(schedule.interval_seconds, None);
            }
            _ => panic!("expected schedule"),
        }
        assert!(parse_command(&os(&[
            "schedule",
            "/tmp",
            "--out",
            "snap.db",
            "--every",
            "1h",
            "--name",
            "../bad"
        ]))
        .is_err());
    }

    #[test]
    fn age_parser_accepts_units_and_rejects_bad_input() {
        assert_eq!(parse_age_seconds(OsStr::new("365"), "--older-than").unwrap(), 365 * 86_400);
        assert_eq!(parse_age_seconds(OsStr::new("2w"), "--older-than").unwrap(), 14 * 86_400);
        assert_eq!(parse_age_seconds(OsStr::new("1y"), "--older-than").unwrap(), 365 * 86_400);
        assert!(parse_age_seconds(OsStr::new("0d"), "--older-than").is_err());
        assert!(parse_age_seconds(OsStr::new("3q"), "--older-than").is_err());
    }
}
