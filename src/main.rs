use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use diskdelta::owners::{LdapConfig, OwnerCache, TeamMap};
use diskdelta::scanner::{self, ScanOptions, ScanStats};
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
        Command::Gen(command) => run_gen(command),
    }
}

fn usage() -> &'static str {
    r#"usage:
  diskdelta scan <path> [--out <snapshot.db>] [--threads N] [--batch N]
                [--exclude GLOB]... [--cross-mounts]
  diskdelta diff <old.db> <new.db> [--old-id N] [--new-id N] [--top N] [--flat]
  diskdelta stale <snapshot.db> [--id N] [--older-than AGE] [--time-field FIELD]
                  [--top N] [--top-dirs N] [--csv] [--html FILE]
                  [--team-map FILE] [--ldap-uri URI --ldap-base DN]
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

--exclude may be repeated. A pattern without / matches a file name at any
depth (for example '*.tmp' or 'node_modules'); a pattern with / matches the
snapshot-relative path (for example 'data/cache/**').
--cross-mounts opts in to walking across filesystem boundaries; the default
stays on the root filesystem.

counts and sizes accept suffixes: 1M, 10M, 1G (powers of 1000)."#
}

enum Command {
    Help,
    Scan(ScanCommand),
    Diff(DiffCommand),
    Stale(StaleCommand),
    Gen(GenCommand),
}

struct ScanCommand {
    root: PathBuf,
    out: Option<PathBuf>,
    threads: Option<usize>,
    batch_size: Option<usize>,
    excludes: Vec<String>,
    cross_mounts: bool,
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
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_str();

        match text {
            Some("-h") | Some("--help") => return Ok(Command::Help),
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

fn run_scan(command: ScanCommand) -> Result<(), String> {
    if !command.root.is_dir() {
        return Err(format!("{} is not a directory", command.root.display()));
    }

    match command.out {
        Some(out) => {
            let mut options = ScanOptions::new(command.root, out);
            options.threads = command.threads;
            options.excludes = command.excludes;
            options.cross_mounts = command.cross_mounts;
            if let Some(batch_size) = command.batch_size {
                options.batch_size = batch_size;
            }

            let stats = scanner::scan(&options).map_err(|err| err.to_string())?;
            print_snapshot_summary(&options.db_path, &stats);
            Ok(())
        }
        None => {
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
    fn age_parser_accepts_units_and_rejects_bad_input() {
        assert_eq!(parse_age_seconds(OsStr::new("365"), "--older-than").unwrap(), 365 * 86_400);
        assert_eq!(parse_age_seconds(OsStr::new("2w"), "--older-than").unwrap(), 14 * 86_400);
        assert_eq!(parse_age_seconds(OsStr::new("1y"), "--older-than").unwrap(), 365 * 86_400);
        assert!(parse_age_seconds(OsStr::new("0d"), "--older-than").is_err());
        assert!(parse_age_seconds(OsStr::new("3q"), "--older-than").is_err());
    }
}
