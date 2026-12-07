use std::env;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use diskdelta::scanner::{self, ScanOptions, ScanStats};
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
        Command::Gen(command) => run_gen(command),
    }
}

fn usage() -> &'static str {
    r#"usage:
  diskdelta scan <path> [--out <snapshot.db>] [--threads N] [--batch N]
                [--exclude GLOB]... [--cross-mounts]
  diskdelta diff <old.db> <new.db> [--old-id N] [--new-id N] [--top N] [--flat]
  diskdelta gen <path> --files N [--depth N] [--seed N] [--max-size BYTES] [--force]
  diskdelta help

scan writes a snapshot to --out, or prints one TSV line per entry without it.
diff compares the newest snapshots in two databases, or the snapshots selected
with --old-id and --new-id. --top 0 means no limit.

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
}
