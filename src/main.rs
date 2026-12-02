use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jwalk::WalkDir;
use rusqlite::{params, Connection};

/// Bump this when the on-disk schema changes in a way old snapshots cannot read.
const SCHEMA_VERSION: i64 = 1;

// Compact integer values for the `entry.kind` column.
const KIND_FILE: i64 = 0;
const KIND_DIR: i64 = 1;
const KIND_SYMLINK: i64 = 2;
const KIND_OTHER: i64 = 3;

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let parsed = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            eprintln!();
            eprintln!("{}", usage());
            return ExitCode::from(2);
        }
    };

    match parsed {
        Parsed::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Parsed::Run { root, db } => {
            if !root.is_dir() {
                eprintln!("error: {} is not a directory", root.display());
                return ExitCode::from(2);
            }

            match db {
                Some(db) => match scan_to_sqlite(&root, &db) {
                    Ok(stats) => {
                        print_snapshot_summary(&db, &stats);
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::FAILURE
                    }
                },
                None => scan_to_tsv(&root),
            }
        }
    }
}

fn usage() -> &'static str {
    r#"usage: diskdelta <directory> [--db <snapshot.db>]

Scan <directory> and print one TSV line per entry, or write a SQLite
snapshot when --db is given.

options:
  --db <path>   write a SQLite snapshot database instead of TSV
  -h, --help    print this help"#
}

enum Parsed {
    Help,
    Run { root: PathBuf, db: Option<PathBuf> },
}

fn parse_args(args: &[OsString]) -> Result<Parsed, String> {
    let mut root: Option<PathBuf> = None;
    let mut db: Option<PathBuf> = None;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];

        if arg.as_os_str() == OsStr::new("--db") {
            index += 1;
            let Some(value) = args.get(index) else {
                return Err("error: --db requires a path".to_string());
            };
            set_db(&mut db, PathBuf::from(value.as_os_str()))?;
        } else if let Some(text) = arg.to_str() {
            if text == "-h" || text == "--help" {
                return Ok(Parsed::Help);
            }

            if let Some(value) = text.strip_prefix("--db=") {
                if value.is_empty() {
                    return Err("error: --db requires a path".to_string());
                }
                set_db(&mut db, PathBuf::from(value))?;
            } else if text.starts_with('-') && text != "-" {
                return Err(format!("error: unknown option {text}"));
            } else {
                set_root(&mut root, PathBuf::from(arg.as_os_str()))?;
            }
        } else {
            set_root(&mut root, PathBuf::from(arg.as_os_str()))?;
        }

        index += 1;
    }

    let root = root.ok_or_else(|| "error: missing directory".to_string())?;
    Ok(Parsed::Run { root, db })
}

fn set_db(slot: &mut Option<PathBuf>, value: PathBuf) -> Result<(), String> {
    if slot.replace(value).is_some() {
        Err("error: --db given more than once".to_string())
    } else {
        Ok(())
    }
}

fn set_root(slot: &mut Option<PathBuf>, value: PathBuf) -> Result<(), String> {
    if slot.replace(value).is_some() {
        Err("error: expected exactly one directory".to_string())
    } else {
        Ok(())
    }
}

/// Walks a directory and prints one tab-separated line per entry:
///
///   path <TAB> size_bytes <TAB> accessed_unix_seconds
///
/// Directories are included with their own metadata size. Errors (permission
/// denied, files that vanish mid-scan) are counted and reported on stderr
/// rather than aborting the walk, per the Stage 2 scanner hardening notes.
fn scan_to_tsv(root: &Path) -> ExitCode {
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut errors: u64 = 0;

    for entry in WalkDir::new(root) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                errors += 1;
                eprintln!("warning: {err}");
                continue;
            }
        };

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) => {
                errors += 1;
                eprintln!("warning: {}: {err}", entry.path().display());
                continue;
            }
        };

        let size = metadata.len();
        let accessed = metadata
            .accessed()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);

        if let Err(err) = writeln!(out, "{}\t{}\t{}", entry.path().display(), size, accessed) {
            // A closed pipe (for example `| head`) is a normal way to stop.
            if err.kind() == io::ErrorKind::BrokenPipe {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: failed writing output: {err}");
            return ExitCode::FAILURE;
        }

        entries += 1;
        total_bytes = total_bytes.saturating_add(size);
    }

    if let Err(err) = out.flush() {
        if err.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("error: failed flushing output: {err}");
            return ExitCode::FAILURE;
        }
    }

    eprintln!("scanned {entries} entries, {total_bytes} bytes, {errors} errors");
    ExitCode::SUCCESS
}

struct SnapshotStats {
    snapshot_id: i64,
    entries: u64,
    total_bytes: u64,
    errors: u64,
    elapsed: Duration,
    db_bytes: u64,
    peak_rss_bytes: Option<u64>,
}

/// Scans `root` and writes a SQLite snapshot in one transaction.
///
/// The schema is intentionally flat for the Stage 0 spike: one `snapshot` row
/// plus one `entry` row per filesystem entry. Directory rollups and indexes for
/// the diff command belong in Stage 2, once the storage format is chosen.
fn scan_to_sqlite(
    root: &Path,
    db_path: &Path,
) -> Result<SnapshotStats, Box<dyn std::error::Error>> {
    if db_path.is_dir() {
        return Err(format!(
            "{} is a directory; --db must name a file",
            db_path.display()
        )
        .into());
    }

    let scan_started = Instant::now();
    let scanned_at = unix_now();

    // If the database lives inside the scanned tree, the walk would otherwise
    // include the database, WAL, and SHM files. Skip just those paths.
    let root_abs = fs::canonicalize(root)?;
    let db_abs = absolute_db_path(db_path)?;
    let skip_paths = database_paths_to_skip(&root_abs, &db_abs);

    let mut conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -65536;",
    )?;

    let schema_version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if schema_version != 0 && schema_version != SCHEMA_VERSION {
        return Err(format!(
            "{} has schema version {schema_version}, but this build expects {SCHEMA_VERSION}",
            db_path.display()
        )
        .into());
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS snapshot (
             id           INTEGER PRIMARY KEY,
             root         TEXT NOT NULL,
             scanned_at   INTEGER NOT NULL,
             host         TEXT,
             tool_version TEXT NOT NULL,
             duration_ms  INTEGER NOT NULL,
             entry_count  INTEGER NOT NULL,
             total_bytes  INTEGER NOT NULL,
             error_count  INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS entry (
             snapshot_id INTEGER NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
             path        TEXT NOT NULL,
             kind        INTEGER NOT NULL,
             size        INTEGER NOT NULL,
             mtime       INTEGER,
             atime       INTEGER,
             uid         INTEGER,
             gid         INTEGER
         );",
    )?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO snapshot
             (root, scanned_at, host, tool_version, duration_ms, entry_count, total_bytes, error_count)
         VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0)",
        params![
            root.to_string_lossy().to_string(),
            scanned_at,
            hostname(),
            env!("CARGO_PKG_VERSION"),
        ],
    )?;
    let snapshot_id = tx.last_insert_rowid();

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut errors: u64 = 0;

    {
        let mut insert = tx.prepare(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, mtime, atime, uid, gid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;

        for entry in WalkDir::new(root) {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    errors += 1;
                    eprintln!("warning: {err}");
                    continue;
                }
            };

            let path = entry.path();
            if should_skip(&path, root, &skip_paths) {
                continue;
            }

            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(err) => {
                    errors += 1;
                    eprintln!("warning: {}: {err}", path.display());
                    continue;
                }
            };

            let (uid, gid) = ownership(&metadata);
            insert.execute(params![
                snapshot_id,
                path.to_string_lossy().to_string(),
                entry_kind(entry.file_type()),
                metadata.len() as i64,
                unix_time(metadata.modified()),
                unix_time(metadata.accessed()),
                uid,
                gid,
            ])?;

            entries += 1;
            total_bytes = total_bytes.saturating_add(metadata.len());
        }
    }

    let scan_elapsed = scan_started.elapsed();
    tx.execute(
        "UPDATE snapshot
            SET duration_ms = ?1, entry_count = ?2, total_bytes = ?3, error_count = ?4
          WHERE id = ?5",
        params![
            scan_elapsed.as_millis() as i64,
            entries as i64,
            total_bytes as i64,
            errors as i64,
            snapshot_id,
        ],
    )?;
    tx.commit()?;

    // Fold the WAL back into the main file so the reported size reflects the
    // whole snapshot rather than just whatever has been checkpointed so far.
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let db_bytes = fs::metadata(db_path)?.len();
    let elapsed = scan_started.elapsed();

    Ok(SnapshotStats {
        snapshot_id,
        entries,
        total_bytes,
        errors,
        elapsed,
        db_bytes,
        peak_rss_bytes: peak_rss_bytes(),
    })
}

fn absolute_db_path(path: &Path) -> io::Result<PathBuf> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path must include a file name",
        )
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(fs::canonicalize(parent)?.join(file_name))
}

fn database_paths_to_skip(root_abs: &Path, db_abs: &Path) -> Vec<PathBuf> {
    let Ok(relative) = db_abs.strip_prefix(root_abs) else {
        return Vec::new();
    };
    let Some(file_name) = relative.file_name() else {
        return Vec::new();
    };

    let mut paths = vec![relative.to_path_buf()];
    for suffix in ["-wal", "-shm"] {
        let mut name = file_name.to_os_string();
        name.push(suffix);
        paths.push(relative.with_file_name(name));
    }
    paths
}

fn should_skip(path: &Path, root: &Path, skip_paths: &[PathBuf]) -> bool {
    if skip_paths.is_empty() {
        return false;
    }
    let relative = path.strip_prefix(root).unwrap_or(path);
    skip_paths.iter().any(|skip| skip == relative)
}

fn entry_kind(file_type: fs::FileType) -> i64 {
    if file_type.is_dir() {
        KIND_DIR
    } else if file_type.is_file() {
        KIND_FILE
    } else if file_type.is_symlink() {
        KIND_SYMLINK
    } else {
        KIND_OTHER
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn unix_time(time: io::Result<SystemTime>) -> Option<i64> {
    time.ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

#[cfg(unix)]
fn ownership(metadata: &fs::Metadata) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (Some(metadata.uid()), Some(metadata.gid()))
}

#[cfg(not(unix))]
fn ownership(_metadata: &fs::Metadata) -> (Option<u32>, Option<u32>) {
    (None, None)
}

#[cfg(unix)]
fn hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    let result = unsafe {
        libc::gethostname(buffer.as_mut_ptr() as *mut libc::c_char, buffer.len())
    };
    if result != 0 {
        return None;
    }

    let end = buffer
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8(buffer[..end].to_vec()).ok()
}

#[cfg(not(unix))]
fn hostname() -> Option<String> {
    env::var("COMPUTERNAME").ok()
}

#[cfg(unix)]
fn peak_rss_bytes() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if result != 0 {
        return None;
    }

    let usage = unsafe { usage.assume_init() };
    let max_rss = usage.ru_maxrss as u64;

    // Linux reports ru_maxrss in KiB; macOS reports it in bytes.
    #[cfg(target_os = "linux")]
    {
        Some(max_rss.saturating_mul(1024))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(max_rss)
    }
}

#[cfg(not(unix))]
fn peak_rss_bytes() -> Option<u64> {
    None
}

fn print_snapshot_summary(db_path: &Path, stats: &SnapshotStats) {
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
    println!("  errors:    {}", stats.errors);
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

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}
