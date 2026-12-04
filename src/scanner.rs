//! Parallel scanner with a streaming writer.
//!
//! The walk runs on `jwalk`'s rayon pool and pushes fixed-size batches of
//! entries into a bounded channel. A dedicated writer thread owns the SQLite
//! connection and drains the channel, so the traversal never waits on database
//! I/O except when the bounded queue is full (the intended backpressure that
//! keeps memory flat).

use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use jwalk::{Parallelism, WalkDir};
use rusqlite::{params, Connection};

use crate::store::{self, NewSnapshot};
use crate::{unix_now, unix_time, Result, KIND_DIR, KIND_FILE, KIND_OTHER, KIND_SYMLINK};

const DEFAULT_BATCH_SIZE: usize = 2048;

/// Number of batches that may be in flight. Combined with the batch size this
/// bounds the memory held between the walker and the writer.
const WRITER_QUEUE_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub db_path: PathBuf,
    pub threads: Option<usize>,
    pub batch_size: usize,
}

impl ScanOptions {
    pub fn new(root: PathBuf, db_path: PathBuf) -> Self {
        ScanOptions {
            root,
            db_path,
            threads: None,
            batch_size: DEFAULT_BATCH_SIZE,
        }
    }
}

#[derive(Debug)]
pub struct ScanStats {
    pub snapshot_id: i64,
    pub entries: u64,
    pub total_bytes: u64,
    pub errors: u64,
    pub elapsed: Duration,
    pub db_bytes: u64,
    pub peak_rss_bytes: Option<u64>,
}

struct Entry {
    rel_path: String,
    kind: i64,
    size: u64,
    mtime: Option<i64>,
    atime: Option<i64>,
    uid: Option<u32>,
    gid: Option<u32>,
}

enum WriterMsg {
    Batch(Vec<Entry>),
    Finish { errors: u64 },
}

/// Scan `options.root` and append a snapshot to `options.db_path`.
pub fn scan(options: &ScanOptions) -> Result<ScanStats> {
    if options.batch_size == 0 {
        return Err("batch size must be greater than zero".into());
    }
    if options.db_path.is_dir() {
        return Err(format!(
            "{} is a directory; --out must name a file",
            options.db_path.display()
        )
        .into());
    }

    // If the database lives inside the scanned tree, the walk would otherwise
    // include the database, WAL, SHM, and journal files. Skip just those paths.
    let root_abs = fs::canonicalize(&options.root)?;
    let db_abs = absolute_db_path(&options.db_path)?;
    let skip_paths = database_paths_to_skip(&root_abs, &db_abs);

    let started = Instant::now();
    let scanned_at = unix_now();
    let (sender, receiver) = sync_channel(WRITER_QUEUE_DEPTH);
    let db_path = options.db_path.clone();
    let root_text = options.root.to_string_lossy().into_owned();

    let writer = thread::Builder::new()
        .name("diskdelta-writer".to_string())
        .spawn(move || writer_loop(&db_path, &root_text, scanned_at, receiver, started))?;

    let mut errors: u64 = 0;
    let mut batch = Vec::with_capacity(options.batch_size);
    let mut send_error: Option<crate::Error> = None;

    let mut walker = WalkDir::new(&options.root);
    if let Some(threads) = options.threads {
        walker = walker.parallelism(Parallelism::RayonNewPool(threads));
    }

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                errors += 1;
                eprintln!("warning: {err}");
                continue;
            }
        };

        let path = entry.path();
        if should_skip(&path, &options.root, &skip_paths) {
            continue;
        }

        // jwalk records a failed `read_dir` on the directory entry itself
        // instead of yielding a separate error item.
        if let Some(err) = &entry.read_children_error {
            errors += 1;
            eprintln!("warning: {err}");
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
        batch.push(Entry {
            rel_path: relative_path(&options.root, &path),
            kind: entry_kind(entry.file_type()),
            size: metadata.len(),
            mtime: unix_time(metadata.modified()),
            atime: unix_time(metadata.accessed()),
            uid,
            gid,
        });

        if batch.len() >= options.batch_size {
            let full = std::mem::replace(&mut batch, Vec::with_capacity(options.batch_size));
            if let Err(err) = send_batch(&sender, full) {
                send_error = Some(err);
                break;
            }
        }
    }

    if send_error.is_none() && !batch.is_empty() {
        if let Err(err) = send_batch(&sender, batch) {
            send_error = Some(err);
        }
    }
    if send_error.is_none() {
        if let Err(err) = sender.send(WriterMsg::Finish { errors }) {
            send_error = Some(format!("snapshot writer stopped: {err}").into());
        }
    }
    drop(sender);

    let joined = writer.join().map_err(|_| -> crate::Error {
        "snapshot writer thread panicked".into()
    })?;

    match joined {
        Ok(stats) if send_error.is_none() => Ok(stats),
        Ok(_) => Err(send_error.unwrap_or_else(|| {
            "snapshot writer stopped before the scan finished".into()
        })),
        // A writer-side failure is the useful error; it is usually what caused
        // the channel send to fail in the first place.
        Err(writer_error) => Err(writer_error),
    }
}

fn send_batch(sender: &SyncSender<WriterMsg>, batch: Vec<Entry>) -> Result<()> {
    sender
        .send(WriterMsg::Batch(batch))
        .map_err(|_| -> crate::Error {
            "snapshot writer stopped before the scan finished".into()
        })
}

fn writer_loop(
    db_path: &Path,
    root: &str,
    scanned_at: i64,
    receiver: Receiver<WriterMsg>,
    started: Instant,
) -> Result<ScanStats> {
    let mut connection = Connection::open(db_path)?;
    store::configure_write(&connection)?;
    store::ensure_schema(&connection)?;

    let host = crate::hostname();
    let transaction = connection.transaction()?;
    let snapshot_id = store::insert_snapshot(
        &transaction,
        &NewSnapshot {
            root,
            scanned_at,
            host: host.as_deref(),
            tool_version: env!("CARGO_PKG_VERSION"),
        },
    )?;

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut errors: u64 = 0;
    let mut finished = false;

    {
        let mut insert = transaction.prepare(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, mtime, atime, uid, gid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;

        while let Ok(message) = receiver.recv() {
            match message {
                WriterMsg::Batch(batch) => {
                    for entry in batch {
                        insert.execute(params![
                            snapshot_id,
                            entry.rel_path,
                            entry.kind,
                            entry.size as i64,
                            entry.mtime,
                            entry.atime,
                            entry.uid,
                            entry.gid,
                        ])?;
                        entries += 1;
                        total_bytes = total_bytes.saturating_add(entry.size);
                    }
                }
                WriterMsg::Finish { errors: count } => {
                    errors = count;
                    finished = true;
                    break;
                }
            }
        }
    }

    if !finished {
        // Dropping the transaction rolls the partial snapshot back.
        return Err("scan ended before the writer received a finish message".into());
    }

    let duration_ms = started.elapsed().as_millis() as i64;
    store::finish_snapshot(
        &transaction,
        snapshot_id,
        duration_ms,
        entries,
        total_bytes,
        errors,
    )?;
    transaction.commit()?;

    // Fold the WAL back into the main file so the reported size covers the
    // complete snapshot.
    connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let db_bytes = fs::metadata(db_path)?.len();
    let elapsed = started.elapsed();

    Ok(ScanStats {
        snapshot_id,
        entries,
        total_bytes,
        errors,
        elapsed,
        db_bytes,
        peak_rss_bytes: crate::peak_rss_bytes(),
    })
}

/// Walk a tree and print one tab-separated line per entry:
///
///   path <TAB> size_bytes <TAB> accessed_unix_seconds
///
/// Errors (permission denied, files that vanish mid-scan) are counted and
/// reported on stderr rather than aborting the walk.
pub fn scan_tsv(root: &Path) -> Result<u64> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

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

        if let Some(err) = &entry.read_children_error {
            errors += 1;
            eprintln!("warning: {err}");
        }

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
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);

        if let Err(err) = writeln!(out, "{}\t{}\t{}", entry.path().display(), size, accessed) {
            // A closed pipe (for example `| head`) is a normal way to stop.
            if err.kind() == io::ErrorKind::BrokenPipe {
                return Ok(entries);
            }
            return Err(err.into());
        }

        entries += 1;
        total_bytes = total_bytes.saturating_add(size);
    }

    if let Err(err) = out.flush() {
        if err.kind() != io::ErrorKind::BrokenPipe {
            return Err(err.into());
        }
    }

    eprintln!("scanned {entries} entries, {total_bytes} bytes, {errors} errors");
    Ok(entries)
}

/// Translate a path yielded by the walk into a snapshot-relative path with `/`
/// separators. The root itself becomes `"."`.
fn relative_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let mut parts: Vec<String> = Vec::new();

    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::ParentDir => parts.push("..".to_string()),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }

    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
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
    for suffix in ["-wal", "-shm", "-journal"] {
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

#[cfg(unix)]
fn ownership(metadata: &fs::Metadata) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (Some(metadata.uid()), Some(metadata.gid()))
}

#[cfg(not(unix))]
fn ownership(_metadata: &fs::Metadata) -> (Option<u32>, Option<u32>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_are_normalized() {
        let root = Path::new("/data/share");
        assert_eq!(relative_path(root, Path::new("/data/share")), ".");
        assert_eq!(
            relative_path(root, Path::new("/data/share/a/b.txt")),
            "a/b.txt"
        );
        assert_eq!(relative_path(root, Path::new("/data/share/./a")), "a");
    }
}
