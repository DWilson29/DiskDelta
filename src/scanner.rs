//! Parallel scanner with a streaming writer.
//!
//! The walk runs on `jwalk`'s rayon pool and pushes fixed-size batches of
//! entries into a bounded channel. A dedicated writer thread owns the SQLite
//! connection and drains the channel, so the traversal never waits on database
//! I/O except when the bounded queue is full (the intended backpressure that
//! keeps memory flat).
//!
//! Stage 2 hardening lives here:
//!
//! - hardlinks are counted once per `(device, inode)` pair;
//! - symlinks are recorded but never followed, so symlink cycles cannot occur;
//! - sparse files record apparent and allocated size separately;
//! - the walk stays on the root filesystem by default (`--cross-mounts` opts
//!   in to crossing, with directory-identity cycle detection);
//! - unreadable or vanished entries are logged and counted, not fatal;
//! - glob excludes prune paths (and, for directories, their subtrees) before
//!   they are statted or recorded.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use jwalk::{DirEntry, Parallelism, WalkDirGeneric};
use rusqlite::{params, Connection};

use crate::exclude::GlobSet;
use crate::store::{self, NewSnapshot};
use crate::{unix_now, unix_time, Result, KIND_DIR, KIND_FILE, KIND_OTHER, KIND_SYMLINK};

const DEFAULT_BATCH_SIZE: usize = 2048;

/// Number of batches that may be in flight. Combined with the batch size this
/// bounds the memory held between the walker and the writer.
const WRITER_QUEUE_DEPTH: usize = 16;

/// Client state carried by each `jwalk` entry. The metadata is collected once,
/// on the walker's rayon worker, and then reused by the single-threaded
/// consumer. `ReadDirState` is unused, hence the leading `()`.
type WalkState = ((), EntryState);
type Walker = WalkDirGeneric<WalkState>;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub db_path: PathBuf,
    pub threads: Option<usize>,
    pub batch_size: usize,
    /// Glob patterns for paths to skip. Patterns without `/` match a file name
    /// at any depth; patterns with `/` match the snapshot-relative path.
    pub excludes: Vec<String>,
    /// Follow directory entries onto other filesystems. Off by default so a
    /// scan of `/data` does not silently absorb `/proc`, network mounts, or
    /// removable media.
    pub cross_mounts: bool,
    /// Opt in to the Windows NTFS MFT fast path.
    pub ntfs: bool,
    /// Apply the USN journal delta on top of the previous fast-path snapshot.
    pub ntfs_incremental: bool,
    /// Read a raw NTFS image file instead of a live Windows volume.
    pub ntfs_image: Option<PathBuf>,
}

impl ScanOptions {
    pub fn new(root: PathBuf, db_path: PathBuf) -> Self {
        ScanOptions {
            root,
            db_path,
            threads: None,
            batch_size: DEFAULT_BATCH_SIZE,
            excludes: Vec::new(),
            cross_mounts: false,
            ntfs: false,
            ntfs_incremental: false,
            ntfs_image: None,
        }
    }
}

#[derive(Debug)]
pub struct ScanStats {
    pub snapshot_id: i64,
    pub entries: u64,
    pub total_bytes: u64,
    pub total_allocated_bytes: u64,
    pub errors: u64,
    /// Hardlinked entries collapsed into an earlier link to the same inode.
    pub hardlinks: u64,
    /// Directories recorded but not descended into because they are on another
    /// filesystem.
    pub mount_points_skipped: u64,
    /// Directories recorded but not descended into because their identity was
    /// already visited (only possible with `--cross-mounts`).
    pub cycles_skipped: u64,
    pub elapsed: Duration,
    pub db_bytes: u64,
    pub peak_rss_bytes: Option<u64>,
}

pub(crate) struct Entry {
    pub(crate) rel_path: String,
    pub(crate) kind: i64,
    pub(crate) size: u64,
    pub(crate) allocated: u64,
    pub(crate) mtime: Option<i64>,
    pub(crate) atime: Option<i64>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
    pub(crate) sid: Option<String>,
    pub(crate) file_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct EntryMeta {
    kind: i64,
    size: u64,
    allocated: u64,
    mtime: Option<i64>,
    atime: Option<i64>,
    uid: Option<u32>,
    gid: Option<u32>,
    sid: Option<String>,
    device: u64,
    inode: u64,
    nlink: u64,
}

impl EntryMeta {
    fn from_metadata(metadata: &fs::Metadata, file_type: fs::FileType, path: &Path) -> EntryMeta {
        let (device, inode, nlink) = identity(metadata);
        let (uid, gid) = ownership(metadata);

        EntryMeta {
            kind: entry_kind(file_type),
            size: metadata.len(),
            allocated: allocated_size(metadata, path),
            mtime: unix_time(metadata.modified()),
            atime: unix_time(metadata.accessed()),
            uid,
            gid,
            sid: crate::owners::file_owner_sid(path),
            device,
            inode,
            nlink,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct EntryState {
    meta: Option<EntryMeta>,
    error: Option<String>,
    pruned_mount: bool,
    pruned_cycle: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ScanCounters {
    pub(crate) errors: u64,
    pub(crate) hardlinks: u64,
    pub(crate) mount_points_skipped: u64,
    pub(crate) cycles_skipped: u64,
}

enum WriterMsg {
    Batch(Vec<Entry>),
    Finish(ScanCounters),
}

struct WalkConfig {
    root: PathBuf,
    excludes: GlobSet,
    cross_mounts: bool,
    root_device: Option<u64>,
    /// Only populated when crossing mount boundaries on a platform that can
    /// identify directories, where a directory can legitimately be reached
    /// more than once. Keeping this unset for the default single-filesystem
    /// walk means cycle detection does not add memory proportional to the tree
    /// size. Symlinks are never followed, so they cannot create cycles in the
    /// default mode.
    visited_dirs: Option<Mutex<HashSet<(u64, u64)>>>,
}

/// Scan `options.root` and append a snapshot to `options.db_path`.
pub fn scan(options: &ScanOptions) -> Result<ScanStats> {
    validate_scan_options(options)?;

    // If the database lives inside the scanned tree, the walk would otherwise
    // include the database, WAL, SHM, and journal files. Skip just those paths.
    let root_abs = fs::canonicalize(&options.root)?;
    let db_abs = absolute_db_path(&options.db_path)?;
    let skip_paths = database_paths_to_skip(&root_abs, &db_abs);

    scan_stream(options, None, |emit| {
        let walker = build_walker(
            &options.root,
            &options.excludes,
            options.cross_mounts,
            options.threads,
        )?;
        let mut counters = ScanCounters::default();
        // Only hardlinked entries need to be tracked. Most files have `nlink == 1`
        // and therefore never enter this set, keeping memory proportional to the
        // number of hardlinks rather than the number of files.
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

        for entry in walker {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    counters.errors += 1;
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
            let read_children_error =
                entry.read_children_error.as_ref().map(|err| err.to_string());
            let state = entry.client_state;

            if let Some(err) = read_children_error {
                counters.errors += 1;
                eprintln!("warning: {err}");
            }

            if let Some(err) = state.error {
                counters.errors += 1;
                eprintln!("warning: {}: {err}", path.display());
                continue;
            }

            let Some(meta) = state.meta else {
                counters.errors += 1;
                eprintln!("warning: {}: no metadata available", path.display());
                continue;
            };

            if state.pruned_mount {
                counters.mount_points_skipped += 1;
            }
            if state.pruned_cycle {
                counters.cycles_skipped += 1;
            }

            let (size, allocated) = dedup_hardlink(&meta, &mut seen_inodes, &mut counters);

            emit(Entry {
                rel_path: relative_path(&options.root, &path),
                kind: meta.kind,
                size,
                allocated,
                mtime: meta.mtime,
                atime: meta.atime,
                uid: meta.uid,
                gid: meta.gid,
                sid: meta.sid,
                file_id: None,
            })?;
        }
        Ok(counters)
    })
}

fn validate_scan_options(options: &ScanOptions) -> Result<()> {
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
    Ok(())
}

/// Stream entries from any scan source into the snapshot writer. The portable
/// walker and the NTFS MFT reader share this bounded queue and writer thread.
pub(crate) fn scan_stream<F>(
    options: &ScanOptions,
    ntfs_state: Option<&str>,
    produce: F,
) -> Result<ScanStats>
where
    F: FnOnce(&mut dyn FnMut(Entry) -> Result<()>) -> Result<ScanCounters>,
{
    validate_scan_options(options)?;

    let started = Instant::now();
    let scanned_at = unix_now();
    let (sender, receiver) = sync_channel(WRITER_QUEUE_DEPTH);
    let db_path = options.db_path.clone();
    let root_text = encode_os_str_lossless(options.root.as_os_str());
    let scan_options = store::encode_scan_options_ext(
        options.threads,
        options.batch_size,
        &options.excludes,
        options.cross_mounts,
        options.ntfs,
        options.ntfs_incremental,
    );
    let state_text = ntfs_state.map(str::to_string);

    let writer = thread::Builder::new()
        .name("diskdelta-writer".to_string())
        .spawn(move || {
            writer_loop(
                &db_path,
                &root_text,
                scanned_at,
                &scan_options,
                state_text.as_deref(),
                receiver,
                started,
            )
        })?;

    let mut batch = Vec::with_capacity(options.batch_size);
    let batch_size = options.batch_size;
    let mut send_error: Option<crate::Error> = None;
    let outcome = {
        let mut emit = |entry: Entry| -> Result<()> {
            batch.push(entry);
            if batch.len() >= batch_size {
                let full = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                if let Err(err) = send_batch(&sender, full) {
                    send_error = Some(err);
                    return Err("snapshot writer stopped before the scan finished".into());
                }
            }
            Ok(())
        };
        produce(&mut emit)
    };

    let counters = match outcome {
        Ok(counters) => counters,
        Err(err) => {
            drop(sender);
            let _ = writer.join();
            return Err(err);
        }
    };

    if send_error.is_none() && !batch.is_empty() {
        if let Err(err) = send_batch(&sender, batch) {
            send_error = Some(err);
        }
    }
    if send_error.is_none() {
        if let Err(err) = sender.send(WriterMsg::Finish(counters)) {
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
    scan_options: &str,
    ntfs_state: Option<&str>,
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
            scan_options: Some(scan_options),
            ntfs_state,
        },
    )?;

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_allocated: u64 = 0;
    let mut counters = ScanCounters::default();
    let mut finished = false;

    {
        let mut insert = transaction.prepare(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;

        while let Ok(message) = receiver.recv() {
            match message {
                WriterMsg::Batch(batch) => {
                    for entry in batch {
                        insert.execute(params![
                            snapshot_id,
                            entry.rel_path,
                            entry.kind,
                            i64::try_from(entry.size).unwrap_or(i64::MAX),
                            i64::try_from(entry.allocated).unwrap_or(i64::MAX),
                            entry.mtime,
                            entry.atime,
                            entry.uid,
                            entry.gid,
                            entry.sid,
                            entry.file_id,
                        ])?;
                        entries += 1;
                        total_bytes = total_bytes.saturating_add(entry.size);
                        total_allocated = total_allocated.saturating_add(entry.allocated);
                    }
                }
                WriterMsg::Finish(summary) => {
                    counters = summary;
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

    // Build the per-directory rollups inside the same transaction. The diff
    // engine reads these instead of re-aggregating every entry row.
    store::write_directory_rollups(&transaction, snapshot_id)?;

    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    store::finish_snapshot(
        &transaction,
        snapshot_id,
        duration_ms,
        entries,
        total_bytes,
        total_allocated,
        counters.errors,
    )?;
    transaction.commit()?;

    // Fold the WAL back into the main file so the reported size covers the
    // complete snapshot. The snapshot is already committed, so a failed
    // checkpoint must not turn a successful scan into an error.
    if let Err(err) = connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
        eprintln!("warning: WAL checkpoint failed after snapshot commit: {err}");
    }
    let db_bytes = match fs::metadata(db_path) {
        Ok(metadata) => metadata.len(),
        Err(err) => {
            eprintln!("warning: could not stat snapshot database: {err}");
            0
        }
    };
    let elapsed = started.elapsed();

    Ok(ScanStats {
        snapshot_id,
        entries,
        total_bytes,
        total_allocated_bytes: total_allocated,
        errors: counters.errors,
        hardlinks: counters.hardlinks,
        mount_points_skipped: counters.mount_points_skipped,
        cycles_skipped: counters.cycles_skipped,
        elapsed,
        db_bytes,
        peak_rss_bytes: crate::peak_rss_bytes(),
    })
}

/// Count each `(device, inode)` pair once. The first link keeps the full
/// apparent/allocated size; later links are still recorded (so their paths
/// exist in the snapshot) but contribute zero bytes. This mirrors `du`: the
/// inode's bytes are attributed to whichever path the walk visits first.
fn dedup_hardlink(
    meta: &EntryMeta,
    seen: &mut HashSet<(u64, u64)>,
    counters: &mut ScanCounters,
) -> (u64, u64) {
    if meta.nlink > 1 && meta.kind != KIND_DIR {
        if seen.insert((meta.device, meta.inode)) {
            (meta.size, meta.allocated)
        } else {
            counters.hardlinks += 1;
            (0, 0)
        }
    } else {
        (meta.size, meta.allocated)
    }
}

/// Build the walker shared by the database and TSV scan paths.
fn build_walker(
    root: &Path,
    excludes: &[String],
    cross_mounts: bool,
    threads: Option<usize>,
) -> Result<Walker> {
    let root_device = fs::metadata(root).ok().and_then(|metadata| device_id(&metadata));
    let config = Arc::new(WalkConfig {
        root: root.to_path_buf(),
        excludes: GlobSet::new(excludes),
        cross_mounts,
        root_device,
        // Directory identity is only available on Unix; on other platforms a
        // placeholder identity would make every directory look like a repeat
        // and prune the whole tree when crossing mounts.
        visited_dirs: if cross_mounts && cfg!(unix) {
            Some(Mutex::new(HashSet::new()))
        } else {
            None
        },
    });

    let mut walker = WalkDirGeneric::<WalkState>::new(root)
        // jwalk skips dotfiles by default; a disk-usage scanner must include
        // them. Excludes are the only way to skip entries.
        .skip_hidden(false)
        .follow_links(false);

    if let Some(threads) = threads {
        walker = walker.parallelism(Parallelism::RayonNewPool(threads));
    }

    let process_config = Arc::clone(&config);
    walker = walker.process_read_dir(move |depth, dir_path, _state, children| {
        process_read_dir(&process_config, depth, dir_path, children);
    });

    Ok(walker)
}

/// Called for each directory before its children are scheduled. This is where
/// excludes, mount boundaries, and cycle detection are enforced: pruning here
/// means the walker never descends into a skipped subtree, and the entries are
/// statted only once.
fn process_read_dir(
    config: &WalkConfig,
    _depth: Option<usize>,
    _dir_path: &Path,
    children: &mut Vec<jwalk::Result<DirEntry<WalkState>>>,
) {
    children.retain_mut(|child| {
        let entry = match child {
            Ok(entry) => entry,
            // Keep walker errors; the consumer logs and counts them.
            Err(_) => return true,
        };

        let relative = relative_path(&config.root, &entry.path());
        if relative != "." && config.excludes.is_match(&relative) {
            // Dropping the entry removes it from the snapshot and, for a
            // directory, prunes its entire subtree.
            return false;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) => {
                entry.client_state.error = Some(err.to_string());
                return true;
            }
        };

        let entry_path = entry.path();
        let meta = EntryMeta::from_metadata(&metadata, entry.file_type(), &entry_path);
        if entry.file_type().is_dir() {
            let mount_boundary = crosses_mount_boundary(
                config.cross_mounts,
                config.root_device,
                meta.device,
            );
            if mount_boundary {
                entry.read_children_path = None;
                entry.client_state.pruned_mount = true;
            } else if let Some(visited) = &config.visited_dirs {
                let mut visited = visited
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if !visited.insert((meta.device, meta.inode)) {
                    entry.read_children_path = None;
                    entry.client_state.pruned_cycle = true;
                }
            }
        }

        entry.client_state.meta = Some(meta);
        true
    });
}

fn crosses_mount_boundary(
    cross_mounts: bool,
    root_device: Option<u64>,
    device: u64,
) -> bool {
    !cross_mounts && root_device.map_or(false, |root| root != device)
}

/// Walk a tree and print one tab-separated line per entry:
///
///   path <TAB> size_bytes <TAB> accessed_unix_seconds
///
/// Paths and control characters are escaped (backslash escapes for tabs,
/// newlines, carriage returns, backslashes, and other controls); the access
/// time field is empty when the filesystem did not provide one.
///
/// Errors (permission denied, files that vanish mid-scan) are counted and
/// reported on stderr rather than aborting the walk.
pub fn scan_tsv(root: &Path) -> Result<u64> {
    scan_tsv_with(root, &[], false)
}

/// `scan_tsv` with the same exclude and mount-boundary controls as `scan`.
pub fn scan_tsv_with(root: &Path, excludes: &[String], cross_mounts: bool) -> Result<u64> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut errors: u64 = 0;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let walker = build_walker(root, excludes, cross_mounts, None)?;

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
        let read_children_error = entry.read_children_error.as_ref().map(|err| err.to_string());
        let state = entry.client_state;

        if let Some(err) = read_children_error {
            errors += 1;
            eprintln!("warning: {err}");
        }

        if let Some(err) = state.error {
            errors += 1;
            eprintln!("warning: {}: {err}", path.display());
            continue;
        }

        let Some(meta) = state.meta else {
            errors += 1;
            eprintln!("warning: {}: no metadata available", path.display());
            continue;
        };

        let size = if meta.nlink > 1 && meta.kind != KIND_DIR {
            if seen_inodes.insert((meta.device, meta.inode)) {
                meta.size
            } else {
                0
            }
        } else {
            meta.size
        };
        let accessed = meta
            .atime
            .map(|seconds| seconds.to_string())
            .unwrap_or_default();
        let path_text = escape_tsv_field(&encode_os_str_lossless(path.as_os_str()));

        if let Err(err) = writeln!(out, "{}\t{}\t{}", path_text, size, accessed) {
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
///
/// Components are encoded losslessly: valid UTF-8 is kept as-is except that
/// `%` becomes `%25`, and bytes that are not valid UTF-8 become `%XX`. Escaping
/// `%` in every valid component keeps the encoding unambiguous and prevents
/// distinct non-UTF-8 names from colliding.
fn relative_path(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let mut parts: Vec<String> = Vec::new();

    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(encode_os_str_lossless(part)),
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

#[cfg(unix)]
fn push_percent_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[usize::from(byte >> 4)] as char);
    out.push(HEX[usize::from(byte & 0x0f)] as char);
}

#[cfg(windows)]
fn push_hex4(out: &mut String, value: u16) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push('u');
    for shift in [12u16, 8, 4, 0] {
        out.push(HEX[usize::from((value >> shift) & 0x0f)] as char);
    }
}

fn push_backslash_u(out: &mut String, value: u16) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('\\');
    out.push('u');
    for shift in [12u16, 8, 4, 0] {
        out.push(HEX[usize::from((value >> shift) & 0x0f)] as char);
    }
}

fn push_escaped_percent(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch == '%' {
            out.push_str("%25");
        } else {
            out.push(ch);
        }
    }
}

fn encode_os_str_lossless(value: &OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;

        let bytes = value.as_bytes();
        let mut out = String::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match std::str::from_utf8(&bytes[index..]) {
                Ok(rest) => {
                    push_escaped_percent(&mut out, rest);
                    break;
                }
                Err(err) => {
                    let valid = err.valid_up_to();
                    if valid > 0 {
                        let text = std::str::from_utf8(&bytes[index..index + valid])
                            .expect("valid_up_to marks valid UTF-8");
                        push_escaped_percent(&mut out, text);
                        index += valid;
                    }
                    let invalid = err.error_len().unwrap_or(bytes.len() - index);
                    for &byte in &bytes[index..index + invalid] {
                        push_percent_byte(&mut out, byte);
                    }
                    index += invalid;
                }
            }
        }
        out
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        match value.to_str() {
            Some(text) => {
                let mut out = String::with_capacity(text.len());
                push_escaped_percent(&mut out, text);
                out
            }
            None => {
                // Unpaired UTF-16 surrogates cannot appear in valid UTF-8, so
                // encode them separately after escaping literal `%`.
                let mut out = String::new();
                for unit in value.encode_wide() {
                    if unit == u16::from(b'%') {
                        out.push_str("%25");
                    } else if (0x20..0x7f).contains(&unit) {
                        out.push(char::from(u8::try_from(unit).unwrap_or(b'?')));
                    } else {
                        push_hex4(&mut out, unit);
                    }
                }
                out
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let text = value.to_string_lossy();
        let mut out = String::with_capacity(text.len());
        push_escaped_percent(&mut out, &text);
        out
    }
}

/// Escape one field for tab-separated output so filenames containing tabs,
/// newlines, carriage returns, or backslashes cannot break or spoof rows.
fn escape_tsv_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other if other.is_control() => push_backslash_u(
                &mut out,
                u16::try_from(u32::from(other)).unwrap_or(u16::MAX),
            ),
            other => out.push(other),
        }
    }
    out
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

/// Apparent size (`metadata.len()`) and allocated size are deliberately
/// separate: a sparse file can be terabytes apparent while occupying only a few
/// blocks. `st_blocks` is reported in 512-byte units on Unix.
#[cfg(unix)]
fn allocated_size(metadata: &fs::Metadata, _path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.blocks().saturating_mul(512)
}

/// Windows has no allocated-size field on `Metadata`, so query the filesystem
/// directly for the file's on-disk (compressed/sparse-aware) size.
#[cfg(windows)]
fn allocated_size(metadata: &fs::Metadata, path: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCompressedFileSizeW(file_name: *const u16, file_size_high: *mut u32) -> u32;
        fn SetLastError(error: u32);
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut high: u32 = 0;
    unsafe { SetLastError(0) };
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == u32::MAX {
        // INVALID_FILE_SIZE is only an error when GetLastError is non-zero;
        // a real size of 0xFFFF_FFFF is valid. Fall back to apparent size on
        // failure rather than reporting a misleading zero.
        let error = std::io::Error::last_os_error();
        if error.raw_os_error().unwrap_or(0) != 0 {
            return metadata.len();
        }
    }
    (u64::from(high) << 32) | u64::from(low)
}

#[cfg(not(any(unix, windows)))]
fn allocated_size(metadata: &fs::Metadata, _path: &Path) -> u64 {
    // No portable allocated-size API here; fall back to apparent size.
    metadata.len()
}

#[cfg(unix)]
fn identity(metadata: &fs::Metadata) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino(), metadata.nlink())
}

#[cfg(not(unix))]
fn identity(_metadata: &fs::Metadata) -> (u64, u64, u64) {
    (0, 0, 0)
}

#[cfg(unix)]
fn device_id(metadata: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.dev())
}

#[cfg(not(unix))]
fn device_id(_metadata: &fs::Metadata) -> Option<u64> {
    None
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

    #[cfg(unix)]
    #[test]
    fn non_utf8_components_are_encoded_losslessly() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let root = Path::new("/data/share");
        let first = Path::new("/data/share").join(OsStr::from_bytes(b"bad-\xff"));
        let second = Path::new("/data/share").join(OsStr::from_bytes(b"bad-\xfe"));
        let literal = Path::new("/data/share").join(OsStr::from_bytes(b"bad-%FF"));
        let percent = Path::new("/data/share").join(OsStr::from_bytes(b"100%"));

        assert_eq!(relative_path(root, &first), "bad-%FF");
        assert_eq!(relative_path(root, &second), "bad-%FE");
        assert_ne!(relative_path(root, &first), relative_path(root, &second));
        assert_eq!(relative_path(root, &literal), "bad-%25FF");
        assert_eq!(relative_path(root, &percent), "100%25");
    }

    #[test]
    fn tsv_fields_escape_control_characters_and_backslashes() {
        assert_eq!(escape_tsv_field("a\tb\nc\rd\\e"), "a\\tb\\nc\\rd\\\\e");
        assert_eq!(escape_tsv_field("plain/path.txt"), "plain/path.txt");
    }

    #[test]
    fn mount_boundaries_are_only_crossed_when_requested() {
        assert!(crosses_mount_boundary(false, Some(1), 2));
        assert!(!crosses_mount_boundary(true, Some(1), 2));
        assert!(!crosses_mount_boundary(false, Some(1), 1));
        // Platforms without a device id cannot enforce a boundary.
        assert!(!crosses_mount_boundary(false, None, 2));
    }

    #[test]
    fn hardlink_dedup_keeps_the_first_link_only() {
        let meta = EntryMeta {
            kind: KIND_FILE,
            size: 5_000,
            allocated: 4_096,
            nlink: 2,
            device: 7,
            inode: 99,
            ..EntryMeta::default()
        };
        let mut seen = HashSet::new();
        let mut counters = ScanCounters::default();

        assert_eq!(dedup_hardlink(&meta, &mut seen, &mut counters), (5_000, 4_096));
        assert_eq!(dedup_hardlink(&meta, &mut seen, &mut counters), (0, 0));
        assert_eq!(counters.hardlinks, 1);

        // A single-link file is never tracked.
        let single = EntryMeta {
            nlink: 1,
            inode: 100,
            ..meta
        };
        assert_eq!(dedup_hardlink(&single, &mut seen, &mut counters), (5_000, 4_096));
        assert_eq!(counters.hardlinks, 1);
    }
}
