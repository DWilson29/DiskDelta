//! SQLite snapshot store.
//!
//! A snapshot database can hold many snapshots. Each row in `entry` stores a
//! path relative to the snapshot root ("." for the root itself), normalized to
//! `/` separators, so two snapshots of the same tree can be compared even when
//! the tree was mounted or passed under a different absolute path.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::functions::FunctionFlags;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};

use crate::{parent_dir, Result, KIND_DIR, KIND_FILE};

/// Bump this when the on-disk schema changes in a way old snapshots cannot read.
///
/// Version 4 adds per-directory rollups (`directory_rollup`) and richer
/// snapshot metadata (`total_allocated`, `scan_options`). Version 5 adds the
/// Windows owner SID (`entry.sid`). Version 6 adds `entry.file_id` and
/// `snapshot.ntfs_state` for the NTFS fast path and USN journal checkpoints.
/// Older versions are migrated in place when a database is opened for writing,
/// and remain readable when opened read-only; the stale report detects a
/// missing `sid` column instead of assuming it.
pub const SCHEMA_VERSION: i64 = 6;

pub const ENTRY_COLUMNS: &str =
    "snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid, file_id";

pub struct NewSnapshot<'a> {
    pub root: &'a str,
    pub scanned_at: i64,
    pub host: Option<&'a str>,
    pub tool_version: &'a str,
    /// Compact JSON description of the options used for this scan.
    pub scan_options: Option<&'a str>,
    /// NTFS volume/journal checkpoint for incremental scans, if any.
    pub ntfs_state: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct SnapshotMeta {
    pub id: i64,
    pub root: String,
    pub scanned_at: i64,
    pub host: Option<String>,
    pub tool_version: String,
    pub duration_ms: i64,
    pub entry_count: u64,
    pub total_bytes: u64,
    pub total_allocated_bytes: u64,
    pub error_count: u64,
    /// Compact JSON description of the options used for this scan, if the
    /// snapshot was written by a version-4-or-newer build.
    pub scan_options: Option<String>,
    /// NTFS journal checkpoint, if the snapshot was written by the fast path.
    pub ntfs_state: Option<String>,
}

pub fn open_read(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    Ok(conn)
}

pub fn configure_write(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -131072;
         PRAGMA busy_timeout = 5000;",
    )?;

    // Rollup building groups entries by their parent directory. Registering the
    // path helper lets SQLite do that grouping inside a single statement instead
    // of loading every entry into Rust memory.
    conn.create_scalar_function(
        "parent_dir",
        1,
        FunctionFlags::SQLITE_DETERMINISTIC,
        |context| {
            let path: String = context.get(0)?;
            Ok(parent_dir(&path).to_string())
        },
    )?;

    Ok(())
}

pub fn ensure_schema(conn: &Connection) -> Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != 0 && !(2..=SCHEMA_VERSION).contains(&version) {
        return Err(format!(
            "{} has snapshot format version {version}, but this build expects {SCHEMA_VERSION}; \
             re-scan the tree with this build",
            database_path(conn)
        )
        .into());
    }

    // Version 2 snapshots predate the `allocated` column. Add it in place so an
    // old database can still be appended to without a full rescan. The column
    // checks make a migration that was interrupted after its ALTER statements
    // safe to retry.
    if version == 2 && !has_column(conn, "entry", "allocated")? {
        conn.execute_batch(
            "ALTER TABLE entry
                 ADD COLUMN allocated INTEGER NOT NULL DEFAULT 0;",
        )?;
    }

    // Version 5 adds the Windows owner SID. It is nullable, so backfilling is
    // unnecessary; the stale report treats a missing value as "no SID" when it
    // reads an older read-only snapshot.
    if (2..=4).contains(&version) && !has_column(conn, "entry", "sid")? {
        conn.execute_batch("ALTER TABLE entry ADD COLUMN sid TEXT;")?;
    }

    // Version 6 adds the NTFS file id and the per-snapshot journal checkpoint.
    // Both are nullable so old snapshots remain usable and full portable scans
    // simply leave them NULL.
    if (2..=5).contains(&version) && !has_column(conn, "entry", "file_id")? {
        conn.execute_batch("ALTER TABLE entry ADD COLUMN file_id TEXT;")?;
    }
    if (2..=5).contains(&version) && !has_column(conn, "snapshot", "ntfs_state")? {
        conn.execute_batch("ALTER TABLE snapshot ADD COLUMN ntfs_state TEXT;")?;
    }

    // Versions 2 and 3 predate the richer snapshot metadata. The per-directory
    // rollups are deliberately not backfilled: old snapshots keep working via
    // the entry-aggregating fallback in `load_dir_sizes`, and new scans get the
    // fast path.
    if version == 2 || version == 3 {
        if !has_column(conn, "snapshot", "total_allocated")? {
            conn.execute_batch(
                "ALTER TABLE snapshot
                     ADD COLUMN total_allocated INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        if !has_column(conn, "snapshot", "scan_options")? {
            conn.execute_batch(
                "ALTER TABLE snapshot
                     ADD COLUMN scan_options TEXT;",
            )?;
        }
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS snapshot (
             id              INTEGER PRIMARY KEY,
             root            TEXT NOT NULL,
             scanned_at      INTEGER NOT NULL,
             host            TEXT,
             tool_version    TEXT NOT NULL,
             duration_ms     INTEGER NOT NULL,
             entry_count     INTEGER NOT NULL,
             total_bytes     INTEGER NOT NULL,
             total_allocated INTEGER NOT NULL DEFAULT 0,
             error_count     INTEGER NOT NULL,
             scan_options    TEXT,
             ntfs_state      TEXT
         );
         CREATE TABLE IF NOT EXISTS entry (
             snapshot_id INTEGER NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
             path        TEXT NOT NULL,
             kind        INTEGER NOT NULL,
             size        INTEGER NOT NULL,
             allocated   INTEGER NOT NULL DEFAULT 0,
             mtime       INTEGER,
             atime       INTEGER,
             uid         INTEGER,
             gid         INTEGER,
             sid         TEXT,
             file_id     TEXT
         );
         CREATE INDEX IF NOT EXISTS entry_snapshot_file_id
             ON entry(snapshot_id, file_id);
         CREATE TABLE IF NOT EXISTS directory_rollup (
             snapshot_id    INTEGER NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
             path           TEXT NOT NULL,
             own_bytes      INTEGER NOT NULL,
             total_bytes    INTEGER NOT NULL,
             own_files      INTEGER NOT NULL,
             total_files    INTEGER NOT NULL,
             own_file_bytes INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (snapshot_id, path)
         ) WITHOUT ROWID;",
    )?;

    // Enforce one entry per (snapshot_id, path). Older databases have only a
    // non-unique index, and legacy `entry` tables also lack ON DELETE CASCADE,
    // so clean orphans and duplicate paths before replacing the index.
    if version != SCHEMA_VERSION || !has_unique_entry_path_index(conn)? {
        conn.execute_batch(
            "DELETE FROM entry
              WHERE snapshot_id NOT IN (SELECT id FROM snapshot);
             DELETE FROM directory_rollup
              WHERE snapshot_id NOT IN (SELECT id FROM snapshot);
             DELETE FROM entry
              WHERE rowid NOT IN (
                  SELECT MAX(rowid) FROM entry GROUP BY snapshot_id, path
              );
             DROP INDEX IF EXISTS entry_snapshot_path;
             CREATE UNIQUE INDEX entry_snapshot_path ON entry(snapshot_id, path);",
        )?;
    }

    if version != SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(())
}

fn has_unique_entry_path_index(conn: &Connection) -> Result<bool> {
    let mut statement = conn.prepare("PRAGMA index_list(entry)")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let unique: i64 = row.get(2)?;
        if name.eq_ignore_ascii_case("entry_snapshot_path") && unique != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether an entry table column exists. Read-only snapshot databases are never
/// migrated, so report code uses this to stay compatible with older formats.
pub fn has_entry_column(conn: &Connection, column: &str) -> Result<bool> {
    has_column(conn, "entry", column)
}

fn database_path(conn: &Connection) -> String {
    conn.path()
        .map(|path| path.to_string())
        .unwrap_or_else(|| "<database>".to_string())
}

pub fn insert_snapshot(tx: &Transaction<'_>, meta: &NewSnapshot<'_>) -> Result<i64> {
    tx.execute(
        "INSERT INTO snapshot
             (root, scanned_at, host, tool_version, duration_ms, entry_count, total_bytes,
              total_allocated, error_count, scan_options, ntfs_state)
         VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0, 0, ?5, ?6)",
        params![
            meta.root,
            meta.scanned_at,
            meta.host,
            meta.tool_version,
            meta.scan_options,
            meta.ntfs_state,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

pub fn finish_snapshot(
    tx: &Transaction<'_>,
    snapshot_id: i64,
    duration_ms: i64,
    entry_count: u64,
    total_bytes: u64,
    total_allocated: u64,
    error_count: u64,
) -> Result<()> {
    let entry_count = i64::try_from(entry_count)
        .map_err(|_| "snapshot entry count exceeds the supported 64-bit range".to_string())?;
    let total_bytes = i64::try_from(total_bytes)
        .map_err(|_| "snapshot total bytes exceeds the supported 64-bit range".to_string())?;
    let total_allocated = i64::try_from(total_allocated)
        .map_err(|_| "snapshot allocated bytes exceeds the supported 64-bit range".to_string())?;
    let error_count = i64::try_from(error_count)
        .map_err(|_| "snapshot error count exceeds the supported 64-bit range".to_string())?;
    tx.execute(
        "UPDATE snapshot
            SET duration_ms = ?1, entry_count = ?2, total_bytes = ?3,
                total_allocated = ?4, error_count = ?5
          WHERE id = ?6",
        params![
            duration_ms,
            entry_count,
            total_bytes,
            total_allocated,
            error_count,
            snapshot_id,
        ],
    )?;
    Ok(())
}

/// Read the newest snapshot recorded for `root`.
///
/// `read_snapshot(conn, None)` keeps its historical global-newest behavior for
/// diff callers; this helper lets baseline/watch-style callers target one root
/// when a database holds several.
pub fn read_latest_snapshot_for_root(conn: &Connection, root: &str) -> Result<SnapshotMeta> {
    let id: Option<i64> = conn
        .query_row(
            "SELECT id FROM snapshot WHERE root = ?1 ORDER BY id DESC LIMIT 1",
            [root],
            |row| row.get(0),
        )
        .optional()?;
    match id {
        Some(id) => read_snapshot(conn, Some(id)),
        None => Err(format!(
            "{} contains no snapshots for root {root:?}",
            database_path(conn)
        )
        .into()),
    }
}

/// Read one snapshot by id, or the newest snapshot when `id` is `None`.
pub fn read_snapshot(conn: &Connection, id: Option<i64>) -> Result<SnapshotMeta> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    // Versions 2 and 3 have the same size/kind/path columns used by the diff
    // engine. Keep them readable so a database does not have to be rescanned
    // just to compare it; the newer metadata columns are reported as defaults.
    if !(2..=SCHEMA_VERSION).contains(&version) {
        return Err(format!(
            "{} has snapshot format version {version}, but this build expects {SCHEMA_VERSION}; \
             re-scan the tree with this build",
            database_path(conn)
        )
        .into());
    }

    let modern = version >= 4;
    let v6 = version >= 6;
    let modern_columns = if v6 {
        "entry_count, total_bytes, total_allocated, error_count, scan_options, ntfs_state"
    } else {
        "entry_count, total_bytes, total_allocated, error_count, scan_options"
    };
    let old_columns = "entry_count, total_bytes, error_count";
    let sql = match id {
        Some(_) if modern => format!(
            "SELECT id, root, scanned_at, host, tool_version, duration_ms, {modern_columns}
               FROM snapshot WHERE id = ?1"
        ),
        None if modern => format!(
            "SELECT id, root, scanned_at, host, tool_version, duration_ms, {modern_columns}
               FROM snapshot ORDER BY id DESC LIMIT 1"
        ),
        Some(_) => format!(
            "SELECT id, root, scanned_at, host, tool_version, duration_ms, {old_columns}
               FROM snapshot WHERE id = ?1"
        ),
        None => format!(
            "SELECT id, root, scanned_at, host, tool_version, duration_ms, {old_columns}
               FROM snapshot ORDER BY id DESC LIMIT 1"
        ),
    };

    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SnapshotMeta> {
        let error_index = if modern { 9 } else { 8 };
        Ok(SnapshotMeta {
            id: row.get(0)?,
            root: row.get(1)?,
            scanned_at: row.get(2)?,
            host: row.get(3)?,
            tool_version: row.get(4)?,
            duration_ms: row.get(5)?,
            entry_count: row.get::<_, i64>(6)?.max(0) as u64,
            total_bytes: row.get::<_, i64>(7)?.max(0) as u64,
            total_allocated_bytes: if modern {
                row.get::<_, i64>(8)?.max(0) as u64
            } else {
                0
            },
            error_count: row.get::<_, i64>(error_index)?.max(0) as u64,
            scan_options: if modern { row.get(10)? } else { None },
            ntfs_state: if v6 { row.get(11)? } else { None },
        })
    };

    let meta = match id {
        Some(id) => conn
            .query_row(&sql, [id], map_row)
            .optional()?
            .ok_or_else(|| format!("snapshot #{id} not found in {}", database_path(conn)))?,
        None => conn.query_row(&sql, [], map_row).optional()?.ok_or_else(|| {
            format!("{} contains no snapshots; run `diskdelta scan` first", database_path(conn))
        })?,
    };

    Ok(meta)
}

/// Per-directory sizes from one snapshot.
#[derive(Debug, Default, Clone)]
pub struct DirectorySizes {
    /// Total size beneath each directory (excluding the directory's own
    /// metadata size, which belongs to its parent).
    pub totals: HashMap<String, u64>,
    /// Size of entries directly inside each directory.
    pub own: HashMap<String, u64>,
    /// Number of regular files beneath each directory.
    pub total_files: HashMap<String, u64>,
    /// Number of regular files directly inside each directory.
    pub own_files: HashMap<String, u64>,
    /// Apparent bytes of regular files directly inside each directory. This is
    /// the ranking signal for `diff`: unlike `own`, it ignores directory inode
    /// metadata, so moving a subtree does not make its parents look like they
    /// grew or shrank.
    pub own_file_bytes: HashMap<String, u64>,
}

/// Load per-directory rollups for a snapshot.
///
/// Snapshots written by this build read a compact rollup table instead of
/// scanning every entry row, which keeps diffs fast on trees with tens of
/// millions of files. Snapshots written before format version 4 (or databases
/// where rollups are missing) fall back to the entry aggregation below.
pub fn load_dir_sizes(conn: &Connection, snapshot_id: i64) -> Result<DirectorySizes> {
    if let Some(sizes) = load_dir_sizes_from_rollups(conn, snapshot_id)? {
        return Ok(sizes);
    }
    load_dir_sizes_from_entries(conn, snapshot_id)
}

fn load_dir_sizes_from_rollups(
    conn: &Connection,
    snapshot_id: i64,
) -> Result<Option<DirectorySizes>> {
    let table_exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
          WHERE type = 'table' AND name = 'directory_rollup'",
        [],
        |row| row.get(0),
    )?;
    if table_exists == 0 {
        return Ok(None);
    }

    let mut statement = conn.prepare(
        "SELECT path, own_bytes, total_bytes, own_files, total_files, own_file_bytes
           FROM directory_rollup
          WHERE snapshot_id = ?1",
    )?;
    let mut rows = statement.query([snapshot_id])?;
    let mut sizes = DirectorySizes::default();

    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        sizes
            .own
            .insert(path.clone(), row.get::<_, i64>(1)?.max(0) as u64);
        sizes
            .totals
            .insert(path.clone(), row.get::<_, i64>(2)?.max(0) as u64);
        sizes
            .own_files
            .insert(path.clone(), row.get::<_, i64>(3)?.max(0) as u64);
        sizes
            .total_files
            .insert(path.clone(), row.get::<_, i64>(4)?.max(0) as u64);
        sizes
            .own_file_bytes
            .insert(path, row.get::<_, i64>(5)?.max(0) as u64);
    }

    if sizes.totals.is_empty() {
        Ok(None)
    } else {
        Ok(Some(sizes))
    }
}

/// Entry-aggregating fallback used for snapshots that predate rollups.
///
/// Every map contains every directory (including empty ones and all ancestors)
/// keyed by snapshot-relative path, with `"."` as the root. `own` is the size of
/// entries directly in the directory; `totals` includes all descendants.
fn load_dir_sizes_from_entries(
    conn: &Connection,
    snapshot_id: i64,
) -> Result<DirectorySizes> {
    let mut dirs: HashSet<String> = HashSet::new();
    let mut own: HashMap<String, u64> = HashMap::new();
    let mut own_files: HashMap<String, u64> = HashMap::new();
    let mut own_file_bytes: HashMap<String, u64> = HashMap::new();

    let mut statement =
        conn.prepare("SELECT path, kind, size FROM entry WHERE snapshot_id = ?1")?;
    let mut rows = statement.query([snapshot_id])?;

    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let kind: i64 = row.get(1)?;
        let size = row.get::<_, i64>(2)?.max(0) as u64;

        let parent = parent_dir(&path).to_string();
        if kind == KIND_DIR {
            dirs.insert(path);
        }
        dirs.insert(parent.clone());
        *own.entry(parent.clone()).or_insert(0) += size;
        if kind == KIND_FILE {
            *own_files.entry(parent.clone()).or_insert(0) += 1;
            *own_file_bytes.entry(parent).or_insert(0) += size;
        }
    }

    // Make sure every directory has all of its ancestors. Doing this once per
    // unique directory rather than once per entry keeps diffs fast on trees with
    // tens of millions of files.
    let known_dirs: Vec<String> = dirs.iter().cloned().collect();
    for dir in known_dirs {
        own.entry(dir.clone()).or_insert(0);
        own_files.entry(dir.clone()).or_insert(0);
        own_file_bytes.entry(dir.clone()).or_insert(0);
        let mut current = dir;
        while current != "." {
            current = parent_dir(&current).to_string();
            if !dirs.insert(current.clone()) {
                // This ancestor was already present. Either its own ancestors
                // were inserted with it, or it is an original directory that
                // will be visited by this same loop.
                break;
            }
            own.entry(current.clone()).or_insert(0);
            own_files.entry(current.clone()).or_insert(0);
            own_file_bytes.entry(current.clone()).or_insert(0);
        }
    }
    dirs.insert(".".to_string());
    own.entry(".".to_string()).or_insert(0);
    own_files.entry(".".to_string()).or_insert(0);
    own_file_bytes.entry(".".to_string()).or_insert(0);

    // Roll child totals into their parents, deepest first.
    let mut ordered: Vec<String> = dirs.into_iter().collect();
    ordered.sort_by_key(|path| std::cmp::Reverse(crate::path_depth(path)));

    let mut totals = own.clone();
    let mut total_files = own_files.clone();
    for dir in ordered {
        if dir == "." {
            continue;
        }
        let value = *totals.get(&dir).unwrap_or(&0);
        let files = *total_files.get(&dir).unwrap_or(&0);
        let parent = parent_dir(&dir).to_string();
        if value != 0 {
            *totals.entry(parent.clone()).or_insert(0) += value;
        }
        if files != 0 {
            *total_files.entry(parent).or_insert(0) += files;
        }
    }

    Ok(DirectorySizes {
        totals,
        own,
        total_files,
        own_files,
        own_file_bytes,
    })
}

/// Build and persist the per-directory rollups for one snapshot.
///
/// This runs inside the snapshot's write transaction, after the entries are
/// inserted. One pass over the entries fills a map with one slot per directory,
/// then a single bottom-up pass rolls each directory's own size into its parent.
/// That is O(entries + directories) work and memory proportional to the number
/// of directories, unlike a recursive CTE that revisits every ancestor for
/// every directory.
pub fn write_directory_rollups(tx: &Transaction<'_>, snapshot_id: i64) -> Result<()> {
    tx.execute(
        "DELETE FROM directory_rollup WHERE snapshot_id = ?1",
        [snapshot_id],
    )?;

    #[derive(Default)]
    struct Agg {
        own_bytes: u64,
        own_files: u64,
        own_file_bytes: u64,
        total_bytes: u64,
        total_files: u64,
    }

    let mut rollups: HashMap<String, Agg> = HashMap::new();
    {
        let mut statement = tx.prepare(
            "SELECT path, kind, size FROM entry
              WHERE snapshot_id = ?1",
        )?;
        let mut rows = statement.query([snapshot_id])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let kind: i64 = row.get(1)?;
            let size = u64::try_from(row.get::<_, i64>(2)?.max(0)).unwrap_or(0);

            let parent = parent_dir(&path).to_string();
            let parent_agg = rollups.entry(parent).or_default();
            parent_agg.own_bytes = parent_agg.own_bytes.saturating_add(size);
            if kind == KIND_FILE {
                parent_agg.own_files = parent_agg.own_files.saturating_add(1);
                parent_agg.own_file_bytes = parent_agg.own_file_bytes.saturating_add(size);
            }
            if kind == KIND_DIR {
                rollups.entry(path).or_default();
            }
        }
    }

    // Make sure every discovered directory and every ancestor has a row, even
    // when an older or synthetic snapshot omitted intermediate directories.
    let known: Vec<String> = rollups.keys().cloned().collect();
    for dir in known {
        let mut current = dir;
        while current != "." {
            current = parent_dir(&current).to_string();
            if rollups.contains_key(&current) {
                break;
            }
            rollups.insert(current.clone(), Agg::default());
        }
    }
    rollups.entry(".".to_string()).or_default();

    // Roll child totals into parents, deepest first.
    let mut ordered: Vec<String> = rollups.keys().cloned().collect();
    ordered.sort_by_key(|path| std::cmp::Reverse(crate::path_depth(path)));
    for dir in &ordered {
        if dir == "." {
            continue;
        }
        let (bytes, files) = {
            let agg = &rollups[dir];
            (
                agg.own_bytes.saturating_add(agg.total_bytes),
                agg.own_files.saturating_add(agg.total_files),
            )
        };
        let agg = rollups.get_mut(dir).expect("directory was just looked up");
        agg.total_bytes = bytes;
        agg.total_files = files;
        let parent = parent_dir(dir).to_string();
        let parent_agg = rollups.get_mut(&parent).expect("ancestors were inserted");
        parent_agg.total_bytes = parent_agg.total_bytes.saturating_add(bytes);
        parent_agg.total_files = parent_agg.total_files.saturating_add(files);
    }
    if let Some(root) = rollups.get_mut(".") {
        root.total_bytes = root.total_bytes.saturating_add(root.own_bytes);
        root.total_files = root.total_files.saturating_add(root.own_files);
    }

    let to_i64 = |value: u64| -> Result<i64> {
        i64::try_from(value)
            .map_err(|_| "directory rollup total exceeds the supported 64-bit range".into())
    };
    for (path, agg) in &rollups {
        tx.execute(
            "INSERT INTO directory_rollup
                 (snapshot_id, path, own_bytes, total_bytes, own_files, total_files,
                  own_file_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                snapshot_id,
                path,
                to_i64(agg.own_bytes)?,
                to_i64(agg.total_bytes)?,
                to_i64(agg.own_files)?,
                to_i64(agg.total_files)?,
                to_i64(agg.own_file_bytes)?,
            ],
        )?;
    }
    Ok(())
}

/// Serialize the scan options into the compact JSON stored in
/// `snapshot.scan_options`.
pub fn encode_scan_options(
    threads: Option<usize>,
    batch_size: usize,
    excludes: &[String],
    cross_mounts: bool,
) -> String {
    let mut out = String::from("{\"threads\":");
    match threads {
        Some(threads) => out.push_str(&threads.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"batch_size\":");
    out.push_str(&batch_size.to_string());
    out.push_str(",\"cross_mounts\":");
    out.push_str(if cross_mounts { "true" } else { "false" });
    out.push_str(",\"excludes\":[");
    for (index, pattern) in excludes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_json_string(&mut out, pattern);
    }
    out.push_str("]}");
    out
}

/// `encode_scan_options` plus the NTFS fast-path flags. Keeping the original
/// function above stable means older snapshots and tests stay byte-compatible.
pub fn encode_scan_options_ext(
    threads: Option<usize>,
    batch_size: usize,
    excludes: &[String],
    cross_mounts: bool,
    ntfs: bool,
    incremental: bool,
) -> String {
    let mut out = encode_scan_options(threads, batch_size, excludes, cross_mounts);
    out.pop();
    out.push_str(",\"ntfs\":");
    out.push_str(if ntfs { "true" } else { "false" });
    out.push_str(",\"incremental\":");
    out.push_str(if incremental { "true" } else { "false" });
    out.push('}');
    out
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            ch if ch.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        configure_write(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        conn
    }

    fn insert_entry(conn: &Connection, snapshot_id: i64, path: &str, kind: i64, size: i64) {
        conn.execute(
            "INSERT INTO entry (snapshot_id, path, kind, size, mtime, atime, uid, gid)
             VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, NULL)",
            params![snapshot_id, path, kind, size],
        )
        .unwrap();
    }

    fn new_snapshot(options: Option<&str>) -> NewSnapshot<'_> {
        NewSnapshot {
            root: "/data",
            scanned_at: 1,
            host: Some("test"),
            tool_version: "test",
            scan_options: options,
            ntfs_state: None,
        }
    }

    fn seed_entries(conn: &Connection, id: i64) {
        insert_entry(conn, id, ".", KIND_DIR, 64);
        insert_entry(conn, id, "a", KIND_DIR, 64);
        insert_entry(conn, id, "a/one.bin", KIND_FILE, 100);
        insert_entry(conn, id, "a/b", KIND_DIR, 64);
        insert_entry(conn, id, "a/b/two.bin", KIND_FILE, 200);
        insert_entry(conn, id, "empty", KIND_DIR, 64);
        insert_entry(conn, id, "root.bin", KIND_FILE, 50);
    }

    fn assert_expected_sizes(sizes: &DirectorySizes) {
        // `a` contains one.bin (100), b's metadata (64), and b's contents (200).
        assert_eq!(sizes.totals["a"], 364);
        assert_eq!(sizes.totals["a/b"], 200);
        assert_eq!(sizes.totals["empty"], 0);
        // Root includes every entry, including directory metadata sizes.
        assert_eq!(sizes.totals["."], 64 + 64 + 100 + 64 + 200 + 64 + 50);
        // `own` counts only entries directly inside each directory.
        assert_eq!(sizes.own["."], 64 + 64 + 64 + 50);
        assert_eq!(sizes.own["a"], 100 + 64);
        // File counts and file-only bytes cover regular files, cumulatively and
        // directly; directory inode metadata is deliberately excluded.
        assert_eq!(sizes.total_files["."], 3);
        assert_eq!(sizes.total_files["a"], 2);
        assert_eq!(sizes.own_files["a"], 1);
        assert_eq!(sizes.total_files["empty"], 0);
        assert_eq!(sizes.own_file_bytes["."], 50);
        assert_eq!(sizes.own_file_bytes["a"], 100);
        assert_eq!(sizes.own_file_bytes["a/b"], 200);
        assert_eq!(sizes.own_file_bytes["empty"], 0);
    }

    #[test]
    fn entry_fallback_includes_children_and_empty_dirs() {
        let conn = make_db();
        let tx = conn.unchecked_transaction().unwrap();
        let id = insert_snapshot(&tx, &new_snapshot(None)).unwrap();
        tx.commit().unwrap();

        seed_entries(&conn, id);
        // No rollups are written, so this exercises the pre-version-4 fallback.
        let sizes = load_dir_sizes(&conn, id).unwrap();
        assert_expected_sizes(&sizes);
    }

    #[test]
    fn rollups_match_entry_aggregation_and_include_file_counts() {
        let conn = make_db();
        let tx = conn.unchecked_transaction().unwrap();
        let id = insert_snapshot(&tx, &new_snapshot(None)).unwrap();
        tx.commit().unwrap();

        seed_entries(&conn, id);
        let tx = conn.unchecked_transaction().unwrap();
        write_directory_rollups(&tx, id).unwrap();
        tx.commit().unwrap();

        let sizes = load_dir_sizes(&conn, id).unwrap();
        assert_expected_sizes(&sizes);

        // The fast path really is populated for every directory, including the
        // empty leaf.
        let rollup_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM directory_rollup WHERE snapshot_id = ?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rollup_rows, 4);
    }

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize
        }
    }

    #[test]
    fn rollups_match_reference_aggregation_for_random_trees() {
        let conn = make_db();
        let mut rng = Lcg(0x5eed_1234);

        for case in 0..40 {
            let mut dirs = vec![".".to_string()];
            let dir_count = 1 + rng.next() % 12;
            for index in 1..=dir_count {
                let parent = dirs[rng.next() % dirs.len()].clone();
                let name = format!("d{index}");
                let path = if parent == "." {
                    name
                } else {
                    format!("{parent}/{name}")
                };
                dirs.push(path);
            }

            let mut entries: Vec<(String, i64, i64)> = dirs
                .iter()
                .map(|dir| (dir.clone(), KIND_DIR, 64 + (rng.next() % 64) as i64))
                .collect();
            let file_count = rng.next() % 30;
            for index in 0..file_count {
                let parent = &dirs[rng.next() % dirs.len()];
                let path = if parent == "." {
                    format!("f{index}.bin")
                } else {
                    format!("{parent}/f{index}.bin")
                };
                let kind = match rng.next() % 10 {
                    0 => crate::KIND_SYMLINK,
                    1 => crate::KIND_OTHER,
                    _ => KIND_FILE,
                };
                let size = (rng.next() % 10_000) as i64;
                entries.push((path, kind, size));
            }

            let mut own: HashMap<String, u64> =
                dirs.iter().map(|dir| (dir.clone(), 0)).collect();
            let mut own_files: HashMap<String, u64> =
                dirs.iter().map(|dir| (dir.clone(), 0)).collect();
            let mut own_file_bytes: HashMap<String, u64> =
                dirs.iter().map(|dir| (dir.clone(), 0)).collect();
            for (path, kind, size) in &entries {
                let parent = crate::parent_dir(path).to_string();
                *own.get_mut(&parent).unwrap() += *size as u64;
                if *kind == KIND_FILE {
                    *own_files.get_mut(&parent).unwrap() += 1;
                    *own_file_bytes.get_mut(&parent).unwrap() += *size as u64;
                }
            }

            let mut totals = own.clone();
            let mut total_files = own_files.clone();
            let mut ordered = dirs.clone();
            ordered.sort_by_key(|path| std::cmp::Reverse(crate::path_depth(path)));
            for dir in ordered {
                if dir == "." {
                    continue;
                }
                let parent = crate::parent_dir(&dir).to_string();
                let bytes = totals[&dir];
                let files = total_files[&dir];
                *totals.get_mut(&parent).unwrap() += bytes;
                *total_files.get_mut(&parent).unwrap() += files;
            }

            let tx = conn.unchecked_transaction().unwrap();
            let id = insert_snapshot(&tx, &new_snapshot(None)).unwrap();
            tx.commit().unwrap();
            for (path, kind, size) in &entries {
                insert_entry(&conn, id, path, *kind, *size);
            }
            let tx = conn.unchecked_transaction().unwrap();
            write_directory_rollups(&tx, id).unwrap();
            tx.commit().unwrap();

            let sizes = load_dir_sizes(&conn, id).unwrap();
            assert_eq!(sizes.own, own, "case {case}");
            assert_eq!(sizes.totals, totals, "case {case}");
            assert_eq!(sizes.own_files, own_files, "case {case}");
            assert_eq!(sizes.total_files, total_files, "case {case}");
            assert_eq!(sizes.own_file_bytes, own_file_bytes, "case {case}");

            // The entry fallback must agree with the persisted rollups.
            let fallback = load_dir_sizes_from_entries(&conn, id).unwrap();
            assert_eq!(fallback.totals, sizes.totals, "case {case}");
            assert_eq!(fallback.total_files, sizes.total_files, "case {case}");

            let total_bytes: u64 = entries.iter().map(|(_, _, size)| *size as u64).sum();
            let regular_bytes: u64 = entries
                .iter()
                .filter(|(_, kind, _)| *kind == KIND_FILE)
                .map(|(_, _, size)| *size as u64)
                .sum();
            let regular_files = entries
                .iter()
                .filter(|(_, kind, _)| *kind == KIND_FILE)
                .count() as u64;
            assert_eq!(sizes.totals["."], total_bytes, "case {case}");
            assert_eq!(sizes.total_files["."], regular_files, "case {case}");
            assert_eq!(
                sizes.own_file_bytes.values().sum::<u64>(),
                regular_bytes,
                "case {case}"
            );
            for dir in &dirs {
                assert!(sizes.totals[dir] >= sizes.own[dir], "case {case} dir {dir}");
            }
            let rollup_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM directory_rollup WHERE snapshot_id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(rollup_rows as usize, dirs.len(), "case {case}");
        }
    }

    #[test]
    fn scan_options_are_serialized_as_escaped_json() {
        let options = encode_scan_options(
            Some(8),
            1024,
            &["*.tmp".to_string(), "data/\"odd\"\nname".to_string()],
            true,
        );
        assert_eq!(
            options,
            "{\"threads\":8,\"batch_size\":1024,\"cross_mounts\":true,\
             \"excludes\":[\"*.tmp\",\"data/\\\"odd\\\"\\nname\"]}"
        );

        let options = encode_scan_options(None, 2048, &[], false);
        assert_eq!(
            options,
            "{\"threads\":null,\"batch_size\":2048,\"cross_mounts\":false,\"excludes\":[]}"
        );
    }

    #[test]
    fn json_strings_escape_controls_and_line_separators() {
        let value = "\\\"\u{08}\u{0c}\u{01}\u{7f}\u{2028}\u{2029}";
        let mut out = String::new();
        push_json_string(&mut out, value);
        assert_eq!(
            out,
            "\"\\\\\\\"\\b\\f\\u0001\\u007f\\u2028\\u2029\""
        );
        assert!(!out.contains('\u{2028}'));
    }

    #[test]
    fn migration_dedupes_entries_cleans_orphans_and_enforces_unique_paths() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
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
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             CREATE INDEX entry_snapshot_path ON entry(snapshot_id, path);
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, error_count)
             VALUES (1, '/data', 1, NULL, 'test', 0, 1, 10, 0);
             INSERT INTO entry (snapshot_id, path, kind, size)
                  VALUES (1, 'dup.bin', 0, 10),
                         (1, 'dup.bin', 0, 20),
                         (99, 'orphan.bin', 0, 30);
             PRAGMA user_version = 2;",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();

        let orphans: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry WHERE snapshot_id = 99",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(orphans, 0);
        let (count, size): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(size) FROM entry
                  WHERE snapshot_id = 1 AND path = 'dup.bin'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(size, 20);
        assert!(conn
            .execute(
                "INSERT INTO entry (snapshot_id, path, kind, size)
                 VALUES (1, 'dup.bin', 0, 30)",
                [],
            )
            .is_err());
    }

    #[test]
    fn reads_latest_snapshot_for_a_specific_root() {
        let conn = make_db();
        for (id, root) in [(1_i64, "/a"), (2, "/b"), (3, "/a")] {
            conn.execute(
                "INSERT INTO snapshot
                     (id, root, scanned_at, host, tool_version, duration_ms, entry_count,
                      total_bytes, error_count)
                 VALUES (?1, ?2, ?1, NULL, 'test', 0, 0, 0, 0)",
                params![id, root],
            )
            .unwrap();
        }
        let meta = read_latest_snapshot_for_root(&conn, "/a").unwrap();
        assert_eq!(meta.id, 3);
        assert_eq!(meta.root, "/a");
        let meta = read_latest_snapshot_for_root(&conn, "/b").unwrap();
        assert_eq!(meta.id, 2);
        assert!(read_latest_snapshot_for_root(&conn, "/missing").is_err());
        // Global newest behavior is unchanged for diff callers.
        assert_eq!(read_snapshot(&conn, None).unwrap().id, 3);
    }

    #[test]
    fn finish_snapshot_rejects_counts_above_i64_max() {
        let conn = make_db();
        let tx = conn.unchecked_transaction().unwrap();
        let id = insert_snapshot(&tx, &new_snapshot(None)).unwrap();
        assert!(finish_snapshot(&tx, id, 0, u64::MAX, 0, 0, 0).is_err());
        assert!(finish_snapshot(&tx, id, 0, 0, u64::MAX, 0, 0).is_err());
        assert!(finish_snapshot(&tx, id, 0, 0, 0, u64::MAX, 0).is_err());
        assert!(finish_snapshot(&tx, id, 0, 0, 0, 0, u64::MAX).is_err());
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        let err = ensure_schema(&conn).unwrap_err().to_string();
        assert!(err.contains("format version 99"));
    }

    #[test]
    fn migrates_version_2_with_allocated_column_and_metadata() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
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
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, error_count)
             VALUES (1, '/data', 1, NULL, 'test', 0, 1, 10, 0);
             INSERT INTO entry (snapshot_id, path, kind, size)
                  VALUES (1, 'old.bin', 0, 10);
             PRAGMA user_version = 2;",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let allocated: i64 = conn
            .query_row(
                "SELECT allocated FROM entry WHERE path = 'old.bin'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(allocated, 0);

        // The newer metadata columns must exist after migration.
        let total_allocated: i64 = conn
            .query_row("SELECT total_allocated FROM snapshot LIMIT 1", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);
        assert_eq!(total_allocated, 0);
        conn.query_row("SELECT scan_options FROM snapshot LIMIT 1", [], |row| {
            row.get::<_, Option<String>>(0)
        })
        .unwrap();

        // A migration that was interrupted after its ALTERs must be safe to
        // retry even though the columns already exist.
        conn.pragma_update(None, "user_version", 2).unwrap();
        ensure_schema(&conn).unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn migrates_version_3_and_keeps_old_snapshots_readable() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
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
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 allocated   INTEGER NOT NULL DEFAULT 0,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, error_count)
             VALUES (1, '/data', 10, 'host', '0.1.0', 5, 2, 30, 0);
             INSERT INTO entry (snapshot_id, path, kind, size, allocated)
                  VALUES (1, '.', 1, 0, 0),
                         (1, 'legacy.bin', 0, 30, 0);
             PRAGMA user_version = 3;",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        // No rollups existed for the old snapshot, so the fallback must still
        // produce the directory totals.
        let sizes = load_dir_sizes(&conn, 1).unwrap();
        assert_eq!(sizes.totals["."], 30);
        assert_eq!(sizes.total_files["."], 1);

        let meta = read_snapshot(&conn, Some(1)).unwrap();
        assert_eq!(meta.total_allocated_bytes, 0);
        assert_eq!(meta.scan_options, None);
    }

    #[test]
    fn migrates_version_4_and_adds_the_sid_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
                 id              INTEGER PRIMARY KEY,
                 root            TEXT NOT NULL,
                 scanned_at      INTEGER NOT NULL,
                 host            TEXT,
                 tool_version    TEXT NOT NULL,
                 duration_ms     INTEGER NOT NULL,
                 entry_count     INTEGER NOT NULL,
                 total_bytes     INTEGER NOT NULL,
                 total_allocated INTEGER NOT NULL DEFAULT 0,
                 error_count     INTEGER NOT NULL,
                 scan_options    TEXT
             );
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 allocated   INTEGER NOT NULL DEFAULT 0,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             PRAGMA user_version = 4;",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert!(has_entry_column(&conn, "sid").unwrap());
    }

    #[test]
    fn migrates_version_5_and_adds_ntfs_columns() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
                 id              INTEGER PRIMARY KEY,
                 root            TEXT NOT NULL,
                 scanned_at      INTEGER NOT NULL,
                 host            TEXT,
                 tool_version    TEXT NOT NULL,
                 duration_ms     INTEGER NOT NULL,
                 entry_count     INTEGER NOT NULL,
                 total_bytes     INTEGER NOT NULL,
                 total_allocated INTEGER NOT NULL DEFAULT 0,
                 error_count     INTEGER NOT NULL,
                 scan_options    TEXT
             );
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 allocated   INTEGER NOT NULL DEFAULT 0,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER,
                 sid         TEXT
             );
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, total_allocated, error_count)
             VALUES (1, '/data', 1, NULL, 'test', 0, 1, 10, 10, 0);
             INSERT INTO entry (snapshot_id, path, kind, size, allocated, sid)
                  VALUES (1, 'old.bin', 0, 10, 10, 'S-1-5-21-1');
             PRAGMA user_version = 5;",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert!(has_entry_column(&conn, "file_id").unwrap());
        let meta = read_snapshot(&conn, Some(1)).unwrap();
        assert_eq!(meta.ntfs_state, None);
        let file_id: Option<String> = conn
            .query_row("SELECT file_id FROM entry WHERE path = 'old.bin'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(file_id, None);
    }

    #[test]
    fn reads_version_2_snapshots_without_rescanning() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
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
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, error_count)
             VALUES (1, '/data', 10, 'host', '0.1.0', 5, 1, 10, 0);
             PRAGMA user_version = 2;",
        )
        .unwrap();

        let meta = read_snapshot(&conn, None).unwrap();
        assert_eq!(meta.root, "/data");
        assert_eq!(meta.entry_count, 1);
    }
}
