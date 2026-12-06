//! SQLite snapshot store.
//!
//! A snapshot database can hold many snapshots. Each row in `entry` stores a
//! path relative to the snapshot root ("." for the root itself), normalized to
//! `/` separators, so two snapshots of the same tree can be compared even when
//! the tree was mounted or passed under a different absolute path.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};

use crate::{parent_dir, Result, KIND_DIR};

/// Bump this when the on-disk schema changes in a way old snapshots cannot read.
pub const SCHEMA_VERSION: i64 = 3;

pub const ENTRY_COLUMNS: &str =
    "snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid";

pub struct NewSnapshot<'a> {
    pub root: &'a str,
    pub scanned_at: i64,
    pub host: Option<&'a str>,
    pub tool_version: &'a str,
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
    pub error_count: u64,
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
    Ok(())
}

pub fn ensure_schema(conn: &Connection) -> Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != 0 && version != SCHEMA_VERSION {
        // Version 2 snapshots predate the `allocated` column. Add it in place
        // so an old database can still be appended to without a full rescan.
        if version == 2 {
            conn.execute_batch(
                "ALTER TABLE entry
                     ADD COLUMN allocated INTEGER NOT NULL DEFAULT 0;
                 PRAGMA user_version = 3;",
            )?;
        } else {
            return Err(format!(
                "{} has snapshot format version {version}, but this build expects {SCHEMA_VERSION}; \
                 re-scan the tree with this build",
                database_path(conn)
            )
            .into());
        }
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
             allocated   INTEGER NOT NULL DEFAULT 0,
             mtime       INTEGER,
             atime       INTEGER,
             uid         INTEGER,
             gid         INTEGER
         );
         CREATE INDEX IF NOT EXISTS entry_snapshot_path
             ON entry(snapshot_id, path);",
    )?;

    if version == 0 {
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(())
}

fn database_path(conn: &Connection) -> String {
    conn.path()
        .map(|path| path.to_string())
        .unwrap_or_else(|| "<database>".to_string())
}

pub fn insert_snapshot(tx: &Transaction<'_>, meta: &NewSnapshot<'_>) -> Result<i64> {
    tx.execute(
        "INSERT INTO snapshot
             (root, scanned_at, host, tool_version, duration_ms, entry_count, total_bytes, error_count)
         VALUES (?1, ?2, ?3, ?4, 0, 0, 0, 0)",
        params![
            meta.root,
            meta.scanned_at,
            meta.host,
            meta.tool_version,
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
    error_count: u64,
) -> Result<()> {
    tx.execute(
        "UPDATE snapshot
            SET duration_ms = ?1, entry_count = ?2, total_bytes = ?3, error_count = ?4
          WHERE id = ?5",
        params![
            duration_ms,
            entry_count as i64,
            total_bytes as i64,
            error_count as i64,
            snapshot_id,
        ],
    )?;
    Ok(())
}

/// Read one snapshot by id, or the newest snapshot when `id` is `None`.
pub fn read_snapshot(conn: &Connection, id: Option<i64>) -> Result<SnapshotMeta> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    // Version 2 has the same `snapshot` and size/kind/path columns used by the
    // diff engine; only `entry.allocated` was added in version 3. Keep old
    // snapshots readable so a database does not have to be rescanned just to
    // compare it.
    if version != SCHEMA_VERSION && version != 2 {
        return Err(format!(
            "{} has snapshot format version {version}, but this build expects {SCHEMA_VERSION}; \
             re-scan the tree with this build",
            database_path(conn)
        )
        .into());
    }

    let sql = match id {
        Some(_) => {
            "SELECT id, root, scanned_at, host, tool_version, duration_ms,
                    entry_count, total_bytes, error_count
               FROM snapshot WHERE id = ?1"
        }
        None => {
            "SELECT id, root, scanned_at, host, tool_version, duration_ms,
                    entry_count, total_bytes, error_count
               FROM snapshot ORDER BY id DESC LIMIT 1"
        }
    };

    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SnapshotMeta> {
        Ok(SnapshotMeta {
            id: row.get(0)?,
            root: row.get(1)?,
            scanned_at: row.get(2)?,
            host: row.get(3)?,
            tool_version: row.get(4)?,
            duration_ms: row.get(5)?,
            entry_count: row.get::<_, i64>(6)?.max(0) as u64,
            total_bytes: row.get::<_, i64>(7)?.max(0) as u64,
            error_count: row.get::<_, i64>(8)?.max(0) as u64,
        })
    };

    let meta = match id {
        Some(id) => conn
            .query_row(sql, [id], map_row)
            .optional()?
            .ok_or_else(|| format!("snapshot #{id} not found in {}", database_path(conn)))?,
        None => conn.query_row(sql, [], map_row).optional()?.ok_or_else(|| {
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
}

/// Aggregate apparent bytes for every directory in a snapshot.
///
/// Both maps contain every directory (including empty ones and all ancestors)
/// keyed by snapshot-relative path, with `"."` as the root. `own` is the size of
/// entries directly in the directory; `totals` includes all descendants.
pub fn load_dir_sizes(conn: &Connection, snapshot_id: i64) -> Result<DirectorySizes> {
    let mut dirs: HashSet<String> = HashSet::new();
    let mut own: HashMap<String, u64> = HashMap::new();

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
        *own.entry(parent).or_insert(0) += size;
    }

    // Make sure every directory has all of its ancestors. Doing this once per
    // unique directory rather than once per entry keeps diffs fast on trees with
    // tens of millions of files.
    let known_dirs: Vec<String> = dirs.iter().cloned().collect();
    for dir in known_dirs {
        own.entry(dir.clone()).or_insert(0);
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
        }
    }
    dirs.insert(".".to_string());
    own.entry(".".to_string()).or_insert(0);

    // Roll child totals into their parents, deepest first.
    let mut ordered: Vec<String> = dirs.into_iter().collect();
    ordered.sort_by_key(|path| std::cmp::Reverse(crate::path_depth(path)));

    let mut totals = own.clone();
    for dir in ordered {
        if dir == "." {
            continue;
        }
        let value = *totals.get(&dir).unwrap_or(&0);
        if value != 0 {
            let parent = parent_dir(&dir).to_string();
            *totals.entry(parent).or_insert(0) += value;
        }
    }

    Ok(DirectorySizes { totals, own })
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

    #[test]
    fn directory_totals_include_children_and_empty_dirs() {
        let conn = make_db();
        let tx = conn.unchecked_transaction().unwrap();
        let id = insert_snapshot(
            &tx,
            &NewSnapshot {
                root: "/data",
                scanned_at: 1,
                host: Some("test"),
                tool_version: "test",
            },
        )
        .unwrap();
        tx.commit().unwrap();

        insert_entry(&conn, id, ".", KIND_DIR, 64);
        insert_entry(&conn, id, "a", KIND_DIR, 64);
        insert_entry(&conn, id, "a/one.bin", crate::KIND_FILE, 100);
        insert_entry(&conn, id, "a/b", KIND_DIR, 64);
        insert_entry(&conn, id, "a/b/two.bin", crate::KIND_FILE, 200);
        insert_entry(&conn, id, "empty", KIND_DIR, 64);
        insert_entry(&conn, id, "root.bin", crate::KIND_FILE, 50);

        let sizes = load_dir_sizes(&conn, id).unwrap();
        // `a` contains one.bin (100), b's metadata (64), and b's contents (200).
        assert_eq!(sizes.totals["a"], 364);
        assert_eq!(sizes.totals["a/b"], 200);
        assert_eq!(sizes.totals["empty"], 0);
        // Root includes every entry, including directory metadata sizes.
        assert_eq!(sizes.totals["."], 64 + 64 + 100 + 64 + 200 + 64 + 50);
        // `own` counts only entries directly inside each directory.
        assert_eq!(sizes.own["."], 64 + 64 + 64 + 50);
        assert_eq!(sizes.own["a"], 100 + 64);
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        let err = ensure_schema(&conn).unwrap_err().to_string();
        assert!(err.contains("format version 99"));
    }

    #[test]
    fn migrates_version_2_with_an_allocated_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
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
