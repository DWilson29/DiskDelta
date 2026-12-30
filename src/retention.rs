//! Snapshot retention for Stage 4.
//!
//! A database with many snapshots eventually costs more disk than the tree it
//! describes. Retention removes whole snapshots (entries and rollups cascade)
//! using three independent rules:
//!
//! 1. `older_than_seconds` removes snapshots scanned before a cutoff.
//! 2. `keep` keeps only the newest N snapshots.
//! 3. `thin` keeps one snapshot per day for the last 30 days and one per
//!    7-day bucket before that.
//!
//! Rules combine as a union, and the newest snapshot is never removed so
//! `diff`, `baseline`, and `stale` always have something to read. Thinning
//! keeps the newest snapshot in each bucket. Deleting rows frees pages for
//! later scans to reuse; it does not shrink the database file.

use std::collections::HashSet;

use rusqlite::Connection;

use crate::store::SCHEMA_VERSION;
use crate::Result;

pub const THIN_DAILY_SECONDS: i64 = 30 * 86_400;
const DAY_SECONDS: i64 = 86_400;
const WEEK_SECONDS: i64 = 604_800;

#[derive(Debug, Clone, Default)]
pub struct RetentionOptions {
    /// Remove snapshots scanned more than this many seconds before `now`.
    pub older_than_seconds: Option<i64>,
    /// Keep only the newest N snapshots. Must be at least one.
    pub keep: Option<usize>,
    /// Keep one snapshot per day for the last 30 days and one per week older.
    pub thin: bool,
}

impl RetentionOptions {
    pub fn is_configured(&self) -> bool {
        self.older_than_seconds.is_some() || self.keep.is_some() || self.thin
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPoint {
    pub id: i64,
    pub scanned_at: i64,
}

#[derive(Debug, Clone)]
pub struct RetentionPlan {
    /// Every snapshot in the database, oldest first.
    pub snapshots: Vec<SnapshotPoint>,
    /// Snapshots to remove, oldest first.
    pub remove: Vec<SnapshotPoint>,
}

impl RetentionPlan {
    pub fn kept(&self) -> usize {
        self.snapshots.len() - self.remove.len()
    }
}

/// Decide which snapshots to remove. `now` is passed in so the plan is
/// reproducible in tests.
pub fn plan(conn: &Connection, options: &RetentionOptions, now: i64) -> Result<RetentionPlan> {
    if !options.is_configured() {
        return Err("retention requires --older-than, --keep, or --thin".into());
    }
    if let Some(keep) = options.keep {
        if keep == 0 {
            return Err("retention --keep must be at least 1".into());
        }
    }
    if let Some(age) = options.older_than_seconds {
        if age <= 0 {
            return Err("retention age must be greater than zero".into());
        }
    }

    let snapshots = load_snapshots(conn)?;
    let newest_id = snapshots.last().map(|point| point.id);
    let mut remove_ids: HashSet<i64> = HashSet::new();

    if let Some(age) = options.older_than_seconds {
        let cutoff = now.saturating_sub(age);
        for point in &snapshots {
            if Some(point.id) != newest_id && point.scanned_at < cutoff {
                remove_ids.insert(point.id);
            }
        }
    }

    if let Some(keep) = options.keep {
        let drop_count = snapshots.len().saturating_sub(keep);
        for point in &snapshots[..drop_count] {
            remove_ids.insert(point.id);
        }
    }

    if options.thin {
        // Walk newest first so each bucket keeps its most recent snapshot.
        let mut seen: HashSet<(u8, i64)> = HashSet::new();
        for point in snapshots.iter().rev() {
            if remove_ids.contains(&point.id) {
                continue;
            }
            let age = now.saturating_sub(point.scanned_at);
            let bucket = if age <= THIN_DAILY_SECONDS {
                (0, point.scanned_at.div_euclid(DAY_SECONDS))
            } else {
                (1, point.scanned_at.div_euclid(WEEK_SECONDS))
            };
            if !seen.insert(bucket) {
                remove_ids.insert(point.id);
            }
        }
    }

    let remove = snapshots
        .iter()
        .filter(|point| remove_ids.contains(&point.id))
        .copied()
        .collect();
    Ok(RetentionPlan { snapshots, remove })
}

/// Delete the planned snapshots in one transaction.
///
/// Legacy databases have an `entry` table without `ON DELETE CASCADE`, so the
/// child rows are also deleted explicitly rather than relying on foreign keys.
pub fn apply(conn: &mut Connection, remove: &[SnapshotPoint]) -> Result<usize> {
    // Cascade deletes depend on this pragma, and a caller that opened the
    // database for writing may not have enabled it.
    conn.pragma_update(None, "foreign_keys", true)?;
    let has_rollups = table_exists(conn, "directory_rollup")?;
    let tx = conn.transaction()?;
    let mut deleted = 0;
    for point in remove {
        tx.execute("DELETE FROM entry WHERE snapshot_id = ?1", [point.id])?;
        if has_rollups {
            tx.execute(
                "DELETE FROM directory_rollup WHERE snapshot_id = ?1",
                [point.id],
            )?;
        }
        deleted += tx.execute("DELETE FROM snapshot WHERE id = ?1", [point.id])?;
    }
    tx.commit()?;
    Ok(deleted)
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn load_snapshots(conn: &Connection) -> Result<Vec<SnapshotPoint>> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != 0 && !(2..=SCHEMA_VERSION).contains(&version) {
        return Err(format!(
            "snapshot format version {version} is not supported by this build ({SCHEMA_VERSION})"
        )
        .into());
    }

    // Order by append id rather than scanned_at: a clock adjustment must not
    // make the newest snapshot (the one read by default) look oldest.
    let mut statement = conn.prepare("SELECT id, scanned_at FROM snapshot ORDER BY id")?;
    let mut rows = statement.query([])?;
    let mut snapshots = Vec::new();
    while let Some(row) = rows.next()? {
        snapshots.push(SnapshotPoint {
            id: row.get(0)?,
            scanned_at: row.get(1)?,
        });
    }
    Ok(snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{configure_write, ensure_schema};
    use crate::KIND_FILE;

    fn make_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        configure_write(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        conn
    }

    fn insert(conn: &Connection, id: i64, scanned_at: i64) {
        conn.execute(
            "INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms, entry_count,
                  total_bytes, error_count)
             VALUES (?1, '/data', ?2, NULL, 'test', 0, 0, 0, 0)",
            rusqlite::params![id, scanned_at],
        )
        .unwrap();
    }

    fn ids(points: &[SnapshotPoint]) -> Vec<i64> {
        points.iter().map(|point| point.id).collect()
    }

    #[test]
    fn keep_retains_the_newest_snapshots() {
        let conn = make_db();
        for id in 1..=5 {
            insert(&conn, id, 1_000 + id);
        }
        let options = RetentionOptions {
            keep: Some(2),
            ..RetentionOptions::default()
        };
        let plan = plan(&conn, &options, 2_000).unwrap();
        assert_eq!(ids(&plan.remove), vec![1, 2, 3]);
        assert_eq!(plan.kept(), 2);
    }

    #[test]
    fn age_removes_old_snapshots_but_never_the_newest() {
        let conn = make_db();
        insert(&conn, 1, 1_000);
        insert(&conn, 2, 2_000);
        insert(&conn, 3, 3_000);
        let options = RetentionOptions {
            older_than_seconds: Some(10_000),
            ..RetentionOptions::default()
        };
        let plan = plan(&conn, &options, 20_000).unwrap();
        assert_eq!(ids(&plan.remove), vec![1, 2]);

        // Even when every snapshot is expired, the newest stays.
        let expired = super::plan(&conn, &options, 99_000).unwrap();
        assert_eq!(ids(&expired.remove), vec![1, 2]);
    }

    #[test]
    fn thin_keeps_one_per_day_then_one_per_week() {
        let conn = make_db();
        let now = 100 * DAY_SECONDS;
        // Three snapshots on each of the last two days (in append order):
        // the newest snapshot in each day survives.
        for (index, offset) in [97_200, 93_600, 90_000, 10_800, 7_200, 3_600]
            .into_iter()
            .enumerate()
        {
            insert(&conn, index as i64 + 1, now - offset);
        }
        // Three snapshots in the same 7-day bucket, well over 30 days old.
        for (index, offset) in [42 * DAY_SECONDS, 41 * DAY_SECONDS, 40 * DAY_SECONDS]
            .into_iter()
            .enumerate()
        {
            insert(&conn, index as i64 + 7, now - offset);
        }
        let options = RetentionOptions {
            thin: true,
            ..RetentionOptions::default()
        };
        let plan = plan(&conn, &options, now).unwrap();
        assert_eq!(ids(&plan.remove), vec![1, 2, 4, 5, 7, 8]);
        assert_eq!(plan.kept(), 3);
    }

    #[test]
    fn newest_by_id_is_kept_even_when_the_clock_moved_backward() {
        let conn = make_db();
        insert(&conn, 1, 50_000);
        insert(&conn, 2, 10_000);
        let options = RetentionOptions {
            older_than_seconds: Some(1_000),
            ..RetentionOptions::default()
        };
        let plan = plan(&conn, &options, 60_000).unwrap();
        assert_eq!(ids(&plan.remove), vec![1]);
        assert_eq!(plan.kept(), 1);
    }

    #[test]
    fn apply_deletes_entries_with_the_snapshot() {
        let mut conn = make_db();
        insert(&conn, 1, 1_000);
        insert(&conn, 2, 2_000);
        conn.execute(
            "INSERT INTO entry (snapshot_id, path, kind, size)
             VALUES (1, 'old.bin', ?1, 10), (2, 'new.bin', ?1, 20)",
            [KIND_FILE],
        )
        .unwrap();

        let removed = apply(
            &mut conn,
            &[SnapshotPoint {
                id: 1,
                scanned_at: 1_000,
            }],
        )
        .unwrap();
        assert_eq!(removed, 1);
        let entries: i64 = conn
            .query_row("SELECT COUNT(*) FROM entry", [], |row| row.get(0))
            .unwrap();
        assert_eq!(entries, 1);
        let remaining: i64 = conn
            .query_row("SELECT id FROM snapshot", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, 2);
    }

    #[test]
    fn apply_deletes_entries_from_legacy_tables_without_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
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
             VALUES (1, '/data', 1000, NULL, 'test', 0, 1, 10, 0),
                    (2, '/data', 2000, NULL, 'test', 0, 1, 20, 0);
             INSERT INTO entry (snapshot_id, path, kind, size)
             VALUES (1, 'old.bin', 0, 10), (2, 'new.bin', 0, 20);",
        )
        .unwrap();

        let removed = apply(
            &mut conn,
            &[SnapshotPoint {
                id: 1,
                scanned_at: 1000,
            }],
        )
        .unwrap();
        assert_eq!(removed, 1);
        let old_entries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry WHERE snapshot_id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old_entries, 0);
        let remaining: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry WHERE snapshot_id = 2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 1);
    }

    #[test]
    fn requires_at_least_one_rule() {
        let conn = make_db();
        let err = plan(&conn, &RetentionOptions::default(), 1_000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("requires --older-than, --keep, or --thin"));
    }
}
