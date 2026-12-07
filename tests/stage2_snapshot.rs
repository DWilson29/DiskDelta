//! Stage 2 snapshot-format and diff-engine tests.
//!
//! These cover the parts that sit above scanner hardening: persisted
//! per-directory rollups, richer snapshot metadata, the format-version
//! migration path, and move-aware diffs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::scanner::{self, ScanOptions};
use diskdelta::{diff, store, KIND_DIR};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage2-snapshot-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entry_size(conn: &rusqlite::Connection, snapshot_id: i64, path: &str) -> i64 {
    conn.query_row(
        "SELECT size FROM entry WHERE snapshot_id = ?1 AND path = ?2",
        rusqlite::params![snapshot_id, path],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn snapshots_store_rollups_and_scan_metadata() {
    let temp = TempDir::new("rollups");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("a/b/one.bin"), vec![0u8; 100]).unwrap();
    fs::write(root.join("a/two.bin"), vec![0u8; 200]).unwrap();
    fs::write(root.join("root.bin"), vec![0u8; 50]).unwrap();
    fs::write(root.join("ignored.skip"), b"skip").unwrap();

    let db = temp.path().join("snap.db");
    let mut options = ScanOptions::new(root, db.clone());
    options.threads = Some(2);
    options.batch_size = 3;
    options.excludes = vec!["*.skip".to_string()];
    options.cross_mounts = true;

    let stats = scanner::scan(&options).unwrap();

    let connection = store::open_read(&db).unwrap();
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, store::SCHEMA_VERSION);

    let meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(meta.total_bytes, stats.total_bytes);
    assert_eq!(meta.total_allocated_bytes, stats.total_allocated_bytes);

    let scan_options = meta.scan_options.expect("scan options must be stored");
    assert!(scan_options.contains("\"threads\":2"), "{scan_options}");
    assert!(scan_options.contains("\"batch_size\":3"), "{scan_options}");
    assert!(scan_options.contains("\"cross_mounts\":true"), "{scan_options}");
    assert!(
        scan_options.contains("\"excludes\":[\"*.skip\"]"),
        "{scan_options}"
    );

    let a_b_meta = entry_size(&connection, meta.id, "a/b") as u64;
    let sizes = store::load_dir_sizes(&connection, meta.id).unwrap();

    // Totals exclude a directory's own inode metadata, which lives in its
    // parent's own total. Root totals cover every entry in the snapshot.
    assert_eq!(sizes.totals["."], stats.total_bytes);
    assert_eq!(sizes.totals["a/b"], 100);
    assert_eq!(sizes.totals["a"], 200 + 100 + a_b_meta);
    assert_eq!(sizes.totals["empty"], 0);
    assert_eq!(sizes.own["a"], 200 + a_b_meta);
    assert_eq!(sizes.own["a/b"], 100);
    assert_eq!(sizes.own["empty"], 0);

    assert_eq!(sizes.total_files["."], 3);
    assert_eq!(sizes.total_files["a"], 2);
    assert_eq!(sizes.total_files["a/b"], 1);
    assert_eq!(sizes.own_files["."], 1);
    assert_eq!(sizes.own_files["a"], 1);
    assert_eq!(sizes.own_files["empty"], 0);

    // Ranking uses file-only bytes, not directory inode metadata.
    assert_eq!(sizes.own_file_bytes["."], 50);
    assert_eq!(sizes.own_file_bytes["a"], 200);
    assert_eq!(sizes.own_file_bytes["a/b"], 100);
    assert_eq!(sizes.own_file_bytes["empty"], 0);

    let rollup_rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM directory_rollup WHERE snapshot_id = ?1",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rollup_rows, 4, "root, a, a/b, and the empty directory");

    drop(connection);

    // Prove the diff path really reads the rollups: after deleting every entry
    // row, the totals must still be available from `directory_rollup`.
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer.execute("DELETE FROM entry", []).unwrap();
    drop(writer);

    let connection = store::open_read(&db).unwrap();
    let from_rollups = store::load_dir_sizes(&connection, meta.id).unwrap();
    assert_eq!(from_rollups.totals["."], stats.total_bytes);
    assert_eq!(from_rollups.totals["a"], 200 + 100 + a_b_meta);
    assert_eq!(from_rollups.total_files["a"], 2);
}

#[test]
fn rollups_track_directory_kind_for_empty_leaves() {
    let temp = TempDir::new("empty");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("only/empty")).unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&ScanOptions::new(root, db.clone())).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let kind_rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM directory_rollup
              WHERE snapshot_id = ?1 AND path = 'only/empty'
                AND own_bytes = 0 AND total_bytes = 0
                AND own_files = 0 AND total_files = 0",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kind_rows, 1);

    let dir_rows: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry
              WHERE snapshot_id = ?1 AND kind = ?2",
            rusqlite::params![meta.id, KIND_DIR],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dir_rows, 3);
}

#[test]
fn diff_reports_moves_instead_of_unrelated_growth() {
    let temp = TempDir::new("moves");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data/project")).unwrap();
    fs::write(root.join("data/project/a.bin"), vec![0u8; 1_000]).unwrap();
    fs::write(root.join("data/project/b.bin"), vec![0u8; 2_000]).unwrap();
    fs::write(root.join("keep.bin"), vec![0u8; 10]).unwrap();

    let db = temp.path().join("snap.db");
    let options = ScanOptions::new(root.clone(), db.clone());
    scanner::scan(&options).unwrap();

    fs::create_dir_all(root.join("archive")).unwrap();
    fs::rename(root.join("data/project"), root.join("archive/project")).unwrap();

    scanner::scan(&options).unwrap();

    let connection = store::open_read(&db).unwrap();
    let old_meta = store::read_snapshot(&connection, Some(1)).unwrap();
    let new_meta = store::read_snapshot(&connection, Some(2)).unwrap();
    let old_sizes = store::load_dir_sizes(&connection, old_meta.id).unwrap();
    let new_sizes = store::load_dir_sizes(&connection, new_meta.id).unwrap();

    let changes = diff::compute_changes(&old_sizes, &new_sizes);
    let by_path: std::collections::HashMap<&str, &diff::DirChange> = changes
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect();

    assert_eq!(
        by_path["archive/project"].moved_from.as_deref(),
        Some("data/project")
    );
    assert_eq!(
        by_path["data/project"].moved_to.as_deref(),
        Some("archive/project")
    );
    let moves = diff::render_moves(&changes);
    assert!(moves.contains("data/project -> archive/project"), "{moves}");
    assert!(moves.contains("(3000 bytes, 2 files)"), "{moves}");
    let tree = diff::render_tree(&changes, 20);
    assert!(!tree.contains("project"), "a pure move is not growth: {tree}");

    drop(connection);

    let binary = env!("CARGO_BIN_EXE_diskdelta");
    let output = Command::new(binary)
        .arg("diff")
        .arg(&db)
        .arg(&db)
        .arg("--old-id")
        .arg("1")
        .arg("--new-id")
        .arg("2")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("moved directories:"), "{stdout}");
    assert!(stdout.contains("data/project -> archive/project"), "{stdout}");
    assert!(
        !stdout.contains("  project  ("),
        "the moved directory must not be ranked as a grower: {stdout}"
    );
}
