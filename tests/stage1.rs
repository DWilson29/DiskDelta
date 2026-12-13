//! End-to-end Stage 1 tests: scan two snapshots, then diff them.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::scanner::{self, ScanOptions};
use diskdelta::{diff, store, KIND_SYMLINK};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-it-{label}-{}-{nanos}",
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

#[test]
fn scan_and_diff_roundtrip_with_database_inside_tree() {
    let temp = TempDir::new("roundtrip");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("b")).unwrap();
    fs::write(root.join("a/one.bin"), vec![0u8; 1_000]).unwrap();
    fs::write(root.join("b/two.bin"), vec![0u8; 2_000]).unwrap();

    // Keep the database inside the scanned tree: the scanner must skip its own
    // files (and WAL/SHM) instead of counting them.
    let db = root.join("snap.db");
    let options = ScanOptions::new(root.clone(), db.clone());
    let first = scanner::scan(&options).unwrap();
    assert_eq!(first.errors, 0);

    let old_connection = store::open_read(&db).unwrap();
    let old_meta = store::read_snapshot(&old_connection, None).unwrap();
    let old_sizes = store::load_dir_sizes(&old_connection, old_meta.id).unwrap();
    assert!(!old_sizes.totals.contains_key("snap.db"));
    assert!(!old_sizes.totals.contains_key("snap.db-wal"));
    drop(old_connection);

    fs::write(root.join("a/three.bin"), vec![0u8; 4_096]).unwrap();
    fs::remove_file(root.join("b/two.bin")).unwrap();

    let second = scanner::scan(&options).unwrap();
    assert_eq!(second.errors, 0);

    let new_connection = store::open_read(&db).unwrap();
    let new_meta = store::read_snapshot(&new_connection, None).unwrap();
    let new_sizes = store::load_dir_sizes(&new_connection, new_meta.id).unwrap();

    let changes = diff::compute_changes(&old_sizes, &new_sizes);
    let by_path: std::collections::HashMap<&str, &diff::DirChange> = changes
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect();

    assert!(
        by_path["a"].delta >= 4_096,
        "a should have grown by at least the new file: {:?}",
        by_path["a"]
    );
    assert!(
        by_path["a"].own_delta >= 4_096,
        "own growth is what ranks the diff: {:?}",
        by_path["a"]
    );
    assert!(
        by_path["b"].delta < 0,
        "removing the file should shrink b: {:?}",
        by_path["b"]
    );

    let tree = diff::render_tree(&changes, 5);
    assert!(tree.contains("a"), "{tree}");
    assert!(tree.contains("b"), "{tree}");
}

#[test]
fn diff_matches_relative_paths_across_different_roots() {
    let temp = TempDir::new("roots");

    let left = temp.path().join("left");
    fs::create_dir_all(left.join("data")).unwrap();
    fs::write(left.join("data/one.bin"), vec![0u8; 1_000]).unwrap();

    let right = temp.path().join("right");
    fs::create_dir_all(right.join("data")).unwrap();
    fs::write(right.join("data/one.bin"), vec![0u8; 1_000]).unwrap();
    fs::write(right.join("data/two.bin"), vec![0u8; 3_000]).unwrap();

    let left_db = temp.path().join("left.db");
    let right_db = temp.path().join("right.db");
    scanner::scan(&ScanOptions::new(left, left_db.clone())).unwrap();
    scanner::scan(&ScanOptions::new(right, right_db.clone())).unwrap();

    let left_connection = store::open_read(&left_db).unwrap();
    let left_meta = store::read_snapshot(&left_connection, None).unwrap();
    let left_sizes = store::load_dir_sizes(&left_connection, left_meta.id).unwrap();

    let right_connection = store::open_read(&right_db).unwrap();
    let right_meta = store::read_snapshot(&right_connection, None).unwrap();
    let right_sizes = store::load_dir_sizes(&right_connection, right_meta.id).unwrap();

    let changes = diff::compute_changes(&left_sizes, &right_sizes);
    let by_path: std::collections::HashMap<&str, &diff::DirChange> = changes
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect();

    // The roots differ, but snapshot-relative paths still line up.
    assert!(
        by_path["data"].delta >= 3_000,
        "{:?}",
        by_path["data"]
    );
}

#[cfg(unix)]
#[test]
fn scan_records_times_and_ownership() {
    use std::os::unix::fs::MetadataExt;

    let temp = TempDir::new("metadata");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    let file = root.join("file.bin");
    fs::write(&file, b"hello").unwrap();
    let metadata = fs::metadata(&file).unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&ScanOptions::new(root, db.clone())).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let (uid, gid, mtime, atime): (
        Option<u32>,
        Option<u32>,
        Option<i64>,
        Option<i64>,
    ) = connection
        .query_row(
            "SELECT uid, gid, mtime, atime FROM entry
              WHERE snapshot_id = ?1 AND path = 'file.bin'",
            [meta.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();

    assert_eq!(uid, Some(metadata.uid()));
    assert_eq!(gid, Some(metadata.gid()));
    assert!(mtime.unwrap() > 0);
    assert!(atime.unwrap() > 0);
}

#[cfg(windows)]
#[test]
fn scan_records_the_windows_owner_sid() {
    let temp = TempDir::new("windows-sid");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("file.bin"), b"hello").unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&ScanOptions::new(root, db.clone())).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let (uid, gid, sid): (Option<u32>, Option<u32>, Option<String>) = connection
        .query_row(
            "SELECT uid, gid, sid FROM entry
              WHERE snapshot_id = ?1 AND path = 'file.bin'",
            [meta.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();

    assert_eq!(uid, None);
    assert_eq!(gid, None);
    let sid = sid.expect("Windows scans must record the owner SID");
    assert!(sid.starts_with("S-1-"), "unexpected SID: {sid}");

    let mut owners = diskdelta::owners::OwnerCache::new();
    let owner = owners.resolve_sid(&sid).clone();
    assert_eq!(owner.sid.as_deref(), Some(sid.as_str()));
}

#[cfg(unix)]
#[test]
fn symlinks_are_recorded_without_following() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("symlink");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/inside.bin"), vec![0u8; 32]).unwrap();
    symlink("target", root.join("link")).unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&ScanOptions::new(root.clone(), db.clone())).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();

    let kind: i64 = connection
        .query_row(
            "SELECT kind FROM entry WHERE snapshot_id = ?1 AND path = 'link'",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kind, KIND_SYMLINK);

    let followed: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE snapshot_id = ?1 AND path LIKE 'link/%'",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(followed, 0);
}

#[test]
fn cli_scan_and_diff_smoke() {
    let binary = env!("CARGO_BIN_EXE_diskdelta");
    let temp = TempDir::new("cli");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/one.bin"), vec![0u8; 100]).unwrap();
    let db = temp.path().join("snap.db");

    let output = Command::new(binary)
        .arg("scan")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    fs::write(root.join("data/two.bin"), vec![0u8; 2_048]).unwrap();

    let output = Command::new(binary)
        .arg("scan")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = Command::new(binary)
        .arg("diff")
        .arg(&db)
        .arg(&db)
        .arg("--old-id")
        .arg("1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("total:"), "{stdout}");
    assert!(stdout.contains("data"), "{stdout}");

    let output = Command::new(binary)
        .arg("diff")
        .arg(&db)
        .arg(&db)
        .arg("--old-id")
        .arg("1")
        .arg("--flat")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("path,old_bytes,new_bytes,delta_bytes"),
        "{stdout}"
    );
    assert!(stdout.contains("data"), "{stdout}");
}
