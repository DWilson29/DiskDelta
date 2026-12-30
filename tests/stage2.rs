//! End-to-end Stage 2 scanner-hardening tests.
//!
//! Each test builds a tiny hand-written fixture with a known answer, so the
//! assertions cover the edge cases that silently make disk totals wrong:
//! hidden files, excludes, hardlinks, sparse files, symlink cycles, and
//! unreadable directories.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::scanner::{self, ScanOptions};
use diskdelta::store;
#[cfg(unix)]
use diskdelta::KIND_SYMLINK;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage2-{label}-{}-{nanos}",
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

fn scan_options(root: &Path, db: &Path) -> ScanOptions {
    ScanOptions::new(root.to_path_buf(), db.to_path_buf())
}

fn path_exists(db: &Path, path: &str) -> bool {
    let connection = store::open_read(db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE snapshot_id = ?1 AND path = ?2",
            rusqlite::params![meta.id, path],
            |row| row.get(0),
        )
        .unwrap();
    count > 0
}

#[test]
fn hidden_files_are_scanned() {
    let temp = TempDir::new("hidden");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join(".hiddendir")).unwrap();
    fs::write(root.join(".hidden"), b"secret").unwrap();
    fs::write(root.join(".hiddendir/inside"), b"nested").unwrap();
    fs::write(root.join("visible"), b"public").unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&scan_options(&root, &db)).unwrap();

    assert!(path_exists(&db, ".hidden"));
    assert!(path_exists(&db, ".hiddendir/inside"));
    assert!(path_exists(&db, "visible"));
}

#[test]
fn excludes_prune_globs_and_directory_subtrees() {
    let temp = TempDir::new("excludes");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("a")).unwrap();
    fs::create_dir_all(root.join("node_modules")).unwrap();
    fs::create_dir_all(root.join("data/cache")).unwrap();
    fs::write(root.join("keep.txt"), b"keep").unwrap();
    fs::write(root.join("ignore.tmp"), b"ignore").unwrap();
    fs::write(root.join("a/ignore.tmp"), b"ignore").unwrap();
    fs::write(root.join("node_modules/x.js"), b"x").unwrap();
    fs::write(root.join("data/keep.bin"), b"keep").unwrap();
    fs::write(root.join("data/cache/old.bin"), b"old").unwrap();

    let db = temp.path().join("snap.db");
    let mut options = scan_options(&root, &db);
    options.excludes = vec![
        "*.tmp".to_string(),
        "node_modules".to_string(),
        "data/cache/**".to_string(),
    ];
    scanner::scan(&options).unwrap();

    assert!(path_exists(&db, "keep.txt"));
    assert!(path_exists(&db, "data/keep.bin"));
    assert!(path_exists(&db, "data/cache"));
    assert!(path_exists(&db, "a"));

    assert!(!path_exists(&db, "ignore.tmp"));
    assert!(!path_exists(&db, "a/ignore.tmp"));
    assert!(!path_exists(&db, "node_modules"));
    assert!(!path_exists(&db, "node_modules/x.js"));
    assert!(!path_exists(&db, "data/cache/old.bin"));
}

#[cfg(unix)]
#[test]
fn hardlinks_are_counted_once_per_device() {
    let temp = TempDir::new("hardlinks");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("sub")).unwrap();
    let first = root.join("one.bin");
    fs::write(&first, vec![7u8; 4_096]).unwrap();
    fs::hard_link(&first, root.join("sub/two.bin")).unwrap();

    let db = temp.path().join("snap.db");
    let stats = scanner::scan(&scan_options(&root, &db)).unwrap();
    assert_eq!(stats.hardlinks, 1, "one link should be collapsed");

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let mut statement = connection
        .prepare("SELECT path, size FROM entry WHERE snapshot_id = ?1 AND kind = 0")
        .unwrap();
    let rows: Vec<(String, i64)> = statement
        .query_map([meta.id], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();

    let total: i64 = rows.iter().map(|(_, size)| *size).sum();
    assert_eq!(total, 4_096, "the inode's bytes must be counted once: {rows:?}");
    let zero_links = rows.iter().filter(|(_, size)| *size == 0).count();
    assert_eq!(zero_links, 1, "the duplicate link should record zero bytes: {rows:?}");
}

#[cfg(unix)]
#[test]
fn sparse_files_record_apparent_and_allocated_sizes() {
    use std::os::unix::fs::MetadataExt;

    let temp = TempDir::new("sparse");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    let file = fs::File::create(root.join("sparse.bin")).unwrap();
    file.set_len(8 * 1024 * 1024).unwrap();
    drop(file);

    let metadata = fs::metadata(root.join("sparse.bin")).unwrap();
    let expected_allocated = metadata.blocks().saturating_mul(512);

    let db = temp.path().join("snap.db");
    scanner::scan(&scan_options(&root, &db)).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let (size, allocated): (i64, i64) = connection
        .query_row(
            "SELECT size, allocated FROM entry
              WHERE snapshot_id = ?1 AND path = 'sparse.bin'",
            [meta.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();

    assert_eq!(size, 8 * 1024 * 1024);
    assert_eq!(allocated, expected_allocated as i64);
}

#[cfg(unix)]
#[test]
fn symlink_cycles_are_recorded_but_not_followed() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("cycles");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("dir")).unwrap();
    fs::write(root.join("dir/file.bin"), vec![0u8; 32]).unwrap();
    // A link to the parent and a self-link are the classic traversal loops.
    symlink("..", root.join("dir/up")).unwrap();
    symlink(".", root.join("dir/self")).unwrap();
    symlink(".", root.join("root-loop")).unwrap();

    let db = temp.path().join("snap.db");
    let stats = scanner::scan(&scan_options(&root, &db)).unwrap();
    assert_eq!(stats.errors, 0);

    assert!(path_exists(&db, "dir/up"));
    assert!(path_exists(&db, "dir/self"));
    assert!(path_exists(&db, "root-loop"));
    assert!(!path_exists(&db, "dir/up/dir/file.bin"));
    assert!(!path_exists(&db, "dir/self/file.bin"));
    assert!(!path_exists(&db, "root-loop/dir/file.bin"));

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let kind: i64 = connection
        .query_row(
            "SELECT kind FROM entry WHERE snapshot_id = ?1 AND path = 'dir/up'",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kind, KIND_SYMLINK);
}

#[test]
fn small_batches_stream_without_losing_entries() {
    let temp = TempDir::new("batches");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();

    let mut expected = 1; // the root entry
    for dir in 0..20 {
        let path = root.join(format!("d{dir:02}"));
        fs::create_dir_all(&path).unwrap();
        expected += 1; // the directory itself
        for file in 0..25 {
            fs::write(path.join(format!("f{file:02}.bin")), b"x").unwrap();
            expected += 1;
        }
    }

    let db = temp.path().join("snap.db");
    let mut options = scan_options(&root, &db);
    // Deliberately tiny batches exercise the bounded writer queue many times.
    options.batch_size = 7;
    let stats = scanner::scan(&options).unwrap();

    assert_eq!(stats.entries, expected);
    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(meta.entry_count, expected);
}

#[cfg(unix)]
#[test]
fn permission_denied_is_counted_not_fatal() {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses permission bits, so the fixture cannot exercise this case.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let temp = TempDir::new("permissions");
    let root = temp.path().join("tree");
    let locked = root.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(root.join("ok.bin"), b"ok").unwrap();
    fs::write(locked.join("inside.bin"), b"inside").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    let db = temp.path().join("snap.db");
    let result = scanner::scan(&scan_options(&root, &db));

    // Restore before asserting so the TempDir cleanup always works.
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

    let stats = result.expect("permission errors must not abort the scan");
    assert!(stats.errors >= 1, "the unreadable directory must be counted");
    assert!(path_exists(&db, "ok.bin"));
    assert!(path_exists(&db, "locked"));
}

#[cfg(unix)]
#[test]
fn non_utf8_names_get_distinct_lossless_paths() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new("non-utf8");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    if let Err(err) = fs::write(root.join(OsStr::from_bytes(b"bad-\xff")), b"a") {
        // Some filesystems (for example APFS) reject non-UTF-8 names.
        eprintln!("skipping non-UTF-8 path test: {err}");
        return;
    }
    fs::write(root.join(OsStr::from_bytes(b"bad-\xfe")), b"b").unwrap();
    fs::write(root.join(OsStr::from_bytes(b"bad-%FF")), b"c").unwrap();

    let db = temp.path().join("snap.db");
    scanner::scan(&scan_options(&root, &db)).unwrap();

    assert!(path_exists(&db, "bad-%FF"));
    assert!(path_exists(&db, "bad-%FE"));
    assert!(path_exists(&db, "bad-%25FF"));

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE snapshot_id = ?1 AND kind = 0",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 3, "all three distinct files must be stored");
}
