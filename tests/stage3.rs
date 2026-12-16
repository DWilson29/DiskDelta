//! End-to-end Stage 3 stale-report tests.
//!
//! Timestamps are set explicitly so the fixtures have a known answer. The
//! tests cover owner/top-level-directory grouping, the age threshold, atime
//! handling, team mapping through the owner resolver, and both terminal and
//! CSV CLI output.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::scanner::{self, ScanOptions};
use diskdelta::stale::{self, StaleOptions, TimeField};
use diskdelta::store;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage3-{label}-{}-{nanos}",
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

#[cfg(unix)]
fn set_times(path: &Path, atime: i64, mtime: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timeval {
            tv_sec: atime as libc::time_t,
            tv_usec: 0,
        },
        libc::timeval {
            tv_sec: mtime as libc::time_t,
            tv_usec: 0,
        },
    ];
    let result = unsafe { libc::utimes(path.as_ptr(), times.as_ptr()) };
    assert_eq!(
        result,
        0,
        "utimes failed: {}",
        std::io::Error::last_os_error()
    );
}

fn options(root: &Path, db: &Path) -> ScanOptions {
    ScanOptions::new(root.to_path_buf(), db.to_path_buf())
}

#[cfg(unix)]
#[test]
fn stale_report_groups_by_owner_then_top_level_directory() {
    let now = diskdelta::unix_now();
    let old = now - 400 * 86_400;
    let fresh = now - 86_400;

    let temp = TempDir::new("groups");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("archive")).unwrap();
    fs::write(root.join("data/old.bin"), vec![0u8; 4_096]).unwrap();
    fs::write(root.join("data/new.bin"), vec![0u8; 8_192]).unwrap();
    fs::write(root.join("archive/old2.bin"), vec![0u8; 2_048]).unwrap();
    fs::write(root.join("rootold.bin"), vec![0u8; 1_024]).unwrap();

    set_times(&root.join("data/old.bin"), old, old);
    set_times(&root.join("data/new.bin"), fresh, fresh);
    set_times(&root.join("archive/old2.bin"), old, old);
    set_times(&root.join("rootold.bin"), old, old);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let report = stale::compute(
        &connection,
        &meta,
        &StaleOptions {
            threshold_seconds: 365 * 86_400,
            time_field: Some(TimeField::Mtime),
        },
    )
    .unwrap();

    assert_eq!(report.files, 3, "the fresh file must be excluded");
    assert_eq!(report.apparent_bytes, 4_096 + 2_048 + 1_024);
    assert!(report.allocated_available);
    assert_eq!(report.owners.len(), 1);

    let owner = &report.owners[0];
    assert_eq!(owner.uid, Some(unsafe { libc::geteuid() }));
    assert_eq!(owner.files, 3);
    assert_eq!(owner.dirs.len(), 3);
    assert_eq!(owner.dirs[0].path, "data");
    assert_eq!(owner.dirs[0].apparent_bytes, 4_096);

    let paths: Vec<&str> = owner.dirs.iter().map(|dir| dir.path.as_str()).collect();
    assert_eq!(paths, vec!["data", "archive", "."]);
}

#[cfg(unix)]
#[test]
fn atime_with_an_old_access_time_is_used_when_requested() {
    let now = diskdelta::unix_now();
    let old = now - 400 * 86_400;
    let fresh = now - 86_400;

    let temp = TempDir::new("atime");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/touched.bin"), vec![0u8; 1_000]).unwrap();
    fs::write(root.join("data/untouched.bin"), vec![0u8; 2_000]).unwrap();

    // Old mtime but recently read: atime says live.
    set_times(&root.join("data/touched.bin"), fresh, old);
    // Old atime and old mtime: stale.
    set_times(&root.join("data/untouched.bin"), old, old);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let report = stale::compute(
        &connection,
        &meta,
        &StaleOptions {
            threshold_seconds: 365 * 86_400,
            time_field: Some(TimeField::Atime),
        },
    )
    .unwrap();

    assert_eq!(report.time_field, TimeField::Atime);
    assert_eq!(report.files, 1);
    assert_eq!(report.apparent_bytes, 2_000);
}

#[cfg(unix)]
#[test]
fn threshold_and_cli_output_are_consistent() {
    let now = diskdelta::unix_now();
    let ten_days = now - 10 * 86_400;

    let temp = TempDir::new("cli");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/ten-days.bin"), vec![0u8; 4_096]).unwrap();
    set_times(&root.join("data/ten-days.bin"), ten_days, ten_days);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();

    let binary = env!("CARGO_BIN_EXE_diskdelta");

    // Too young for the default threshold.
    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("no stale files found"), "{stdout}");

    // A 7-day threshold should find it.
    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("stale threshold: 7d"), "{stdout}");
    assert!(stdout.contains("time field: mtime (explicit)"), "{stdout}");
    assert!(stdout.contains("reclaimable:"), "{stdout}");
    assert!(stdout.contains("data"), "{stdout}");

    // CSV keeps stdout machine-readable; metadata goes to stderr.
    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .arg("--csv")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("owner,uid,resolved,top_dir,files,apparent_bytes,allocated_bytes,team")
    );
    let row = lines.next().expect("one owner/directory row");
    assert!(row.contains(",data,1,4096,"), "{stdout}");
    assert_eq!(lines.next(), None);
}

#[cfg(unix)]
#[test]
fn team_map_labels_reports_and_adds_a_csv_column() {
    let now = diskdelta::unix_now();
    let ten_days = now - 10 * 86_400;
    let euid = unsafe { libc::geteuid() };

    let temp = TempDir::new("teams");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("finance")).unwrap();
    fs::write(root.join("finance/old.bin"), vec![0u8; 4_096]).unwrap();
    set_times(&root.join("finance/old.bin"), ten_days, ten_days);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();

    let team_map = temp.path().join("teams.conf");
    fs::write(
        &team_map,
        format!("# owner resolver fixture\nuid:{euid} = Finance\n"),
    )
    .unwrap();

    let binary = env!("CARGO_BIN_EXE_diskdelta");
    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .arg("--team-map")
        .arg(&team_map)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Finance: "), "{stdout}");
    assert!(stdout.contains("teams:"), "{stdout}");

    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .arg("--team-map")
        .arg(&team_map)
        .arg("--csv")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("owner,uid,resolved,top_dir,files,apparent_bytes,allocated_bytes,team")
    );
    let row = lines.next().expect("one owner/directory row");
    assert!(row.ends_with(",Finance"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn html_report_is_written_beside_the_terminal_report() {
    let now = diskdelta::unix_now();
    let ten_days = now - 10 * 86_400;
    let euid = unsafe { libc::geteuid() };

    let temp = TempDir::new("html");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("finance")).unwrap();
    fs::write(root.join("finance/old.bin"), vec![0u8; 4_096]).unwrap();
    set_times(&root.join("finance/old.bin"), ten_days, ten_days);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();

    let team_map = temp.path().join("teams.conf");
    fs::write(&team_map, format!("uid:{euid} = Finance\n")).unwrap();
    let html_path = temp.path().join("report.html");
    let binary = env!("CARGO_BIN_EXE_diskdelta");

    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .arg("--team-map")
        .arg(&team_map)
        .arg("--html")
        .arg(&html_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("html report written to {}", html_path.display())),
        "{stderr}"
    );
    // The terminal report still goes to stdout.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("reclaimable:"), "{stdout}");

    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("<style>"), "{html}");
    assert!(html.contains("Finance"), "{html}");
    assert!(html.contains("<td>Finance</td>"), "{html}");
    assert!(html.contains("<code>finance</code>"), "{html}");
    assert!(html.contains("mtime"), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(html.trim_end().ends_with("</html>"), "{html}");
}

#[cfg(unix)]
#[test]
fn html_report_is_still_written_in_csv_mode() {
    let now = diskdelta::unix_now();
    let ten_days = now - 10 * 86_400;

    let temp = TempDir::new("html-csv");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/old.bin"), vec![0u8; 2_048]).unwrap();
    set_times(&root.join("data/old.bin"), ten_days, ten_days);

    let db = temp.path().join("snap.db");
    scanner::scan(&options(&root, &db)).unwrap();
    let html_path = temp.path().join("report.html");
    let binary = env!("CARGO_BIN_EXE_diskdelta");

    let output = Command::new(binary)
        .arg("stale")
        .arg(&db)
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("7d")
        .arg("--csv")
        .arg("--html")
        .arg(&html_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // stdout remains valid CSV while stderr carries the metadata and the
    // HTML confirmation.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("owner,uid,resolved,top_dir,files,"), "{stdout}");
    assert!(!stdout.contains("html report"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("html report written to"), "{stderr}");

    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("data"), "{html}");
    assert!(html.trim_end().ends_with("</html>"), "{html}");
}
