//! End-to-end regression tests for security findings from the code review.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::alerts::{self, AlertOptions};
use diskdelta::baseline::{BaselineGroup, BaselineReport, GroupBy};
use diskdelta::ntfs;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage7-{label}-{}-{nanos}",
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

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_diskdelta")
}

#[test]
fn schedule_escapes_cron_percent_and_rejects_control_characters() {
    let temp = TempDir::new("scheduler");
    let root = temp.path().join("100% share");
    fs::create_dir_all(&root).unwrap();
    let db = temp.path().join("snapshots.db");

    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("15m")
        .arg("--format")
        .arg("cron")
        .arg("--binary")
        .arg("/usr/local/bin/diskdelta")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("100\\% share"), "{stdout}");
    let command_line = stdout
        .lines()
        .find(|line| line.starts_with("*/15"))
        .expect("cron line");
    assert!(!command_line.replace("\\%", "").contains('%'), "{command_line}");

    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("15m")
        .arg("--format")
        .arg("cron")
        .arg("--exclude")
        .arg("bad\nname")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("control"), "{stderr}");
}

#[test]
fn schedule_separates_leading_dash_root_from_options() {
    let temp = TempDir::new("dash-root");
    let root = temp.path().join("-tree");
    fs::create_dir_all(&root).unwrap();
    let db = temp.path().join("snapshots.db");

    let output = Command::new(binary())
        .current_dir(temp.path())
        .arg("schedule")
        .arg("--")
        .arg("-tree")
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("1h")
        .arg("--format")
        .arg("cron")
        .arg("--binary")
        .arg("/usr/local/bin/diskdelta")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let command_line = stdout
        .lines()
        .find(|line| line.starts_with("0 * * * *"))
        .expect("cron line");
    assert!(
        command_line.contains("scan -- -tree --out"),
        "{command_line}"
    );
}

#[test]
fn schedule_write_files_refuses_to_overwrite_existing_files() {
    let temp = TempDir::new("overwrite");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    let db = temp.path().join("snapshots.db");
    let out_dir = temp.path().join("scheduler");

    let run = || {
        Command::new(binary())
            .arg("schedule")
            .arg(&root)
            .arg("--out")
            .arg(&db)
            .arg("--every")
            .arg("1h")
            .arg("--format")
            .arg("cron")
            .arg("--name")
            .arg("diskdelta-overwrite")
            .arg("--binary")
            .arg("/usr/local/bin/diskdelta")
            .arg("--output-dir")
            .arg(&out_dir)
            .output()
            .unwrap()
    };

    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let path = out_dir.join("diskdelta-overwrite.cron");
    let original = fs::read_to_string(&path).unwrap();

    let second = run();
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn ntfs_boot_sector_record_size_never_panics_on_any_byte() {
    let mut boot = vec![0u8; 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    boot[0x0D] = 1;
    boot[0x30..0x38].copy_from_slice(&2u64.to_le_bytes());
    boot[0x48..0x50].copy_from_slice(&42u64.to_le_bytes());

    for record_byte in 0u8..=255 {
        boot[0x40] = record_byte;
        if let Ok(parsed) = ntfs::parse_boot_sector(&boot) {
            assert!((256..=65_536).contains(&parsed.record_size));
            assert!(parsed.record_size.is_power_of_two());
        }
    }

    // Deterministic fuzz over other boot fields: parsing must never panic.
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..512 {
        for offset in [0x0B, 0x0C, 0x0D, 0x40, 0x30, 0x31, 0x37, 0x48] {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            boot[offset] = (state >> 32) as u8;
        }
        let _ = ntfs::parse_boot_sector(&boot);
    }
}

#[test]
fn webhook_urls_reject_crlf_and_control_characters() {
    for url in [
        "http://example.com/hook\r\nX-Injected: yes",
        "http://example.com/hook\rX: y",
        "http://example.com/hook\nX: y",
        "http://example.com/hook with space",
        "http://exa\x01mple.com/hook",
    ] {
        let options = AlertOptions {
            webhook: Some(url.to_string()),
            ..AlertOptions::default()
        };
        assert!(options.validate().is_err(), "accepted {url:?}");
    }
}

fn sample_report() -> BaselineReport {
    BaselineReport {
        snapshot_id: 1,
        root: "/data".to_string(),
        scanned_at: 1000,
        group_by: GroupBy::Directory,
        window: 2,
        baseline_snapshot_ids: Vec::new(),
        baseline_intervals: 0,
        multiplier: 2.0,
        min_growth_bytes: 0,
        latest_elapsed_seconds: 60,
        groups: vec![BaselineGroup {
            name: "data".to_string(),
            current_bytes: 200,
            previous_bytes: 100,
            latest_delta: 100,
            latest_rate_per_day: 100.0,
            baseline_rate_per_day: 1.0,
            threshold_rate_per_day: 2.0,
            ratio: Some(100.0),
            exceeded: true,
        }],
    }
}

#[test]
fn webhook_response_size_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 2048];
        let _ = stream.read(&mut request);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n",
        );
        let chunk = vec![b'x'; 8192];
        for _ in 0..300 {
            if stream.write_all(&chunk).is_err() {
                break;
            }
        }
    });

    let options = AlertOptions {
        webhook: Some(format!("http://{address}/hook")),
        timeout_seconds: 2,
        ..AlertOptions::default()
    };
    let result = alerts::deliver(&sample_report(), &options);
    assert!(result.is_err(), "oversized response was accepted");
    let _ = server.join();
}

#[test]
fn legacy_v2_stale_report_and_retention_work_without_allocated_column() {
    let temp = TempDir::new("legacy");
    let db = temp.path().join("v2.db");
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
                 id INTEGER PRIMARY KEY, root TEXT NOT NULL, scanned_at INTEGER NOT NULL,
                 host TEXT, tool_version TEXT NOT NULL, duration_ms INTEGER NOT NULL,
                 entry_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL,
                 error_count INTEGER NOT NULL
             );
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL, path TEXT NOT NULL, kind INTEGER NOT NULL,
                 size INTEGER NOT NULL, mtime INTEGER, atime INTEGER, uid INTEGER, gid INTEGER
             );
             PRAGMA user_version = 2;",
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        conn.execute(
            "INSERT INTO snapshot VALUES (1, '/data', ?1, NULL, 'old', 0, 1, 10, 0)",
            [now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO snapshot VALUES (2, '/data', ?1, NULL, 'old', 0, 1, 10, 0)",
            [now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entry VALUES (1, 'old.bin', 0, 10, ?1, NULL, NULL, NULL)",
            [now - 200 * 86_400],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entry VALUES (2, 'old.bin', 0, 10, ?1, NULL, NULL, NULL)",
            [now - 200 * 86_400],
        )
        .unwrap();
    }

    let output = Command::new(binary())
        .arg("stale")
        .arg(&db)
        .arg("--id")
        .arg("2")
        .arg("--time-field")
        .arg("mtime")
        .arg("--older-than")
        .arg("30d")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("10 B") && stdout.contains("1 file"),
        "{stdout}"
    );

    let output = Command::new(binary())
        .arg("retention")
        .arg(&db)
        .arg("--keep")
        .arg("1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    let orphaned: i64 = conn
        .query_row("SELECT COUNT(*) FROM entry WHERE snapshot_id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(orphaned, 0);
}

#[cfg(unix)]
#[test]
fn non_utf8_and_control_character_paths_remain_distinct_and_safe_in_tsv() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new("names");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    let first = root.join(OsStr::from_bytes(b"bad-\xff"));
    let second = root.join(OsStr::from_bytes(b"bad-\xfe"));
    if fs::write(&first, b"a").is_err() {
        // Some filesystems (for example certain macOS configurations) reject
        // non-UTF-8 names; the encoding itself is covered by unit tests.
        return;
    }
    fs::write(&second, b"bb").unwrap();
    fs::write(root.join("tab\tname\nrow.txt"), b"ccc").unwrap();
    let db = temp.path().join("snap.db");

    let output = Command::new(binary())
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
    let connection = diskdelta::store::open_read(&db).unwrap();
    let meta = diskdelta::store::read_snapshot(&connection, None).unwrap();
    let mut paths: Vec<String> = connection
        .prepare("SELECT path FROM entry WHERE snapshot_id = ?1 AND path LIKE 'bad-%'")
        .unwrap()
        .query_map([meta.id], |row| row.get(0))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    paths.sort();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert_ne!(paths[0], paths[1]);

    let output = Command::new(binary()).arg("scan").arg(&root).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        assert_eq!(line.split('\t').count(), 3, "unescaped TSV row: {line:?}");
    }
    assert!(stdout.contains("\\t") && stdout.contains("\\n"), "{stdout}");
}
