//! End-to-end Stage 4 scheduling tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::store;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage4-{label}-{}-{nanos}",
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
fn schedule_emits_systemd_service_and_timer() {
    let temp = TempDir::new("systemd");
    let root = temp.path().join("my share");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("file.bin"), b"data").unwrap();
    let db = temp.path().join("snapshots.db");

    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("6h")
        .arg("--format")
        .arg("systemd")
        .arg("--name")
        .arg("diskdelta-test")
        .arg("--binary")
        .arg("/usr/local/bin/diskdelta")
        .arg("--threads")
        .arg("2")
        .arg("--exclude")
        .arg("*.tmp")
        .arg("--cross-mounts")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("# ===== diskdelta-test.service ====="), "{stdout}");
    assert!(stdout.contains("# ===== diskdelta-test.timer ====="), "{stdout}");
    assert!(stdout.contains("ExecStart=\"/usr/local/bin/diskdelta\" \"scan\""), "{stdout}");
    assert!(stdout.contains("--exclude\" \"*.tmp\""), "{stdout}");
    assert!(stdout.contains("\"--cross-mounts\""), "{stdout}");
    assert!(stdout.contains("OnActiveSec=21600s"), "{stdout}");
    assert!(stdout.contains("OnUnitActiveSec=21600s"), "{stdout}");
    assert!(stdout.contains("Unit=diskdelta-test.service"), "{stdout}");
    assert!(stdout.contains("WantedBy=timers.target"), "{stdout}");
    // Root with a space is quoted in ExecStart, and backslashes (the path
    // separator on Windows) are escaped because systemd treats them specially.
    let root_text = root.to_string_lossy().replace('\\', "\\\\");
    assert!(stdout.contains(&format!("\"{root_text}\"")), "{stdout}");
}

#[test]
fn schedule_writes_task_scheduler_xml_and_cron_files() {
    let temp = TempDir::new("files");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    let db = temp.path().join("snapshots.db");
    let out_dir = temp.path().join("scheduler");

    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("90m")
        .arg("--format")
        .arg("task-scheduler")
        .arg("--name")
        .arg("diskdelta-task")
        .arg("--binary")
        .arg("C:\\Program Files\\DiskDelta\\diskdelta.exe")
        .arg("--output-dir")
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("diskdelta-task.xml"), "{stdout}");

    let xml = fs::read_to_string(out_dir.join("diskdelta-task.xml")).unwrap();
    assert!(xml.starts_with("<?xml version=\"1.0\""), "{xml}");
    assert!(xml.contains("<Interval>PT1H30M</Interval>"), "{xml}");
    assert!(
        xml.contains("<Command>C:\\Program Files\\DiskDelta\\diskdelta.exe</Command>"),
        "{xml}"
    );

    // Cron accepts exact intervals and writes a ready crontab file.
    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("15m")
        .arg("--format")
        .arg("cron")
        .arg("--name")
        .arg("diskdelta-cron")
        .arg("--binary")
        .arg("/usr/local/bin/diskdelta")
        .arg("--output-dir")
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cron = fs::read_to_string(out_dir.join("diskdelta-cron.cron")).unwrap();
    assert!(cron.contains("*/15 * * * * /usr/local/bin/diskdelta scan"), "{cron}");

    // Cron refuses intervals it cannot represent exactly.
    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("45m")
        .arg("--format")
        .arg("cron")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cron cannot express"), "{stderr}");

    // An explicit cron expression works for intervals cron cannot encode.
    let output = Command::new(binary())
        .arg("schedule")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--cron")
        .arg("30 2 * * *")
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
    assert!(stdout.contains("30 2 * * * /usr/local/bin/diskdelta scan"), "{stdout}");
}

#[test]
fn baseline_flags_growth_above_rolling_average_for_directories_and_owners() {
    let temp = TempDir::new("baseline");
    let root = temp.path().join("tree");
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("logs")).unwrap();
    let growing = root.join("data/growing.bin");
    fs::write(&growing, vec![0u8; 10_000]).unwrap();
    fs::write(root.join("logs/steady.bin"), vec![0u8; 5_000]).unwrap();
    let db = temp.path().join("snapshots.db");

    let scan_at = |bytes: usize, timestamp: i64, snapshot_id: i64| {
        fs::write(&growing, vec![0u8; bytes]).unwrap();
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
        let connection = rusqlite::Connection::open(&db).unwrap();
        connection
            .execute(
                "UPDATE snapshot SET scanned_at = ?1 WHERE id = ?2",
                rusqlite::params![timestamp, snapshot_id],
            )
            .unwrap();
    };

    // Three steady snapshots growing 10 KB/day, then a 70 KB jump.
    scan_at(10_000, 1_000_000, 1);
    scan_at(20_000, 1_000_000 + 86_400, 2);
    scan_at(30_000, 1_000_000 + 2 * 86_400, 3);
    scan_at(100_000, 1_000_000 + 3 * 86_400, 4);

    let output = Command::new(binary())
        .arg("baseline")
        .arg(&db)
        .arg("--window")
        .arg("3")
        .arg("--multiplier")
        .arg("2")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("grouping: directory"), "{stdout}");
    assert!(stdout.contains("above baseline: 2"), "{stdout}");
    assert!(stdout.contains("ABOVE"), "{stdout}");
    assert!(stdout.contains("data"), "{stdout}");
    assert!(stdout.contains("logs"), "{stdout}");

    // CSV output is machine-readable and flags the growing directory.
    let output = Command::new(binary())
        .arg("baseline")
        .arg(&db)
        .arg("--csv")
        .output()
        .unwrap();
    assert!(output.status.success());
    let csv = String::from_utf8_lossy(&output.stdout);
    assert!(csv.starts_with("status,group,current_bytes"), "{csv}");
    let data_row = csv
        .lines()
        .find(|line| line.contains(",data,"))
        .expect("data row in baseline CSV");
    assert!(data_row.starts_with("above,"), "{csv}");
    assert!(data_row.contains("100000"), "{csv}");

    // The minimum absolute growth guard suppresses the alert.
    let output = Command::new(binary())
        .arg("baseline")
        .arg(&db)
        .arg("--min-growth")
        .arg("100k")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("above baseline: 0"), "{stdout}");
    assert!(!stdout.contains("ABOVE"), "{stdout}");

    // Owner grouping applies the team map and reports the same spike. Unix
    // scans record a UID while Windows scans record a SID, so key the map by
    // the identity the platform actually stored.
    let team_map = temp.path().join("teams.conf");
    #[cfg(unix)]
    let owner_key = format!("uid:{}", unsafe { libc::geteuid() });
    #[cfg(windows)]
    let owner_key = {
        let connection = rusqlite::Connection::open(&db).unwrap();
        let sid: String = connection
            .query_row(
                "SELECT sid FROM entry
                  WHERE path = 'data/growing.bin' AND sid IS NOT NULL
                  ORDER BY snapshot_id DESC
                  LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        format!("sid:{sid}")
    };
    #[cfg(not(any(unix, windows)))]
    let owner_key = "uid:0".to_string();
    fs::write(&team_map, format!("{owner_key} = Finance\n")).unwrap();
    let output = Command::new(binary())
        .arg("baseline")
        .arg(&db)
        .arg("--group-by")
        .arg("owner")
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
    assert!(stdout.contains("grouping: owner"), "{stdout}");
    assert!(stdout.contains("Finance:"), "{stdout}");
    assert!(stdout.contains("ABOVE"), "{stdout}");

    // A baseline needs at least three snapshots.
    let temp_small = TempDir::new("baseline-small");
    let root_small = temp_small.path().join("tree");
    fs::create_dir_all(&root_small).unwrap();
    fs::write(root_small.join("a.bin"), b"a").unwrap();
    let db_small = temp_small.path().join("snap.db");
    let output = Command::new(binary())
        .arg("scan")
        .arg(&root_small)
        .arg("--out")
        .arg(&db_small)
        .output()
        .unwrap();
    assert!(output.status.success());
    let output = Command::new(binary())
        .arg("baseline")
        .arg(&db_small)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("at least 3 snapshots"), "{stderr}");
}

#[test]
fn watch_scans_immediately_and_repeats_on_the_interval() {
    let temp = TempDir::new("watch");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.bin"), b"hello").unwrap();
    let db = temp.path().join("snapshots.db");

    let output = Command::new(binary())
        .arg("watch")
        .arg(&root)
        .arg("--out")
        .arg(&db)
        .arg("--every")
        .arg("1s")
        .arg("--runs")
        .arg("2")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("watch: scan 1 complete"), "{stdout}");
    assert!(stdout.contains("watch: scan 2 complete"), "{stdout}");
    assert!(stderr.contains("watch: scan 1/2 starting"), "{stderr}");
    assert!(stderr.contains("watch: scan 2/2 starting"), "{stderr}");
    assert!(stderr.contains("watch: sleeping 1s"), "{stderr}");

    let connection = store::open_read(&db).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM snapshot", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
    let first = store::read_snapshot(&connection, Some(1)).unwrap();
    let second = store::read_snapshot(&connection, Some(2)).unwrap();
    assert!(second.scanned_at >= first.scanned_at);
    assert_eq!(second.entry_count, first.entry_count);
}
