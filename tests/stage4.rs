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
