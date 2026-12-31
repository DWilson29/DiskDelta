//! End-to-end Stage 5 NTFS fast path tests using a raw fixture image.
//!
//! The image is a hand-built NTFS boot sector plus a small MFT, so these tests
//! exercise the same parser and snapshot writer as a live Windows volume on
//! every CI platform.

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
            "diskdelta-stage5-{label}-{}-{nanos}",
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

const SECTOR: usize = 512;
const RECORD: usize = 1024;

fn resident_attr(attr_type: u32, content: &[u8]) -> Vec<u8> {
    let mut attr = vec![0u8; 24 + content.len()];
    let len = attr.len() as u32;
    attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
    attr[4..8].copy_from_slice(&len.to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr[16..20].copy_from_slice(&(content.len() as u32).to_le_bytes());
    attr[24..].copy_from_slice(content);
    attr
}

fn standard_info(flags: u32) -> Vec<u8> {
    let mut content = vec![0u8; 48];
    content[32..36].copy_from_slice(&flags.to_le_bytes());
    resident_attr(0x10, &content)
}

fn file_name_attr(parent: u64, name: &str, namespace: u8, size: u64) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut content = vec![0u8; 66 + units.len() * 2];
    content[0..8].copy_from_slice(&parent.to_le_bytes());
    content[40..48].copy_from_slice(&size.to_le_bytes());
    content[48..56].copy_from_slice(&size.to_le_bytes());
    content[64] = units.len() as u8;
    content[65] = namespace;
    for (index, unit) in units.iter().enumerate() {
        let start = 66 + index * 2;
        content[start..start + 2].copy_from_slice(&unit.to_le_bytes());
    }
    resident_attr(0x30, &content)
}

fn security_attr(sid: &str) -> Vec<u8> {
    let parts: Vec<&str> = sid.split('-').collect();
    let revision: u8 = parts[1].parse().unwrap();
    let authority: u64 = parts[2].parse().unwrap();
    let subs: Vec<u32> = parts[3..].iter().map(|part| part.parse().unwrap()).collect();
    let mut sid_bytes = vec![revision, subs.len() as u8];
    let authority_bytes = authority.to_be_bytes();
    sid_bytes.extend_from_slice(&authority_bytes[2..8]);
    for sub in subs {
        sid_bytes.extend_from_slice(&sub.to_le_bytes());
    }
    let owner_offset = 20u32;
    let mut content = vec![0u8; 20];
    content[0] = 1;
    content[2..4].copy_from_slice(&0x8000u16.to_le_bytes());
    content[4..8].copy_from_slice(&owner_offset.to_le_bytes());
    content.extend_from_slice(&sid_bytes);
    resident_attr(0x50, &content)
}

fn data_attr(size: u64, allocated: u64) -> Vec<u8> {
    if size <= 64 {
        resident_attr(0x80, &vec![7u8; size as usize])
    } else {
        let mut runs = vec![0x21, (allocated / 512) as u8, 100, 0, 0];
        let run_offset = 64u16;
        let len = 64 + runs.len();
        let mut attr = vec![0u8; len];
        attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        attr[8] = 1;
        attr[32..34].copy_from_slice(&run_offset.to_le_bytes());
        attr[40..48].copy_from_slice(&allocated.to_le_bytes());
        attr[48..56].copy_from_slice(&size.to_le_bytes());
        attr[56..64].copy_from_slice(&size.to_le_bytes());
        attr[64..].copy_from_slice(&runs);
        runs.clear();
        attr
    }
}

fn raw_record(record_number: u64, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut record = vec![0u8; RECORD];
    record[0..4].copy_from_slice(b"FILE");
    let usa_offset = 0x30u16;
    let usa_count = (RECORD / SECTOR + 1) as u16;
    record[4..6].copy_from_slice(&usa_offset.to_le_bytes());
    record[6..8].copy_from_slice(&usa_count.to_le_bytes());
    record[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
    record[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
    record[0x14..0x16].copy_from_slice(&(usa_offset + usa_count * 2).to_le_bytes());
    record[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    record[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes());
    record[0x2C..0x30].copy_from_slice(&(record_number as u32).to_le_bytes());
    let mut offset = (usa_offset + usa_count * 2) as usize;
    for attr in attrs {
        record[offset..offset + attr.len()].copy_from_slice(attr);
        offset += attr.len();
    }
    record[offset..offset + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    offset += 4;
    record[0x18..0x1C].copy_from_slice(&(offset as u32).to_le_bytes());
    record[0x1C..0x20].copy_from_slice(&(RECORD as u32).to_le_bytes());
    record[usa_offset as usize..usa_offset as usize + 2].copy_from_slice(&[0xAA, 0xBB]);
    for sector in 1..usa_count as usize {
        let tail = sector * SECTOR - 2;
        let original = [record[tail], record[tail + 1]];
        let usa_slot = usa_offset as usize + sector * 2;
        record[usa_slot..usa_slot + 2].copy_from_slice(&original);
        record[tail..tail + 2].copy_from_slice(&[0xAA, 0xBB]);
    }
    record
}

fn write_image(path: &Path) {
    let mft_lcn = 2u64;
    let mut boot = vec![0u8; 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    boot[0x0D] = 1;
    boot[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
    boot[0x40] = (-10i8) as u8;
    boot[0x48..0x50].copy_from_slice(&42u64.to_le_bytes());

    let mut records = vec![vec![0u8; RECORD]; 16];
    records[0] = raw_record(
        0,
        1,
        &[
            standard_info(0),
            file_name_attr(5, "$MFT", 1, 16384),
            {
                let runs = vec![0x21, 32, 2, 0, 0];
                let len = 64 + runs.len();
                let mut attr = vec![0u8; len];
                attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
                attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
                attr[8] = 1;
                attr[32..34].copy_from_slice(&64u16.to_le_bytes());
                attr[40..48].copy_from_slice(&16384u64.to_le_bytes());
                attr[48..56].copy_from_slice(&16384u64.to_le_bytes());
                attr[56..64].copy_from_slice(&16384u64.to_le_bytes());
                attr[64..].copy_from_slice(&runs);
                attr
            },
        ],
    );
    records[5] = raw_record(
        5,
        3,
        &[
            standard_info(0x10),
            file_name_attr(5, ".", 1, 0),
        ],
    );
    records[6] = raw_record(
        6,
        3,
        &[
            standard_info(0x10),
            file_name_attr(5, "docs", 1, 0),
            security_attr("S-1-5-21-1-2"),
        ],
    );
    records[7] = raw_record(
        7,
        1,
        &[
            standard_info(0),
            file_name_attr(6, "report.txt", 1, 1000),
            security_attr("S-1-5-21-1-2"),
            data_attr(1000, 1024),
        ],
    );
    records[8] = raw_record(
        8,
        1,
        &[
            standard_info(0),
            file_name_attr(5, "LONGFI~1.TXT", 2, 100),
            file_name_attr(5, "longfile.txt", 1, 100),
            data_attr(100, 512),
        ],
    );

    let mft_offset = mft_lcn as usize * 512;
    let mut image = vec![0u8; mft_offset + 16 * RECORD];
    image[..512].copy_from_slice(&boot);
    for (index, record) in records.iter().enumerate() {
        let offset = mft_offset + index * RECORD;
        image[offset..offset + RECORD].copy_from_slice(record);
    }
    fs::write(path, image).unwrap();
}

#[test]
fn ntfs_image_scan_writes_paths_sizes_sids_and_rebases_subtree() {
    let temp = TempDir::new("image");
    let image = temp.path().join("volume.img");
    write_image(&image);
    let db = temp.path().join("snap.db");

    let output = Command::new(binary())
        .arg("scan")
        .arg("/")
        .arg("--ntfs-image")
        .arg(&image)
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(meta.entry_count, 4);
    let rollups = store::load_dir_sizes(&connection, meta.id).unwrap();
    assert_eq!(rollups.totals["."], 1000 + 100);
    assert_eq!(rollups.total_files["docs"], 1);
    assert!(meta
        .ntfs_state
        .as_deref()
        .unwrap()
        .contains("\"volume_serial\":42"));

    let report: (i64, i64, Option<String>, Option<String>) = connection
        .query_row(
            "SELECT size, allocated, sid, file_id FROM entry
              WHERE snapshot_id = ?1 AND path = 'docs/report.txt'",
            [meta.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(report, (1000, 1024, Some("S-1-5-21-1-2".to_string()), Some("7:1".to_string())));

    let longfile: i64 = connection
        .query_row(
            "SELECT size FROM entry WHERE snapshot_id = ?1 AND path = 'longfile.txt'",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(longfile, 100);

    // Scanning a subdirectory rebases its directory record to "." and keeps
    // only its subtree with paths relative to that directory.
    let sub_db = temp.path().join("docs.db");
    let output = Command::new(binary())
        .arg("scan")
        .arg("/docs")
        .arg("--ntfs-image")
        .arg(&image)
        .arg("--out")
        .arg(&sub_db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let connection = store::open_read(&sub_db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(meta.entry_count, 2);
    let paths: Vec<String> = connection
        .prepare("SELECT path FROM entry WHERE snapshot_id = ?1 ORDER BY path")
        .unwrap()
        .query_map([meta.id], |row| row.get(0))
        .unwrap()
        .map(|row| row.unwrap())
        .collect();
    assert_eq!(paths, vec![".".to_string(), "report.txt".to_string()]);

    // --incremental without a journal (an image file) warns and falls back to
    // a full MFT scan.
    let incremental_db = temp.path().join("incremental.db");
    let output = Command::new(binary())
        .arg("scan")
        .arg("/")
        .arg("--ntfs-image")
        .arg(&image)
        .arg("--out")
        .arg(&incremental_db)
        .output()
        .unwrap();
    assert!(output.status.success());
    let output = Command::new(binary())
        .arg("scan")
        .arg("/")
        .arg("--ntfs-image")
        .arg(&image)
        .arg("--incremental")
        .arg("--out")
        .arg(&incremental_db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incremental"), "{stderr}");

    // A watch run with the image goes through the same NTFS scan path.
    let watch_db = temp.path().join("watch.db");
    let output = Command::new(binary())
        .arg("watch")
        .arg("/")
        .arg("--out")
        .arg(&watch_db)
        .arg("--every")
        .arg("1s")
        .arg("--runs")
        .arg("1")
        .arg("--ntfs-image")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("watch: scan 1 complete"), "{stdout}");
    let connection = store::open_read(&watch_db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(meta.entry_count, 4);

    // Schedule forwards the NTFS flags to the generated scan command.
    let output = Command::new(binary())
        .arg("schedule")
        .arg("/")
        .arg("--out")
        .arg(&watch_db)
        .arg("--every")
        .arg("1h")
        .arg("--format")
        .arg("cron")
        .arg("--ntfs")
        .arg("--incremental")
        .arg("--ntfs-image")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--ntfs"), "{stdout}");
    assert!(stdout.contains("--incremental"), "{stdout}");
    assert!(stdout.contains("--ntfs-image"), "{stdout}");
}

#[test]
fn ntfs_image_errors_are_clear_and_exclude_prunes_subtrees() {
    let temp = TempDir::new("errors");
    let image = temp.path().join("volume.img");
    write_image(&image);
    let db = temp.path().join("snap.db");

    let output = Command::new(binary())
        .arg("scan")
        .arg("/")
        .arg("--ntfs-image")
        .arg(temp.path().join("missing.img"))
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error:"), "{stderr}");

    let output = Command::new(binary())
        .arg("scan")
        .arg("/")
        .arg("--ntfs-image")
        .arg(&image)
        .arg("--exclude")
        .arg("docs")
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let docs: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry
              WHERE snapshot_id = ?1 AND (path = 'docs' OR path LIKE 'docs/%')",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(docs, 0);
}

#[cfg(not(windows))]
#[test]
fn ntfs_flag_without_image_degrades_to_portable_scan() {
    let temp = TempDir::new("fallback");
    let root = temp.path().join("tree");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("a.txt"), b"hello").unwrap();
    let db = temp.path().join("snap.db");

    let output = Command::new(binary())
        .arg("scan")
        .arg(&root)
        .arg("--ntfs")
        .arg("--out")
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("falling back"), "{stderr}");
    let connection = store::open_read(&db).unwrap();
    let meta = store::read_snapshot(&connection, None).unwrap();
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE snapshot_id = ?1 AND path = 'a.txt'",
            [meta.id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}
