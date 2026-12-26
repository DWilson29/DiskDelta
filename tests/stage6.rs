//! Stage 6 end-to-end tests: scan a generated tree, mutate it, and check the diff.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use diskdelta::scanner::{self, ScanOptions};
use diskdelta::store;
use diskdelta::synth::{self, GenOptions};
use diskdelta::diff;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-stage6-{label}-{}-{nanos}",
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

fn collect_files(current: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(current).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_files(&path, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

fn relative_parent(root: &Path, path: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap();
    let parent = relative.parent().unwrap();
    let parts: Vec<String> = parent
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

#[test]
fn generated_tree_scan_and_diff_matches_changes() {
    let temp = TempDir::new("generated-diff");
    let root = temp.path().join("tree");
    let db = temp.path().join("snapshots.db");

    let generated = synth::generate(&GenOptions {
        root: root.clone(),
        files: 60,
        depth: 3,
        seed: 7,
        max_size: 4_096,
        force: false,
    })
    .unwrap();
    assert_eq!(generated.files, 60);

    let options = ScanOptions::new(root.clone(), db.clone());
    let first = scanner::scan(&options).unwrap();
    assert_eq!(first.errors, 0);

    let connection = store::open_read(&db).unwrap();
    let old_meta = store::read_snapshot(&connection, None).unwrap();
    let old_sizes = store::load_dir_sizes(&connection, old_meta.id).unwrap();
    assert_eq!(old_sizes.total_files["."], generated.files);
    drop(connection);

    let mut files = Vec::new();
    collect_files(&root, &mut files);
    files.sort();
    assert_eq!(files.len() as u64, generated.files);

    let grown = files[0].clone();
    let removed = files[files.len() / 2].clone();
    let grown_delta: i64 = 1_234;
    let removed_size = fs::metadata(&removed).unwrap().len() as i64;

    let mut expected: HashMap<String, i64> = HashMap::new();
    *expected
        .entry(relative_parent(&root, &grown))
        .or_default() += grown_delta;
    *expected
        .entry(relative_parent(&root, &removed))
        .or_default() -= removed_size;
    *expected.entry("fresh_dir".to_string()).or_default() += 512;

    {
        let mut handle = OpenOptions::new().append(true).open(&grown).unwrap();
        handle.write_all(&vec![0u8; grown_delta as usize]).unwrap();
    }
    fs::remove_file(&removed).unwrap();
    fs::create_dir_all(root.join("fresh_dir")).unwrap();
    fs::write(root.join("fresh_dir/fresh.bin"), vec![0u8; 512]).unwrap();

    let second = scanner::scan(&options).unwrap();
    assert_eq!(second.errors, 0);

    let connection = store::open_read(&db).unwrap();
    let new_meta = store::read_snapshot(&connection, None).unwrap();
    assert_eq!(new_meta.id, old_meta.id + 1);
    let old_sizes = store::load_dir_sizes(&connection, old_meta.id).unwrap();
    let new_sizes = store::load_dir_sizes(&connection, new_meta.id).unwrap();
    drop(connection);

    // One file removed, one added: regular-file count stays the same.
    assert_eq!(new_sizes.total_files["."], generated.files);
    assert_eq!(new_sizes.own_file_bytes["fresh_dir"], 512);

    let changes = diff::compute_changes(&old_sizes, &new_sizes);
    let by_path: HashMap<&str, &diff::DirChange> = changes
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect();
    for (dir, delta) in &expected {
        assert_eq!(
            by_path[dir.as_str()].own_file_delta,
            *delta as i128,
            "unexpected file-byte delta in {dir}"
        );
    }
    assert!(diff::render_tree(&changes, 0).contains("fresh_dir"));

    let old_id = old_meta.id.to_string();
    let new_id = new_meta.id.to_string();
    let output = Command::new(env!("CARGO_BIN_EXE_diskdelta"))
        .arg("diff")
        .arg(&db)
        .arg(&db)
        .arg("--old-id")
        .arg(&old_id)
        .arg("--new-id")
        .arg(&new_id)
        .arg("--top")
        .arg("0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fresh_dir"), "{stdout}");
}
