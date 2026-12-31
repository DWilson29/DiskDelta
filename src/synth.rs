//! Synthetic tree generator.
//!
//! Creates a directory tree with a realistic shape (many small files, a long
//! tail of large files) so the scanner and diff engine can be tested at
//! 1M/10M/50M-file scale. File contents are not written: each file is sized
//! with `set_len`, which is fast and enough to exercise metadata scanning.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Result;

const BRANCHING_FACTOR: usize = 8;
const MAX_GENERATED_DIRS: usize = 200_000;
const DEFAULT_MAX_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct GenOptions {
    pub root: PathBuf,
    pub files: u64,
    pub depth: usize,
    pub seed: u64,
    pub max_size: u64,
    pub force: bool,
}

impl GenOptions {
    pub fn new(root: PathBuf, files: u64) -> Self {
        GenOptions {
            root,
            files,
            depth: 6,
            seed: 42,
            max_size: DEFAULT_MAX_SIZE,
            force: false,
        }
    }
}

#[derive(Debug)]
pub struct GenStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub elapsed: Duration,
}

pub fn generate(options: &GenOptions) -> Result<GenStats> {
    if options.files == 0 {
        return Err("--files must be greater than zero".into());
    }

    prepare_root(&options.root, options.force)?;
    let started = Instant::now();
    let mut rng = Rng::new(options.seed);

    let target_dirs = usize::try_from((options.files / 50).max(4))
        .unwrap_or(usize::MAX)
        .min(usize::try_from(options.files).unwrap_or(usize::MAX))
        .min(MAX_GENERATED_DIRS);
    let dirs = build_dirs(&options.root, target_dirs, options.depth)?;

    let mut bytes: u64 = 0;
    let dir_count = u64::try_from(dirs.len()).unwrap_or(u64::MAX);
    for index in 0..options.files {
        let index_in_dirs = usize::try_from(rng.next_u64() % dir_count).unwrap_or(0);
        let dir = &dirs[index_in_dirs];
        let path = dir.join(format!("f{index:09}.bin"));
        let size = sample_size(&mut rng, options.max_size);

        let file = File::create(&path)?;
        file.set_len(size)?;
        bytes = bytes.saturating_add(size);
    }

    Ok(GenStats {
        files: options.files,
        dirs: u64::try_from(dirs.len()).unwrap_or(u64::MAX),
        bytes,
        elapsed: started.elapsed(),
    })
}

fn prepare_root(root: &Path, force: bool) -> Result<()> {
    if root.exists() {
        if !root.is_dir() {
            return Err(format!("{} is not a directory", root.display()).into());
        }
        if force && fs::symlink_metadata(root)?.file_type().is_symlink() {
            return Err(format!(
                "refusing to replace the contents of symlink {}",
                root.display()
            )
            .into());
        }
        if fs::read_dir(root)?.next().is_some() {
            if !force {
                return Err(format!(
                    "{} is not empty; pass --force to replace its contents",
                    root.display()
                )
                .into());
            }
            clear_directory(root)?;
        }
    } else {
        fs::create_dir_all(root)?;
    }
    Ok(())
}

/// Remove everything inside `dir` without following symlinks out of the tree.
fn clear_directory(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            fs::remove_dir_all(&path)?;
        } else if file_type.is_symlink() {
            if fs::remove_file(&path).is_err() {
                fs::remove_dir(&path)?;
            }
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Build up to `target` directories breadth-first, respecting `max_depth`.
fn build_dirs(root: &Path, target: usize, max_depth: usize) -> Result<Vec<PathBuf>> {
    let mut dirs = vec![root.to_path_buf()];
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));

    while dirs.len() < target {
        let Some((parent, depth)) = queue.pop_front() else {
            break;
        };
        if depth >= max_depth {
            continue;
        }

        for _ in 0..BRANCHING_FACTOR {
            if dirs.len() >= target {
                break;
            }
            let child = parent.join(format!("d{:06}", dirs.len()));
            fs::create_dir_all(&child)?;
            dirs.push(child.clone());
            queue.push_back((child, depth + 1));
        }
    }

    Ok(dirs)
}

fn sample_size(rng: &mut Rng, max_size: u64) -> u64 {
    let cap = max_size.max(1);
    let roll = rng.next_u64() % 1000;

    let raw = if roll < 700 {
        1 + rng.next_u64() % 16_384
    } else if roll < 930 {
        1 + rng.next_u64() % 1_048_576
    } else if roll < 995 {
        1 + rng.next_u64() % 10_485_760
    } else {
        1 + rng.next_u64() % cap
    };

    raw.min(cap)
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // xorshift64 must not start at zero.
        Rng(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    fn next_u64(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(label: &str) -> TempDir {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diskdelta-synth-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    #[test]
    fn generates_requested_number_of_files() {
        let temp = temp_dir("count");
        let mut options = GenOptions::new(temp.0.clone(), 20);
        options.depth = 2;

        let stats = generate(&options).unwrap();
        assert_eq!(stats.files, 20);
        assert!(stats.dirs > 1);

        let mut count = 0;
        let mut stack = vec![temp.0.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    stack.push(entry.path());
                } else {
                    count += 1;
                }
            }
        }
        assert_eq!(count, 20);
    }

    #[test]
    fn refuses_non_empty_directory_without_force() {
        let temp = temp_dir("nonempty");
        fs::write(temp.0.join("existing"), b"x").unwrap();
        let options = GenOptions::new(temp.0.clone(), 1);
        assert!(generate(&options).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn force_does_not_follow_a_symlinked_target() {
        use std::os::unix::fs::symlink;

        let temp = temp_dir("force-symlink");
        let target = temp.0.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.txt"), b"keep").unwrap();
        let link = temp.0.join("link");
        symlink(&target, &link).unwrap();

        let mut options = GenOptions::new(link, 1);
        options.force = true;
        assert!(generate(&options).is_err());
        assert_eq!(fs::read(target.join("keep.txt")).unwrap(), b"keep");
    }

    #[test]
    fn force_replaces_existing_tree_and_keeps_siblings() {
        let temp = temp_dir("force");
        let root = temp.0.join("tree");
        let sibling = temp.0.join("sibling");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("stale.txt"), b"old").unwrap();
        fs::create_dir_all(root.join("old-dir")).unwrap();
        fs::write(root.join("old-dir/old.bin"), b"old").unwrap();
        fs::write(&sibling, b"keep").unwrap();

        let mut options = GenOptions::new(root.clone(), 5);
        options.depth = 1;
        options.force = true;
        let stats = generate(&options).unwrap();
        assert_eq!(stats.files, 5);

        assert!(!root.join("stale.txt").exists());
        assert!(!root.join("old-dir").exists());
        assert_eq!(fs::read(&sibling).unwrap(), b"keep");

        let mut count = 0;
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    stack.push(entry.path());
                } else {
                    count += 1;
                }
            }
        }
        assert_eq!(count, 5);
    }
}
