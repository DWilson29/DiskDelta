//! Diff engine: compare per-directory totals from two snapshots.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use crate::store::DirectorySizes;
use crate::{csv_field, human_bytes, human_bytes_signed, parent_dir, path_name};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirChange {
    pub path: String,
    /// Total bytes beneath the directory in the old/new snapshot.
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub delta: i128,
    /// Bytes of entries directly inside the directory in the old/new snapshot.
    pub own_old_bytes: u64,
    pub own_new_bytes: u64,
    pub own_delta: i128,
    /// Bytes of regular files directly inside the directory in the old/new
    /// snapshot. This is what ranks the diff tree.
    pub own_file_old_bytes: u64,
    pub own_file_new_bytes: u64,
    pub own_file_delta: i128,
    /// Number of regular files beneath the directory in the old/new snapshot.
    pub old_files: u64,
    pub new_files: u64,
    /// Set on an added directory that looks like the same subtree moved from
    /// `moved_from` (same name, byte count, and file count).
    pub moved_from: Option<String>,
    /// Set on the removed side of a detected move.
    pub moved_to: Option<String>,
}

impl DirChange {
    fn new(path: &str, old: &DirectorySizes, new: &DirectorySizes) -> DirChange {
        let old_bytes = *old.totals.get(path).unwrap_or(&0);
        let new_bytes = *new.totals.get(path).unwrap_or(&0);
        let own_old_bytes = *old.own.get(path).unwrap_or(&0);
        let own_new_bytes = *new.own.get(path).unwrap_or(&0);
        let old_files = *old.total_files.get(path).unwrap_or(&0);
        let new_files = *new.total_files.get(path).unwrap_or(&0);
        // Older snapshots do not have separate file-only bytes; fall back to the
        // all-entry own total so ranking still works for them.
        let own_file_old_bytes = old
            .own_file_bytes
            .get(path)
            .copied()
            .unwrap_or(own_old_bytes);
        let own_file_new_bytes = new
            .own_file_bytes
            .get(path)
            .copied()
            .unwrap_or(own_new_bytes);

        DirChange {
            path: path.to_string(),
            old_bytes,
            new_bytes,
            delta: new_bytes as i128 - old_bytes as i128,
            own_old_bytes,
            own_new_bytes,
            own_delta: own_new_bytes as i128 - own_old_bytes as i128,
            own_file_old_bytes,
            own_file_new_bytes,
            own_file_delta: own_file_new_bytes as i128 - own_file_old_bytes as i128,
            old_files,
            new_files,
            moved_from: None,
            moved_to: None,
        }
    }
}

/// Build a change list for every directory present in either snapshot.
///
/// Directories missing from one side are treated as zero, which naturally
/// covers added and removed directories. Directories that disappeared from one
/// path and reappeared unchanged at another are annotated as moves rather than
/// being presented as unrelated growth and shrinkage.
pub fn compute_changes(old: &DirectorySizes, new: &DirectorySizes) -> Vec<DirChange> {
    let mut paths: HashSet<&String> = HashSet::new();
    paths.extend(old.totals.keys());
    paths.extend(new.totals.keys());

    let mut changes: Vec<DirChange> = paths
        .into_iter()
        .map(|path| DirChange::new(path, old, new))
        .collect();

    annotate_moves(old, new, &mut changes);

    changes.sort_by(|a, b| b.delta.cmp(&a.delta).then_with(|| a.path.cmp(&b.path)));
    changes
}

/// Pair removed directories with added directories that have the same basename,
/// byte total, and file count. Matching must be unique in both directions, which
/// keeps the heuristic conservative: a false positive would silently relabel
/// real growth as a move.
fn annotate_moves(
    old: &DirectorySizes,
    new: &DirectorySizes,
    changes: &mut [DirChange],
) {
    let old_paths: HashSet<&str> = old.totals.keys().map(String::as_str).collect();
    let new_paths: HashSet<&str> = new.totals.keys().map(String::as_str).collect();

    let mut removed_by_key: HashMap<MoveKey, Vec<&str>> = HashMap::new();
    let mut added_by_key: HashMap<MoveKey, Vec<&str>> = HashMap::new();

    for path in &old_paths {
        if *path == "." || new_paths.contains(path) {
            continue;
        }
        let key = move_key(old, path);
        if key.total_bytes > 0 && key.total_files > 0 {
            removed_by_key.entry(key).or_default().push(path);
        }
    }
    for path in &new_paths {
        if *path == "." || old_paths.contains(path) {
            continue;
        }
        let key = move_key(new, path);
        if key.total_bytes > 0 && key.total_files > 0 {
            added_by_key.entry(key).or_default().push(path);
        }
    }

    let mut pairs: Vec<(String, String)> = Vec::new();
    for (key, removed) in &removed_by_key {
        if removed.len() != 1 {
            continue;
        }
        let Some(added) = added_by_key.get(key) else {
            continue;
        };
        if added.len() != 1 {
            continue;
        }
        pairs.push((removed[0].to_string(), added[0].to_string()));
    }

    // A moved subtree produces a matching pair for every descendant. Keep only
    // the top-level move so the report does not list the whole tree twice.
    let new_to_old: HashMap<String, String> = pairs
        .iter()
        .map(|(old_path, new_path)| (new_path.clone(), old_path.clone()))
        .collect();
    pairs.retain(|(old_path, new_path)| {
        match new_to_old.get(parent_dir(new_path)) {
            Some(mapped_parent) => mapped_parent != parent_dir(old_path),
            None => true,
        }
    });

    let index: HashMap<String, usize> = changes
        .iter()
        .enumerate()
        .map(|(index, change)| (change.path.clone(), index))
        .collect();
    for (old_path, new_path) in pairs {
        if let Some(&index) = index.get(&new_path) {
            changes[index].moved_from = Some(old_path.clone());
        }
        if let Some(&index) = index.get(&old_path) {
            changes[index].moved_to = Some(new_path);
        }
    }
}

/// Key used to recognize an unchanged directory that moved. In addition to
/// the subtree totals it includes the directory's own totals, so a directory
/// whose direct contents changed is never mislabeled as a pure move just
/// because descendants happened to offset the change.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MoveKey {
    name: String,
    total_bytes: u64,
    total_files: u64,
    own_bytes: u64,
    own_files: u64,
    own_file_bytes: u64,
}

fn move_key(sizes: &DirectorySizes, path: &str) -> MoveKey {
    let own_bytes = *sizes.own.get(path).unwrap_or(&0);
    MoveKey {
        name: path_name(path).to_string(),
        total_bytes: *sizes.totals.get(path).unwrap_or(&0),
        total_files: *sizes.total_files.get(path).unwrap_or(&0),
        own_bytes,
        own_files: *sizes.own_files.get(path).unwrap_or(&0),
        own_file_bytes: *sizes.own_file_bytes.get(path).unwrap_or(&own_bytes),
    }
}

/// Render the top `top` changed directories as an indented tree.
///
/// Directories are ranked by the change in regular-file bytes directly inside
/// them, not by their cumulative subtree total. Cumulative totals always put a
/// parent ahead of its children, which would hide the specific directories
/// where growth happened. Ancestors of selected directories are still printed as
/// context with their cumulative totals.
///
/// The root (`.`) is always shown. `top == 0` means unlimited.
pub fn render_tree(changes: &[DirChange], top: usize) -> String {
    let mut out = String::new();
    let by_path: HashMap<&str, &DirChange> = changes
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect();

    let mut selection: Vec<&DirChange> = changes
        .iter()
        .filter(|change| {
            change.own_file_delta != 0
                && change.path != "."
                && change.moved_from.is_none()
                && change.moved_to.is_none()
        })
        .collect();
    selection.sort_by(|a, b| {
        b.own_file_delta
            .cmp(&a.own_file_delta)
            .then_with(|| b.delta.cmp(&a.delta))
            .then_with(|| a.path.cmp(&b.path))
    });

    let limit = if top == 0 { usize::MAX } else { top };
    let mut keep: HashSet<String> = HashSet::new();
    keep.insert(".".to_string());

    for change in selection.into_iter().take(limit) {
        keep.insert(change.path.clone());
        let mut current = change.path.as_str();
        while current != "." {
            current = parent_dir(current);
            if !keep.insert(current.to_string()) {
                break;
            }
        }
    }

    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for path in &keep {
        if path == "." {
            continue;
        }
        let parent = parent_dir(path).to_string();
        children.entry(parent).or_default().push(path.clone());
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| {
            let left = by_path.get(a.as_str()).map(|change| change.delta).unwrap_or(0);
            let right = by_path
                .get(b.as_str())
                .map(|change| change.delta)
                .unwrap_or(0);
            right.cmp(&left).then_with(|| a.cmp(b))
        });
    }

    // Iterative pre-order traversal so deeply nested trees cannot overflow the
    // call stack.
    let mut stack: Vec<(&str, usize)> = vec![(".", 0)];
    while let Some((path, depth)) = stack.pop() {
        if let Some(change) = by_path.get(path) {
            let indent = "  ".repeat(depth);
            let label = if depth == 0 { path } else { path_name(path) };
            let _ = writeln!(
                out,
                "{indent}{:>12}  {label}  ({} -> {})",
                human_bytes_signed(change.delta),
                human_bytes(change.old_bytes),
                human_bytes(change.new_bytes),
            );
        }

        if let Some(kids) = children.get(path) {
            for kid in kids.iter().rev() {
                stack.push((kid.as_str(), depth + 1));
            }
        }
    }
    out
}

/// Render changes as CSV. `top == 0` means unlimited. The root row is included
/// so the file is self-contained; callers that want only descendants can skip
/// the `path` equal to `.`.
pub fn render_flat(changes: &[DirChange], top: usize) -> String {
    let mut out = String::from("path,old_bytes,new_bytes,delta_bytes\n");
    let limit = if top == 0 { usize::MAX } else { top };

    for change in changes
        .iter()
        .filter(|change| change.delta != 0)
        .take(limit)
    {
        let _ = writeln!(
            out,
            "{},{},{},{}",
            csv_field(&change.path),
            change.old_bytes,
            change.new_bytes,
            change.delta,
        );
    }

    out
}

/// Render detected directory moves as a compact summary. The added side of each
/// pair carries `moved_from`; descendants are filtered out during detection, so
/// a moved subtree is reported once.
pub fn render_moves(changes: &[DirChange]) -> String {
    let mut moves: Vec<&DirChange> = changes
        .iter()
        .filter(|change| change.moved_from.is_some())
        .collect();
    if moves.is_empty() {
        return String::new();
    }

    moves.sort_by(|a, b| {
        b.new_bytes
            .cmp(&a.new_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut out = String::from("moved directories:\n");
    for change in moves {
        let from = change.moved_from.as_deref().unwrap_or("?");
        let file_word = if change.new_files == 1 {
            "file"
        } else {
            "files"
        };
        let _ = writeln!(
            out,
            "  {from} -> {}  ({} bytes, {} {file_word})",
            change.path, change.new_bytes, change.new_files,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, u64)]) -> HashMap<String, u64> {
        entries
            .iter()
            .map(|(path, size)| (path.to_string(), *size))
            .collect()
    }

    fn sizes(totals: &[(&str, u64)], own: &[(&str, u64)]) -> DirectorySizes {
        DirectorySizes {
            totals: map(totals),
            own: map(own),
            total_files: HashMap::new(),
            own_files: HashMap::new(),
            own_file_bytes: map(own),
        }
    }

    fn sized_with_files(
        totals: &[(&str, u64)],
        own: &[(&str, u64)],
        total_files: &[(&str, u64)],
    ) -> DirectorySizes {
        DirectorySizes {
            totals: map(totals),
            own: map(own),
            total_files: map(total_files),
            own_files: HashMap::new(),
            own_file_bytes: map(own),
        }
    }

    #[test]
    fn computes_added_removed_and_grown_directories() {
        let old = sizes(&[(".", 1000), ("a", 600), ("gone", 200)], &[]);
        let new = sizes(&[(".", 1500), ("a", 900), ("added", 300)], &[]);

        let changes = compute_changes(&old, &new);
        let by_path: HashMap<&str, &DirChange> =
            changes.iter().map(|change| (change.path.as_str(), change)).collect();

        assert_eq!(by_path["a"].delta, 300);
        assert_eq!(by_path["."].delta, 500);
        assert_eq!(by_path["added"].delta, 300);
        assert_eq!(by_path["gone"].delta, -200);
        assert_eq!(by_path["added"].old_bytes, 0);
        assert_eq!(by_path["gone"].new_bytes, 0);
    }

    #[test]
    fn tree_shows_the_specific_directory_that_grew() {
        let old = sizes(
            &[(".", 100), ("data", 50), ("data/logs", 10)],
            &[(".", 100), ("data", 40), ("data/logs", 10)],
        );
        let new = sizes(
            &[(".", 900), ("data", 800), ("data/logs", 700)],
            &[(".", 100), ("data", 100), ("data/logs", 700)],
        );
        let changes = compute_changes(&old, &new);

        // Ranking by own growth selects data/logs, not its parent data.
        let tree = render_tree(&changes, 1);
        assert!(tree.contains("logs"), "{tree}");
        assert!(tree.contains("data  "), "{tree}");
        assert!(tree.contains(".  "), "{tree}");
    }

    #[test]
    fn flat_output_escapes_commas() {
        let changes = vec![DirChange {
            path: "a,b".to_string(),
            old_bytes: 1,
            new_bytes: 2,
            delta: 1,
            own_old_bytes: 0,
            own_new_bytes: 1,
            own_delta: 1,
            own_file_old_bytes: 0,
            own_file_new_bytes: 1,
            own_file_delta: 1,
            old_files: 0,
            new_files: 1,
            moved_from: None,
            moved_to: None,
        }];
        let csv = render_flat(&changes, 0);
        assert!(csv.contains("\"a,b\",1,2,1"), "{csv}");
    }

    #[test]
    fn detects_same_size_directory_moves() {
        let old = sized_with_files(
            &[(".", 1000), ("data", 500), ("data/project", 400)],
            &[(".", 1000), ("data", 500), ("data/project", 400)],
            &[(".", 10), ("data", 9), ("data/project", 8)],
        );
        let new = sized_with_files(
            &[(".", 1000), ("archive", 500), ("archive/project", 400)],
            &[(".", 1000), ("archive", 500), ("archive/project", 400)],
            &[(".", 10), ("archive", 9), ("archive/project", 8)],
        );

        let changes = compute_changes(&old, &new);
        let by_path: HashMap<&str, &DirChange> = changes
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

        let moves = render_moves(&changes);
        assert!(moves.contains("data/project -> archive/project"), "{moves}");
        // A pure move must not be selected as a grower.
        let tree = render_tree(&changes, 10);
        assert!(!tree.contains("project"), "{tree}");
    }

    #[test]
    fn move_detection_requires_an_unambiguous_match() {
        // Two removed directories share the same name/size/file count as the
        // one added directory, so the pairing is ambiguous and must be ignored.
        let old = sized_with_files(
            &[(".", 1000), ("a/cache", 100), ("b/cache", 100)],
            &[],
            &[(".", 10), ("a/cache", 5), ("b/cache", 5)],
        );
        let new = sized_with_files(
            &[(".", 1000), ("c/cache", 100)],
            &[],
            &[(".", 10), ("c/cache", 5)],
        );

        let changes = compute_changes(&old, &new);
        assert!(changes.iter().all(|change| change.moved_from.is_none()));
        assert!(changes.iter().all(|change| change.moved_to.is_none()));
    }

    #[test]
    fn deep_tree_rendering_is_iterative() {
        let path = vec!["a"; 10_000].join("/");
        let old = sizes(&[(".", 10_000), (&path, 1)], &[(".", 0), (&path, 1)]);
        let new = sizes(&[(".", 10_001), (&path, 2)], &[(".", 0), (&path, 2)]);
        let changes = compute_changes(&old, &new);
        let tree = render_tree(&changes, 1);
        assert!(tree.contains("a  (0 B -> 1 B)") || tree.contains("a  (1 B -> 2 B)"), "deepest directory missing");
    }

    #[test]
    fn moved_directory_with_changed_own_contents_is_not_hidden() {
        // Same total bytes and file count, but the direct file bytes differ,
        // so this is not a pure move and must remain visible as a change.
        let old = sized_with_files(
            &[(".", 100), ("old/thing", 100), ("old/thing/sub", 50)],
            &[(".", 0), ("old/thing", 100), ("old/thing/sub", 50)],
            &[(".", 1), ("old/thing", 2), ("old/thing/sub", 1)],
        );
        let new = sized_with_files(
            &[(".", 100), ("new/thing", 100), ("new/thing/sub", 50)],
            &[(".", 0), ("new/thing", 50), ("new/thing/sub", 50)],
            &[(".", 1), ("new/thing", 2), ("new/thing/sub", 1)],
        );
        let changes = compute_changes(&old, &new);
        let by_path: HashMap<&str, &DirChange> = changes
            .iter()
            .map(|change| (change.path.as_str(), change))
            .collect();
        assert!(by_path["new/thing"].moved_from.is_none());
        assert!(by_path["old/thing"].moved_to.is_none());
        let tree = render_tree(&changes, 10);
        assert_eq!(tree.matches("thing").count(), 2, "{tree}");
        assert!(tree.contains("+100 B"), "{tree}");
        assert!(tree.contains("-100 B"), "{tree}");
    }

    #[test]
    fn only_the_top_level_of_a_moved_subtree_is_reported() {
        let old = sized_with_files(
            &[
                (".", 1000),
                ("data", 500),
                ("data/project", 400),
                ("data/project/src", 200),
            ],
            &[],
            &[(".", 10), ("data", 9), ("data/project", 8), ("data/project/src", 4)],
        );
        let new = sized_with_files(
            &[
                (".", 1000),
                ("archive", 500),
                ("archive/project", 400),
                ("archive/project/src", 200),
            ],
            &[],
            &[(".", 10), ("archive", 9), ("archive/project", 8), ("archive/project/src", 4)],
        );

        let changes = compute_changes(&old, &new);
        let by_path: HashMap<&str, &DirChange> = changes
            .iter()
            .map(|change| (change.path.as_str(), change))
            .collect();

        assert_eq!(
            by_path["archive/project"].moved_from.as_deref(),
            Some("data/project")
        );
        assert!(by_path["archive/project/src"].moved_from.is_none());
        let moves = render_moves(&changes);
        assert_eq!(moves.matches(" -> ").count(), 1, "{moves}");
    }
}
