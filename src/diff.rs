//! Diff engine: compare per-directory totals from two snapshots.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use crate::store::DirectorySizes;
use crate::{human_bytes, human_bytes_signed, parent_dir, path_name};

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
}

impl DirChange {
    fn new(path: &str, old: &DirectorySizes, new: &DirectorySizes) -> DirChange {
        let old_bytes = *old.totals.get(path).unwrap_or(&0);
        let new_bytes = *new.totals.get(path).unwrap_or(&0);
        let own_old_bytes = *old.own.get(path).unwrap_or(&0);
        let own_new_bytes = *new.own.get(path).unwrap_or(&0);

        DirChange {
            path: path.to_string(),
            old_bytes,
            new_bytes,
            delta: new_bytes as i128 - old_bytes as i128,
            own_old_bytes,
            own_new_bytes,
            own_delta: own_new_bytes as i128 - own_old_bytes as i128,
        }
    }
}

/// Build a change list for every directory present in either snapshot.
///
/// Directories missing from one side are treated as zero, which naturally
/// covers added and removed directories.
pub fn compute_changes(old: &DirectorySizes, new: &DirectorySizes) -> Vec<DirChange> {
    let mut paths: HashSet<&String> = HashSet::new();
    paths.extend(old.totals.keys());
    paths.extend(new.totals.keys());

    let mut changes: Vec<DirChange> = paths
        .into_iter()
        .map(|path| DirChange::new(path, old, new))
        .collect();

    changes.sort_by(|a, b| b.delta.cmp(&a.delta).then_with(|| a.path.cmp(&b.path)));
    changes
}

/// Render the top `top` changed directories as an indented tree.
///
/// Directories are ranked by the change in bytes directly inside them, not by
/// their cumulative subtree total. Cumulative totals always put a parent ahead
/// of its children, which would hide the specific directories where growth
/// happened. Ancestors of selected directories are still printed as context
/// with their cumulative totals.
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
        .filter(|change| change.own_delta != 0 && change.path != ".")
        .collect();
    selection.sort_by(|a, b| {
        b.own_delta
            .cmp(&a.own_delta)
            .then_with(|| b.delta.cmp(&a.delta))
            .then_with(|| a.path.cmp(&b.path))
    });

    let limit = if top == 0 { usize::MAX } else { top };
    let mut keep: HashSet<String> = HashSet::new();
    keep.insert(".".to_string());

    for change in selection.into_iter().take(limit) {
        keep.insert(change.path.clone());
        for ancestor in crate::ancestors(&change.path) {
            keep.insert(ancestor);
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

    render_node(".", 0, &by_path, &children, &mut out);
    out
}

fn render_node(
    path: &str,
    depth: usize,
    by_path: &HashMap<&str, &DirChange>,
    children: &HashMap<String, Vec<String>>,
    out: &mut String,
) {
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
        for kid in kids {
            render_node(kid, depth + 1, by_path, children, out);
        }
    }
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

fn csv_field(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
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
        }];
        let csv = render_flat(&changes, 0);
        assert!(csv.contains("\"a,b\",1,2,1"), "{csv}");
    }
}
