//! Stale-data reports.
//!
//! A stale report answers three questions from one snapshot: which regular
//! files have not been touched for a configurable period, how much disk space
//! deleting them would reclaim, and which owner and top-level directory those
//! files belong to.
//!
//! Access times are the natural signal for staleness, but they are unreliable
//! on `noatime` and `relatime` mounts. The report assesses atime from the mount
//! table where the platform exposes one, and from the atime-versus-mtime
//! distribution otherwise. Unless the caller forces a field, it falls back to
//! mtime and states the reason in the output rather than silently labeling live
//! data as stale.
//!
//! Staleness is evaluated at the snapshot's scan time, not at report time, so a
//! historical snapshot keeps its meaning.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use rusqlite::{params, Connection};

use crate::owners::{Owner, OwnerCache};
use crate::store::SnapshotMeta;
use crate::{csv_field, human_bytes, Result, KIND_FILE};

pub const DEFAULT_OLDER_THAN_DAYS: u64 = 365;
const SECONDS_PER_DAY: u64 = 86_400;

/// Which timestamp decides whether a file is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeField {
    Atime,
    Mtime,
}

impl TimeField {
    pub fn as_str(self) -> &'static str {
        match self {
            TimeField::Atime => "atime",
            TimeField::Mtime => "mtime",
        }
    }

    pub fn parse(value: &str) -> Option<TimeField> {
        match value.to_ascii_lowercase().as_str() {
            "atime" | "access" | "access-time" | "accessed" => Some(TimeField::Atime),
            "mtime" | "modified" | "modification-time" | "modify" => Some(TimeField::Mtime),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaleOptions {
    /// Files whose chosen timestamp is at least this old are stale.
    pub threshold_seconds: i64,
    /// Force a timestamp field. `None` lets the atime assessment decide.
    pub time_field: Option<TimeField>,
}

impl Default for StaleOptions {
    fn default() -> StaleOptions {
        StaleOptions {
            threshold_seconds: (DEFAULT_OLDER_THAN_DAYS * SECONDS_PER_DAY) as i64,
            time_field: None,
        }
    }
}

/// How much confidence the report has in atime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtimeReliability {
    /// atime looks usable.
    Reliable,
    /// The atime/mtime distribution suggests atime is not being updated.
    SuspectedUnreliable,
    /// The mount table proves atime is not updated on reads.
    Unreliable,
    /// atime was missing for every regular file in the snapshot.
    NotRecorded,
    /// The snapshot has no regular files to judge.
    NoFiles,
}

#[derive(Debug, Clone)]
pub struct AtimeAssessment {
    pub reliability: AtimeReliability,
    /// Plain-language explanation, suitable for terminal and HTML output.
    pub reason: String,
    pub files_examined: u64,
    pub atime_missing: u64,
    pub atime_not_after_mtime: u64,
    pub mount_point: Option<String>,
    pub mount_options: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StaleDir {
    /// First path component, or `"."` for files directly under the root.
    pub path: String,
    pub files: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct StaleOwner {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub sid: Option<String>,
    pub name: Option<String>,
    pub group: Option<String>,
    pub team: Option<String>,
    pub files: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub dirs: Vec<StaleDir>,
}

impl StaleOwner {
    pub fn is_resolved(&self) -> bool {
        self.name.is_some()
    }

    /// Stable account label without the team prefix.
    pub fn account_label(&self) -> String {
        match (&self.name, &self.sid, self.uid, self.gid) {
            (Some(name), _, _, _) => name.clone(),
            (None, Some(sid), _, _) => format!("sid:{sid}"),
            (None, None, Some(uid), _) => format!("uid:{uid}"),
            (None, None, None, Some(gid)) => format!("gid:{gid}"),
            (None, None, None, None) => "unknown".to_string(),
        }
    }

    /// Display label, prefixed with the team when the owner resolver matched
    /// one.
    pub fn label(&self) -> String {
        match &self.team {
            Some(team) => format!("{team}: {}", self.account_label()),
            None => self.account_label(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StaleReport {
    pub snapshot_id: i64,
    pub root: String,
    pub scanned_at: i64,
    pub threshold_seconds: i64,
    pub time_field: TimeField,
    /// True when the caller forced `time_field` rather than accepting the
    /// atime assessment's recommendation.
    pub time_field_explicit: bool,
    /// Stale entries whose atime was missing and therefore used mtime.
    pub time_fallback_entries: u64,
    /// Regular files with no usable timestamp at all.
    pub unknown_timestamps: u64,
    pub atime: AtimeAssessment,
    /// Stale regular files.
    pub files: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    /// Whether allocated sizes were recorded for this snapshot. Older or
    /// non-Unix snapshots may have only apparent sizes.
    pub allocated_available: bool,
    pub owners: Vec<StaleOwner>,
}

impl StaleReport {
    /// Capacity a cleanup would reclaim. Prefer allocated bytes because sparse
    /// files can be much larger apparent than the blocks they occupy.
    pub fn reclaimable_bytes(&self) -> u64 {
        if self.allocated_available {
            self.allocated_bytes
        } else {
            self.apparent_bytes
        }
    }
}

/// Build a stale report for one snapshot with the default owner resolver.
pub fn compute(
    conn: &Connection,
    meta: &SnapshotMeta,
    options: &StaleOptions,
) -> Result<StaleReport> {
    let mut cache = OwnerCache::new();
    compute_with_cache(conn, meta, options, &mut cache)
}

/// Build a stale report using a caller-supplied owner resolver. This is how the
/// CLI applies a team map and optional LDAP lookup without changing the common
/// `compute` entry point used by tests and library callers.
pub fn compute_with_cache(
    conn: &Connection,
    meta: &SnapshotMeta,
    options: &StaleOptions,
    cache: &mut OwnerCache,
) -> Result<StaleReport> {
    if options.threshold_seconds <= 0 {
        return Err("stale threshold must be greater than zero".into());
    }

    let counts = timestamp_counts(conn, meta.id)?;
    let atime_assessment = assess_atime(meta, &counts);

    let time_field = options.time_field.unwrap_or(match atime_assessment.reliability {
        AtimeReliability::Reliable => TimeField::Atime,
        _ => TimeField::Mtime,
    });

    let unknown_timestamps = match time_field {
        TimeField::Atime => counts.both_missing,
        TimeField::Mtime => counts.mtime_missing,
    };

    let cutoff = meta.scanned_at.saturating_sub(options.threshold_seconds);
    // Databases written before format version 5 have no SID column, and version
    // 2 predates `allocated`. Read-only snapshots are never migrated, so select
    // literal fallbacks in their place.
    let sid_column = if crate::store::has_entry_column(conn, "sid")? {
        "sid"
    } else {
        "NULL"
    };
    let allocated_column = if crate::store::has_entry_column(conn, "allocated")? {
        "allocated"
    } else {
        "0"
    };
    let sql = match time_field {
        // An entry with no atime falls back to mtime. An entry with neither is
        // counted as unknown above and never reaches this query.
        TimeField::Atime => format!(
            "SELECT path, size, {allocated_column}, uid, gid, {sid_column}, mtime, atime
               FROM entry
              WHERE snapshot_id = ?1 AND kind = ?2
                AND ((atime IS NOT NULL AND atime <= ?3)
                     OR (atime IS NULL AND mtime IS NOT NULL AND mtime <= ?3))"
        ),
        TimeField::Mtime => format!(
            "SELECT path, size, {allocated_column}, uid, gid, {sid_column}, mtime, atime
               FROM entry
              WHERE snapshot_id = ?1 AND kind = ?2
                AND mtime IS NOT NULL AND mtime <= ?3"
        ),
    };

    let allocated_available = meta.total_allocated_bytes > 0 || counts.allocated_files > 0;
    let mut unix_owners: HashMap<(Option<u32>, Option<u32>), OwnerAgg> = HashMap::new();
    // SIDs are a separate key space from Unix identities. Keeping them in their
    // own map avoids cloning the SID string for every row on a Windows scan.
    let mut sid_owners: HashMap<String, OwnerAgg> = HashMap::new();
    let mut files = 0u64;
    let mut apparent_bytes = 0u64;
    let mut allocated_bytes = 0u64;
    let mut time_fallback_entries = 0u64;

    let mut statement = conn.prepare(&sql)?;
    let mut rows = statement.query(params![meta.id, KIND_FILE, cutoff])?;

    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let size = row.get::<_, i64>(1)?.max(0) as u64;
        let allocated = row.get::<_, i64>(2)?.max(0) as u64;
        let uid = row
            .get::<_, Option<i64>>(3)?
            .and_then(|value| u32::try_from(value).ok());
        let gid = row
            .get::<_, Option<i64>>(4)?
            .and_then(|value| u32::try_from(value).ok());
        let sid: Option<String> = row.get(5)?;
        let mtime: Option<i64> = row.get(6)?;
        let atime: Option<i64> = row.get(7)?;

        let timestamp = match time_field {
            TimeField::Atime => match atime {
                Some(value) => value,
                None => match mtime {
                    Some(value) => {
                        time_fallback_entries += 1;
                        value
                    }
                    None => continue,
                },
            },
            TimeField::Mtime => match mtime {
                Some(value) => value,
                None => continue,
            },
        };

        // The SQL already applied the cutoff. Rechecking keeps a future
        // timestamp (age zero) from being treated as stale if the cutoff
        // arithmetic ever underflows.
        if meta.scanned_at.saturating_sub(timestamp) < options.threshold_seconds {
            continue;
        }

        // Resolve each distinct owner once, then update the aggregate. Cloning
        // the resolved owner happens only when a new group is created, not once
        // per file. A SID is the identity of record on Windows; Unix UID/GID is
        // used everywhere else.
        let aggregate = if let Some(sid) = &sid {
            if sid_owners.contains_key(sid) {
                sid_owners.get_mut(sid).expect("SID group was just checked")
            } else {
                let owner = cache.resolve_sid(sid).clone();
                sid_owners
                    .entry(sid.clone())
                    .or_insert_with(|| OwnerAgg {
                        owner,
                        files: 0,
                        apparent_bytes: 0,
                        allocated_bytes: 0,
                        dirs: HashMap::new(),
                    })
            }
        } else {
            match unix_owners.entry((uid, gid)) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let owner = cache.resolve_unix(uid, gid).clone();
                    entry.insert(OwnerAgg {
                        owner,
                        files: 0,
                        apparent_bytes: 0,
                        allocated_bytes: 0,
                        dirs: HashMap::new(),
                    })
                }
            }
        };

        aggregate.files += 1;
        aggregate.apparent_bytes = aggregate.apparent_bytes.saturating_add(size);
        aggregate.allocated_bytes = aggregate.allocated_bytes.saturating_add(allocated);

        let dir = aggregate
            .dirs
            .entry(top_level_dir(&path).to_string())
            .or_insert_with(|| StaleDir {
                path: top_level_dir(&path).to_string(),
                files: 0,
                apparent_bytes: 0,
                allocated_bytes: 0,
            });
        dir.files += 1;
        dir.apparent_bytes = dir.apparent_bytes.saturating_add(size);
        dir.allocated_bytes = dir.allocated_bytes.saturating_add(allocated);

        files += 1;
        apparent_bytes = apparent_bytes.saturating_add(size);
        allocated_bytes = allocated_bytes.saturating_add(allocated);
    }

    let mut owner_list: Vec<StaleOwner> = unix_owners
        .into_values()
        .chain(sid_owners.into_values())
        .map(|aggregate| {
            let mut dirs: Vec<StaleDir> = aggregate.dirs.into_values().collect();
            dirs.sort_by(|a, b| {
                reclaimable(b, allocated_available)
                    .cmp(&reclaimable(a, allocated_available))
                    .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                    .then_with(|| a.path.cmp(&b.path))
            });
            StaleOwner {
                uid: aggregate.owner.uid,
                gid: aggregate.owner.gid,
                sid: aggregate.owner.sid,
                name: aggregate.owner.name,
                group: aggregate.owner.group,
                team: aggregate.owner.team,
                files: aggregate.files,
                apparent_bytes: aggregate.apparent_bytes,
                allocated_bytes: aggregate.allocated_bytes,
                dirs,
            }
        })
        .collect();

    owner_list.sort_by(|a, b| {
        reclaimable_owner(b, allocated_available)
            .cmp(&reclaimable_owner(a, allocated_available))
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.label().cmp(&b.label()))
    });

    Ok(StaleReport {
        snapshot_id: meta.id,
        root: meta.root.clone(),
        scanned_at: meta.scanned_at,
        threshold_seconds: options.threshold_seconds,
        time_field,
        time_field_explicit: options.time_field.is_some(),
        time_fallback_entries,
        unknown_timestamps,
        atime: atime_assessment,
        files,
        apparent_bytes,
        allocated_bytes,
        allocated_available,
        owners: owner_list,
    })
}

struct OwnerAgg {
    owner: Owner,
    files: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
    dirs: HashMap<String, StaleDir>,
}

/// First path component of a snapshot-relative path. Files directly under the
/// root belong to `"."` so they still have a visible group.
fn top_level_dir(path: &str) -> &str {
    match path.split_once('/') {
        Some((head, _)) if !head.is_empty() => head,
        _ => ".",
    }
}

fn reclaimable(dir: &StaleDir, allocated_available: bool) -> u64 {
    if allocated_available {
        dir.allocated_bytes
    } else {
        dir.apparent_bytes
    }
}

fn reclaimable_owner(owner: &StaleOwner, allocated_available: bool) -> u64 {
    if allocated_available {
        owner.allocated_bytes
    } else {
        owner.apparent_bytes
    }
}

#[derive(Debug, Default)]
struct TimestampCounts {
    files: u64,
    atime_missing: u64,
    atime_not_after_mtime: u64,
    mtime_missing: u64,
    both_missing: u64,
    /// Files with a recorded allocated size. Used to decide whether reclaimable
    /// capacity can trust `allocated` instead of falling back to apparent bytes.
    allocated_files: u64,
}

fn timestamp_counts(conn: &Connection, snapshot_id: i64) -> Result<TimestampCounts> {
    let allocated_column = if crate::store::has_entry_column(conn, "allocated")? {
        "allocated"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN atime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN atime IS NOT NULL AND mtime IS NOT NULL
                                   AND atime <= mtime THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mtime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN atime IS NULL AND mtime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN {allocated_column} > 0 THEN 1 ELSE 0 END), 0)
           FROM entry
          WHERE snapshot_id = ?1 AND kind = ?2"
    );
    let counts = conn.query_row(
        &sql,
        params![snapshot_id, KIND_FILE],
        |row| {
            Ok(TimestampCounts {
                files: row.get::<_, i64>(0)?.max(0) as u64,
                atime_missing: row.get::<_, i64>(1)?.max(0) as u64,
                atime_not_after_mtime: row.get::<_, i64>(2)?.max(0) as u64,
                mtime_missing: row.get::<_, i64>(3)?.max(0) as u64,
                both_missing: row.get::<_, i64>(4)?.max(0) as u64,
                allocated_files: row.get::<_, i64>(5)?.max(0) as u64,
            })
        },
    )?;
    Ok(counts)
}

fn assess_atime(meta: &SnapshotMeta, counts: &TimestampCounts) -> AtimeAssessment {
    let mount = detect_mount(Path::new(&meta.root));
    let (mount_point, mount_options) = match mount {
        Some((point, options)) => (Some(point), Some(options)),
        None => (None, None),
    };

    let (reliability, mut reason) = if counts.files == 0 {
        (
            AtimeReliability::NoFiles,
            "the snapshot contains no regular files".to_string(),
        )
    } else if counts.atime_missing == counts.files {
        (
            AtimeReliability::NotRecorded,
            "access time was not recorded for any regular file".to_string(),
        )
    } else if let Some(options) = &mount_options {
        let mounted = |option: &str| {
            options
                .split(',')
                .any(|candidate| candidate.trim() == option)
        };
        let point = mount_point.as_deref().unwrap_or("the snapshot root");

        if mounted("noatime") {
            (
                AtimeReliability::Unreliable,
                format!("{point} is mounted noatime, so reads never update atime"),
            )
        } else if mounted("relatime") {
            (
                AtimeReliability::Unreliable,
                format!(
                    "{point} is mounted relatime, so atime is updated only in limited cases"
                ),
            )
        } else if mounted("lazytime") {
            (
                AtimeReliability::SuspectedUnreliable,
                format!("{point} is mounted lazytime, so atime updates may be delayed"),
            )
        } else if mounted("strictatime") {
            (
                AtimeReliability::Reliable,
                format!("{point} is mounted strictatime"),
            )
        } else if mounted("nodiratime") {
            (
                AtimeReliability::SuspectedUnreliable,
                format!("{point} is mounted nodiratime, so atime updates are limited"),
            )
        } else {
            platform_atime(counts)
        }
    } else {
        platform_atime(counts)
    };

    if counts.atime_missing > 0 && counts.atime_missing < counts.files {
        let _ = write!(
            reason,
            "; atime is missing for {} of {} regular files and those entries fall back to mtime",
            counts.atime_missing, counts.files
        );
    }

    AtimeAssessment {
        reliability,
        reason,
        files_examined: counts.files,
        atime_missing: counts.atime_missing,
        atime_not_after_mtime: counts.atime_not_after_mtime,
        mount_point,
        mount_options,
    }
}

#[cfg(windows)]
fn platform_atime(counts: &TimestampCounts) -> (AtimeReliability, String) {
    let (reliability, mut reason) = heuristic_atime(counts);
    reason.push_str(
        "; on Windows, last-access updates are deferred and may be disabled system-wide \
         (NtfsDisableLastAccessUpdate)",
    );
    (reliability, reason)
}

#[cfg(not(windows))]
fn platform_atime(counts: &TimestampCounts) -> (AtimeReliability, String) {
    heuristic_atime(counts)
}

fn heuristic_atime(counts: &TimestampCounts) -> (AtimeReliability, String) {
    let not_after = counts.atime_not_after_mtime as f64 / counts.files as f64;

    if counts.files < 100 {
        return (
            AtimeReliability::Reliable,
            format!(
                "atime is recorded for all {} regular files; the sample is too small to \
                 judge whether the filesystem updates it",
                counts.files
            ),
        );
    }

    // A never-read tree legitimately has atime == mtime, but a 90%+ share is
    // also the signature of disabled access-time updates. Fall back to mtime
    // and say why; mtime is the conservative choice for cleanup decisions.
    if not_after >= 0.90 {
        (
            AtimeReliability::SuspectedUnreliable,
            format!(
                "atime was not after mtime for {:.1}% of {} regular files, which suggests \
                 atime updates are disabled or the tree is never read",
                not_after * 100.0,
                counts.files
            ),
        )
    } else {
        (
            AtimeReliability::Reliable,
            format!(
                "atime is later than mtime for {:.1}% of {} regular files",
                (1.0 - not_after) * 100.0,
                counts.files
            ),
        )
    }
}

/// Find the mount point and options governing `root`, on platforms that expose
/// a mount table. Other platforms rely on the atime-vs-mtime heuristic.
#[cfg(target_os = "linux")]
fn detect_mount(root: &Path) -> Option<(String, String)> {
    use std::path::PathBuf;

    let root = std::fs::canonicalize(root).ok()?;
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    let mut best: Option<(PathBuf, String)> = None;

    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(_fstype) = fields.next() else {
            continue;
        };
        let Some(options) = fields.next() else {
            continue;
        };

        let decoded = unescape_mount_field(mount_point);
        let mount_path = PathBuf::from(&decoded);
        let canonical = std::fs::canonicalize(&mount_path).unwrap_or(mount_path);
        if root == canonical || root.starts_with(&canonical) {
            let longer = best
                .as_ref()
                .map_or(true, |(existing, _)| canonical.as_os_str().len() > existing.as_os_str().len());
            if longer {
                best = Some((canonical, options.to_string()));
            }
        }
    }

    best.map(|(path, options)| (path.to_string_lossy().into_owned(), options))
}

/// macOS exposes the mount table through `getmntinfo`. Only the flags relevant
/// to access times are mapped to option names; the report only needs to know
/// whether the mount disables atime updates.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn detect_mount(root: &Path) -> Option<(String, String)> {
    use std::ffi::CStr;
    use std::path::PathBuf;

    let root = std::fs::canonicalize(root).ok()?;
    let mut buffer: *mut libc::statfs = std::ptr::null_mut();
    let count = unsafe { libc::getmntinfo(&mut buffer, libc::MNT_NOWAIT) };
    if count <= 0 || buffer.is_null() {
        return None;
    }
    let mounts = unsafe { std::slice::from_raw_parts(buffer, count as usize) };
    let mut best: Option<(PathBuf, String)> = None;

    for mount in mounts {
        let point = unsafe { CStr::from_ptr(mount.f_mntonname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let mount_path = PathBuf::from(point);
        let canonical = std::fs::canonicalize(&mount_path).unwrap_or(mount_path);
        if root != canonical && !root.starts_with(&canonical) {
            continue;
        }
        let options = if (mount.f_flags & libc::MNT_NOATIME as u32) != 0 {
            "noatime".to_string()
        } else {
            String::new()
        };
        let longer = best
            .as_ref()
            .map_or(true, |(existing, _)| {
                canonical.as_os_str().len() > existing.as_os_str().len()
            });
        if longer {
            best = Some((canonical, options));
        }
    }

    best.map(|(path, options)| (path.to_string_lossy().into_owned(), options))
}

/// Windows has no mount-option table equivalent to Unix flags; last-access
/// behavior is global (and often disabled). The assessment documents that in
/// its reason and relies on the atime/mtime heuristic.
#[cfg(windows)]
fn detect_mount(_root: &Path) -> Option<(String, String)> {
    None
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn detect_mount(_root: &Path) -> Option<(String, String)> {
    None
}

#[cfg(target_os = "linux")]
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = std::str::from_utf8(&bytes[index + 1..index + 4]).unwrap_or("");
            if let Ok(value) = u8::from_str_radix(digits, 8) {
                out.push(value);
                index += 4;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn threshold_label(threshold_seconds: i64) -> String {
    let days = threshold_seconds as f64 / SECONDS_PER_DAY as f64;
    if (days.fract()).abs() < f64::EPSILON {
        format!("{}d", days as u64)
    } else {
        format!("{days:.1}d")
    }
}

fn atime_reliability_label(reliability: AtimeReliability) -> &'static str {
    match reliability {
        AtimeReliability::Reliable => "reliable",
        AtimeReliability::SuspectedUnreliable => "suspected unreliable",
        AtimeReliability::Unreliable => "unreliable",
        AtimeReliability::NotRecorded => "not recorded",
        AtimeReliability::NoFiles => "not applicable",
    }
}

/// Totals per team, used by the terminal and HTML summaries. Owners without a
/// team are grouped under `unassigned`.
fn team_totals(report: &StaleReport) -> Vec<(String, u64, u64)> {
    let mut teams: HashMap<String, (u64, u64)> = HashMap::new();
    for owner in &report.owners {
        let entry = teams
            .entry(
                owner
                    .team
                    .clone()
                    .unwrap_or_else(|| "unassigned".to_string()),
            )
            .or_insert((0, 0));
        entry.0 = entry
            .0
            .saturating_add(reclaimable_owner(owner, report.allocated_available));
        entry.1 = entry.1.saturating_add(owner.files);
    }

    let mut teams: Vec<(String, u64, u64)> = teams
        .into_iter()
        .map(|(team, (bytes, files))| (team, bytes, files))
        .collect();
    teams.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    teams
}

/// Render the human-readable report.
pub fn render_terminal(report: &StaleReport, top_owners: usize, top_dirs: usize) -> String {
    let mut out = String::new();
    let threshold = threshold_label(report.threshold_seconds);

    let _ = writeln!(
        out,
        "snapshot #{}  root={}  scanned_at={}",
        report.snapshot_id, report.root, report.scanned_at
    );
    let _ = writeln!(
        out,
        "stale threshold: {threshold} ({}s), evaluated at scan time",
        report.threshold_seconds
    );
    let _ = writeln!(
        out,
        "time field: {}{}",
        report.time_field.as_str(),
        if report.time_field_explicit {
            " (explicit)"
        } else {
            ""
        }
    );

    let atime_label = atime_reliability_label(report.atime.reliability);
    let _ = writeln!(out, "atime: {atime_label} ({})", report.atime.reason);

    if report.time_field == TimeField::Mtime
        && !report.time_field_explicit
        && report.atime.reliability != AtimeReliability::Reliable
    {
        let _ = writeln!(
            out,
            "  using mtime for staleness; this report does not silently trust atime"
        );
    }
    if report.time_field == TimeField::Atime
        && report.time_field_explicit
        && report.atime.reliability != AtimeReliability::Reliable
    {
        let _ = writeln!(
            out,
            "  using atime despite the warning above because --time-field atime was requested"
        );
    }
    if report.time_field == TimeField::Atime && report.time_fallback_entries > 0 {
        let _ = writeln!(
            out,
            "  {} stale entries had no atime and used mtime instead",
            report.time_fallback_entries
        );
    }
    if report.unknown_timestamps > 0 {
        let _ = writeln!(
            out,
            "  {} regular files had no usable timestamp and were excluded",
            report.unknown_timestamps
        );
    }

    if report.allocated_available {
        let _ = writeln!(
            out,
            "reclaimable: {} allocated ({} apparent) across {}",
            human_bytes(report.reclaimable_bytes()),
            human_bytes(report.apparent_bytes),
            files_label(report.files)
        );
    } else {
        let _ = writeln!(
            out,
            "reclaimable: {} apparent (allocated size not recorded in this snapshot) \
             across {}",
            human_bytes(report.reclaimable_bytes()),
            files_label(report.files)
        );
    }

    if report.files == 0 {
        let _ = writeln!(out, "no stale files found");
        return out;
    }

    if report.owners.iter().any(|owner| owner.team.is_some()) {
        let _ = writeln!(out, "\nteams:");
        for (team, bytes, files) in team_totals(report) {
            let _ = writeln!(
                out,
                "  {:<24}  {:>10}  {}",
                team,
                human_bytes(bytes),
                files_label(files)
            );
        }
    }

    let owner_limit = limit(top_owners, report.owners.len());
    for owner in report.owners.iter().take(owner_limit) {
        let label = if owner.is_resolved() {
            owner.label()
        } else if owner.uid.is_some() || owner.sid.is_some() {
            format!("{} [unresolved]", owner.label())
        } else {
            "unknown owner".to_string()
        };
        let uid = owner
            .uid
            .map(|uid| format!(" (uid {uid})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "\n{label}{uid}  {}  {}",
            human_bytes(reclaimable_owner(owner, report.allocated_available)),
            files_label(owner.files)
        );

        let dir_limit = limit(top_dirs, owner.dirs.len());
        for dir in owner.dirs.iter().take(dir_limit) {
            let _ = writeln!(
                out,
                "  {:<32}  {:>10}  {}",
                dir.path,
                human_bytes(reclaimable(dir, report.allocated_available)),
                files_label(dir.files)
            );
        }
        if dir_limit < owner.dirs.len() {
            let _ = writeln!(
                out,
                "  ... {} more directories (use --top-dirs 0 for all)",
                owner.dirs.len() - dir_limit
            );
        }
    }

    if owner_limit < report.owners.len() {
        let _ = writeln!(
            out,
            "\n... {} more owners (use --top 0 for all)",
            report.owners.len() - owner_limit
        );
    }

    out
}

fn limit(top: usize, total: usize) -> usize {
    if top == 0 {
        total
    } else {
        top.min(total)
    }
}

fn files_label(files: u64) -> String {
    if files == 1 {
        "1 file".to_string()
    } else {
        format!("{files} files")
    }
}

/// Quote a CSV text field and neutralize spreadsheet formula prefixes.
fn csv_text_field(value: &str) -> String {
    let dangerous = matches!(
        value.trim_start().chars().next(),
        Some('=' | '+' | '-' | '@')
    );
    if dangerous {
        csv_field(&format!("'{value}"))
    } else {
        csv_field(value)
    }
}

/// Render one CSV row per `(owner, top-level directory)` group. Metadata and
/// atime warnings go to stderr in the CLI so stdout stays machine-readable.
pub fn render_csv(report: &StaleReport) -> String {
    let mut out = String::from(
        "owner,uid,resolved,top_dir,files,apparent_bytes,allocated_bytes,team\n",
    );

    for owner in &report.owners {
        let uid = owner.uid.map(|uid| uid.to_string()).unwrap_or_default();
        let team = owner.team.as_deref().unwrap_or("");
        for dir in &owner.dirs {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{}",
                csv_text_field(&owner.account_label()),
                uid,
                if owner.is_resolved() { 1 } else { 0 },
                csv_text_field(&dir.path),
                dir.files,
                dir.apparent_bytes,
                dir.allocated_bytes,
                csv_text_field(team),
            );
        }
    }

    out
}

const HTML_STYLE: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --fg: #1f2933;
  --muted: #62717f;
  --border: #d8e0e7;
  --accent: #0b6e99;
  --accent-soft: #e3f2f9;
  --danger: #a4321f;
  --danger-soft: #fdecea;
  --warning: #8a5a00;
  --warning-soft: #fff6dd;
  --ok: #1f6b3a;
  --ok-soft: #e7f6ec;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #11171d;
    --surface: #18212a;
    --surface-alt: #1e2933;
    --fg: #e7edf3;
    --muted: #9babb9;
    --border: #2d3d4b;
    --accent: #63b8dd;
    --accent-soft: #173442;
    --danger: #ff9b86;
    --danger-soft: #3a1d17;
    --warning: #f2c76b;
    --warning-soft: #362c14;
    --ok: #7fd39b;
    --ok-soft: #16301f;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
main { max-width: 1080px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
h1 { margin: 0 0 0.25rem; font-size: 1.65rem; letter-spacing: -0.01em; }
h2 { margin: 2.25rem 0 0.75rem; font-size: 1.15rem; }
h3 { margin: 0; font-size: 1.05rem; font-weight: 600; }
.meta { margin: 0; color: var(--muted); font-size: 0.92rem; overflow-wrap: anywhere; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.92em; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 0.9rem; margin: 1.5rem 0 1rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 0.9rem 1rem; display: flex; flex-direction: column; gap: 0.15rem; }
.card.primary { background: var(--accent-soft); border-color: transparent; }
.card-label { color: var(--muted); font-size: 0.78rem; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; }
.card-value { font-size: 1.45rem; font-weight: 650; font-variant-numeric: tabular-nums; }
.card-note { color: var(--muted); font-size: 0.82rem; }
.notice { border-radius: 9px; padding: 0.8rem 1rem; margin: 1rem 0; border: 1px solid transparent; font-size: 0.92rem; }
.notice-warning { background: var(--warning-soft); border-color: color-mix(in srgb, var(--warning) 25%, transparent); }
.notice-danger { background: var(--danger-soft); border-color: color-mix(in srgb, var(--danger) 25%, transparent); }
.notice-ok { background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 25%, transparent); }
.notice-info { background: var(--surface-alt); border-color: var(--border); }
.notice strong { display: block; margin-bottom: 0.15rem; }
.owner { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.1rem; margin-bottom: 0.9rem; }
.owner-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 0.5rem 0.8rem; margin-bottom: 0.65rem; }
.owner-total { margin-left: auto; font-variant-numeric: tabular-nums; color: var(--muted); }
.pill { display: inline-block; border-radius: 999px; padding: 0.08rem 0.55rem; font-size: 0.76rem; font-weight: 600; }
.pill-team { background: var(--accent-soft); color: var(--accent); }
.pill-warn { background: var(--warning-soft); color: var(--warning); }
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { text-align: left; padding: 0.5rem 0.6rem; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-size: 0.78rem; letter-spacing: 0.03em; text-transform: uppercase; font-weight: 600; }
tbody tr:last-child td { border-bottom: 0; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }
.more { color: var(--muted); font-size: 0.86rem; margin: 0.45rem 0 0; }
.teams { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }
"#;

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format a Unix timestamp as UTC. The report has no timezone database
/// dependency, so UTC is stated explicitly rather than guessed.
fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let within_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = within_day / 3_600;
    let minute = (within_day % 3_600) / 60;
    let second = within_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Convert a count of days since 1970-01-01 to a civil date. Implements the
/// days-to-civil algorithm from Howard Hinnant's chrono-compatible formulas.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097; // [0, 146096]
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Render a self-contained static HTML report. Styles are inline and there are
/// no external assets, so the file works offline and can be published as-is.
pub fn render_html(report: &StaleReport, top_owners: usize, top_dirs: usize) -> String {
    let mut out = String::new();
    let threshold = threshold_label(report.threshold_seconds);
    let atime_label = atime_reliability_label(report.atime.reliability);
    let reclaimable_total = report.reclaimable_bytes();

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(
        out,
        "<title>DiskDelta stale report — {}</title>",
        html_escape(&report.root)
    );
    out.push_str("<style>");
    out.push_str(HTML_STYLE);
    out.push_str("</style>\n</head>\n<body>\n<main>\n");

    out.push_str("<header>\n<h1>Stale data report</h1>\n");
    let _ = writeln!(
        out,
        "<p class=\"meta\">snapshot #{} · root <code>{}</code> · scanned {}</p>",
        report.snapshot_id,
        html_escape(&report.root),
        format_utc(report.scanned_at)
    );
    out.push_str("</header>\n");

    out.push_str("<section class=\"cards\" aria-label=\"Summary\">\n");
    let reclaimable_note = if report.allocated_available {
        "allocated bytes"
    } else {
        "apparent bytes (allocated size not recorded)"
    };
    let _ = writeln!(
        out,
        "<div class=\"card primary\"><span class=\"card-label\">Reclaimable</span>\
         <span class=\"card-value\" title=\"{} bytes\">{}</span>\
         <span class=\"card-note\">{reclaimable_note}</span></div>",
        reclaimable_total,
        html_escape(&human_bytes(reclaimable_total))
    );
    let _ = writeln!(
        out,
        "<div class=\"card\"><span class=\"card-label\">Stale files</span>\
         <span class=\"card-value\">{}</span>\
         <span class=\"card-note\">regular files only</span></div>",
        format_count(report.files)
    );
    let _ = writeln!(
        out,
        "<div class=\"card\"><span class=\"card-label\">Threshold</span>\
         <span class=\"card-value\">{}</span>\
         <span class=\"card-note\">evaluated at scan time</span></div>",
        html_escape(&threshold)
    );
    let field_note = if report.time_field_explicit {
        "explicitly selected"
    } else {
        "chosen automatically"
    };
    let _ = writeln!(
        out,
        "<div class=\"card\"><span class=\"card-label\">Time field</span>\
         <span class=\"card-value\">{}</span>\
         <span class=\"card-note\">atime {} · {field_note}</span></div>",
        report.time_field.as_str(),
        html_escape(atime_label)
    );
    out.push_str("</section>\n");

    let _ = writeln!(
        out,
        "<div class=\"notice notice-info\"><strong>Apparent size</strong>\
         The stale files total {} apparent; reclaimable capacity uses {}.</div>",
        html_escape(&human_bytes(report.apparent_bytes)),
        if report.allocated_available {
            "allocated bytes, which reflects the blocks actually freed"
        } else {
            "apparent bytes because this snapshot has no allocated sizes"
        }
    );

    if !matches!(
        report.atime.reliability,
        AtimeReliability::Reliable | AtimeReliability::NoFiles
    ) {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-warning\"><strong>Access times are {atime_label}</strong>{}</div>",
            html_escape(&report.atime.reason)
        );
        if report.time_field == TimeField::Mtime && !report.time_field_explicit {
            out.push_str(
                "<div class=\"notice notice-info\">This report uses <strong style=\"display:inline\">mtime</strong> \
                 for staleness instead of atime, because atime cannot be trusted here.</div>\n",
            );
        } else if report.time_field == TimeField::Atime && report.time_field_explicit {
            out.push_str(
                "<div class=\"notice notice-warning\">atime was forced with --time-field, so this report \
                 uses it despite the warning above.</div>\n",
            );
        }
    }

    if report.time_field == TimeField::Atime && report.time_fallback_entries > 0 {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-info\">{} stale entries had no atime and used mtime instead.</div>",
            format_count(report.time_fallback_entries)
        );
    }
    if report.unknown_timestamps > 0 {
        let _ = writeln!(
            out,
            "<div class=\"notice notice-info\">{} regular files had no usable timestamp and were excluded.</div>",
            format_count(report.unknown_timestamps)
        );
    }

    if report.files == 0 {
        out.push_str(
            "<div class=\"notice notice-ok\"><strong>No stale files found</strong>\
             No regular file matched this threshold.</div>\n",
        );
        out.push_str(
            "<footer>Generated by DiskDelta. Staleness is measured at the snapshot's scan time. \
             Only regular files are counted.</footer>\n</main>\n</body>\n</html>\n",
        );
        return out;
    }

    if report.owners.iter().any(|owner| owner.team.is_some()) {
        out.push_str("<h2>Teams</h2>\n<div class=\"teams\">\n<table>\n<thead><tr>");
        out.push_str("<th scope=\"col\">Team</th><th scope=\"col\" class=\"num\">Reclaimable</th>");
        out.push_str("<th scope=\"col\" class=\"num\">Files</th></tr></thead>\n<tbody>\n");
        for (team, bytes, files) in team_totals(report) {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td class=\"num\" title=\"{} bytes\">{}</td><td class=\"num\">{}</td></tr>",
                html_escape(&team),
                bytes,
                html_escape(&human_bytes(bytes)),
                format_count(files)
            );
        }
        out.push_str("</tbody>\n</table>\n</div>\n");
    }

    out.push_str("<h2>Owners</h2>\n");
    let owner_limit = limit(top_owners, report.owners.len());
    for owner in report.owners.iter().take(owner_limit) {
        let label = if owner.is_resolved() {
            owner.label()
        } else if owner.uid.is_some() || owner.sid.is_some() {
            format!("{} [unresolved]", owner.label())
        } else {
            "unknown owner".to_string()
        };
        let owner_bytes = reclaimable_owner(owner, report.allocated_available);

        out.push_str("<article class=\"owner\">\n<div class=\"owner-head\">\n");
        let _ = writeln!(out, "<h3>{}</h3>", html_escape(&label));
        if let Some(team) = &owner.team {
            let _ = writeln!(out, "<span class=\"pill pill-team\">{}</span>", html_escape(team));
        }
        if !owner.is_resolved() && (owner.uid.is_some() || owner.sid.is_some()) {
            out.push_str("<span class=\"pill pill-warn\">unresolved</span>\n");
        }
        if let Some(uid) = owner.uid {
            let _ = writeln!(out, "<span class=\"muted\">uid {uid}</span>");
        } else if let Some(sid) = &owner.sid {
            let _ = writeln!(
                out,
                "<span class=\"muted\"><code>{}</code></span>",
                html_escape(sid)
            );
        }
        let _ = writeln!(
            out,
            "<span class=\"owner-total\" title=\"{} bytes\">{} · {}</span>",
            owner_bytes,
            html_escape(&human_bytes(owner_bytes)),
            files_label(owner.files)
        );
        out.push_str("</div>\n<table>\n<thead><tr>");
        out.push_str("<th scope=\"col\">Top-level directory</th>");
        out.push_str("<th scope=\"col\" class=\"num\">Reclaimable</th>");
        out.push_str("<th scope=\"col\" class=\"num\">Files</th>");
        out.push_str("<th scope=\"col\" class=\"num\">Apparent</th>");
        out.push_str("</tr></thead>\n<tbody>\n");

        let dir_limit = limit(top_dirs, owner.dirs.len());
        for dir in owner.dirs.iter().take(dir_limit) {
            let dir_bytes = reclaimable(dir, report.allocated_available);
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td>\
                 <td class=\"num\" title=\"{} bytes\">{}</td>\
                 <td class=\"num\">{}</td>\
                 <td class=\"num muted\" title=\"{} bytes\">{}</td></tr>",
                html_escape(&dir.path),
                dir_bytes,
                html_escape(&human_bytes(dir_bytes)),
                format_count(dir.files),
                dir.apparent_bytes,
                html_escape(&human_bytes(dir.apparent_bytes))
            );
        }
        out.push_str("</tbody>\n</table>\n");
        if dir_limit < owner.dirs.len() {
            let _ = writeln!(
                out,
                "<p class=\"more\">{} more directories are hidden; raise --top-dirs to include them.</p>",
                format_count((owner.dirs.len() - dir_limit) as u64)
            );
        }
        out.push_str("</article>\n");
    }

    if owner_limit < report.owners.len() {
        let _ = writeln!(
            out,
            "<p class=\"more\">{} more owners are hidden; raise --top to include them.</p>",
            format_count((report.owners.len() - owner_limit) as u64)
        );
    }

    out.push_str(
        "<footer>Generated by DiskDelta. Staleness is measured at the snapshot's scan time. \
         Only regular files are counted, and unresolved owners keep their numeric identity so \
         orphaned data stays visible.</footer>\n</main>\n</body>\n</html>\n",
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self, NewSnapshot};

    const SCANNED_AT: i64 = 1_600_000_000;
    const YEAR: i64 = 365 * 86_400;

    fn make_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        store::configure_write(&conn).unwrap();
        store::ensure_schema(&conn).unwrap();
        conn
    }

    fn make_snapshot(conn: &Connection, total_allocated: u64) -> i64 {
        let tx = conn.unchecked_transaction().unwrap();
        let id = store::insert_snapshot(
            &tx,
            &NewSnapshot {
                root: "/data",
                scanned_at: SCANNED_AT,
                host: Some("test"),
                tool_version: "test",
                scan_options: None,
            ntfs_state: None,
            },
        )
        .unwrap();
        store::finish_snapshot(&tx, id, 1, 0, 0, total_allocated, 0).unwrap();
        tx.commit().unwrap();
        id
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_file(
        conn: &Connection,
        snapshot_id: i64,
        path: &str,
        size: u64,
        allocated: u64,
        mtime: Option<i64>,
        atime: Option<i64>,
        uid: Option<u32>,
    ) {
        conn.execute(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
            params![
                snapshot_id,
                path,
                KIND_FILE,
                size as i64,
                allocated as i64,
                mtime,
                atime,
                uid,
            ],
        )
        .unwrap();
    }

    fn old() -> i64 {
        SCANNED_AT - YEAR - 1
    }

    fn fresh() -> i64 {
        SCANNED_AT - 1
    }

    #[test]
    fn groups_stale_files_by_owner_then_top_level_directory() {
        let conn = make_db();
        let id = make_snapshot(&conn, 2_900);

        insert_file(&conn, id, "data/a.bin", 1_000, 800, Some(old()), Some(old()), Some(1000));
        insert_file(&conn, id, "data/b.bin", 500, 400, Some(old()), Some(old()), Some(1000));
        insert_file(&conn, id, "other/c.bin", 100, 100, Some(old()), Some(old()), Some(1000));
        insert_file(&conn, id, "recent.bin", 9_999, 9_999, Some(fresh()), Some(fresh()), Some(1000));
        insert_file(&conn, id, "data/d.bin", 2_000, 1_600, Some(old()), Some(old()), Some(1001));

        let options = StaleOptions {
            threshold_seconds: YEAR,
            time_field: Some(TimeField::Mtime),
        };
        let report = compute(&conn, &store::read_snapshot(&conn, Some(id)).unwrap(), &options).unwrap();

        assert_eq!(report.files, 4);
        assert_eq!(report.apparent_bytes, 3_600);
        assert_eq!(report.allocated_bytes, 2_900);
        assert_eq!(report.reclaimable_bytes(), 2_900);
        assert!(report.allocated_available);
        assert_eq!(report.owners.len(), 2);

        let alice = report
            .owners
            .iter()
            .find(|owner| owner.uid == Some(1000))
            .unwrap();
        assert_eq!(alice.files, 3);
        assert_eq!(alice.apparent_bytes, 1_600);
        assert_eq!(alice.allocated_bytes, 1_300);
        assert_eq!(alice.dirs.len(), 2);
        assert_eq!(alice.dirs[0].path, "data");
        assert_eq!(alice.dirs[0].files, 2);
        assert_eq!(alice.dirs[0].allocated_bytes, 1_200);
        assert_eq!(alice.dirs[1].path, "other");

        let bob = report
            .owners
            .iter()
            .find(|owner| owner.uid == Some(1001))
            .unwrap();
        assert_eq!(bob.files, 1);
        assert_eq!(bob.dirs[0].path, "data");
    }

    #[test]
    fn atime_is_used_with_mtime_fallback_for_missing_values() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);

        // Stale by atime.
        insert_file(&conn, id, "read-long-ago.bin", 100, 0, Some(fresh()), Some(old()), Some(1000));
        // Stale only via the missing-atime fallback to mtime.
        insert_file(&conn, id, "never-statted.bin", 200, 0, Some(old()), None, Some(1000));
        // Fresh by atime even though mtime is old.
        insert_file(&conn, id, "touched.bin", 300, 0, Some(old()), Some(fresh()), Some(1000));
        // No timestamps at all.
        insert_file(&conn, id, "untimed.bin", 400, 0, None, None, Some(1000));

        let options = StaleOptions {
            threshold_seconds: YEAR,
            time_field: Some(TimeField::Atime),
        };
        let report = compute(&conn, &store::read_snapshot(&conn, Some(id)).unwrap(), &options).unwrap();

        assert_eq!(report.time_field, TimeField::Atime);
        assert_eq!(report.files, 2);
        assert_eq!(report.apparent_bytes, 300);
        assert_eq!(report.time_fallback_entries, 1);
        assert_eq!(report.unknown_timestamps, 1);
        assert_eq!(report.reclaimable_bytes(), 300);
        assert!(!report.allocated_available);
    }

    #[test]
    fn missing_atime_falls_back_to_mtime_by_default() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        insert_file(&conn, id, "old.bin", 100, 0, Some(old()), None, Some(1000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions::default(),
        )
        .unwrap();

        assert_eq!(report.atime.reliability, AtimeReliability::NotRecorded);
        assert_eq!(report.time_field, TimeField::Mtime);
        assert!(!report.time_field_explicit);
        assert_eq!(report.files, 1);
    }

    #[test]
    fn explicit_time_field_overrides_the_assessment() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        // Only mtime is old; forcing atime must not classify this file as stale.
        insert_file(&conn, id, "fresh-atime.bin", 100, 0, Some(old()), Some(fresh()), Some(1000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Atime),
            },
        )
        .unwrap();

        assert!(report.time_field_explicit);
        assert_eq!(report.files, 0);
        assert_eq!(report.owners.len(), 0);
    }

    #[test]
    fn atime_heuristic_falls_back_to_mtime_when_updates_look_disabled() {
        let conn = make_db();
        let id = make_snapshot(&conn, 1_000);
        for index in 0..100 {
            // atime == mtime for every file is the signature of disabled
            // access-time updates (or a tree that is never read).
            insert_file(
                &conn,
                id,
                &format!("data/f{index:03}.bin"),
                10,
                10,
                Some(old()),
                Some(old()),
                Some(1000),
            );
        }

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions::default(),
        )
        .unwrap();

        assert_eq!(
            report.atime.reliability,
            AtimeReliability::SuspectedUnreliable
        );
        assert_eq!(report.time_field, TimeField::Mtime);
        assert!(!report.time_field_explicit);
        assert_eq!(report.files, 100);
    }

    #[test]
    fn atime_heuristic_keeps_atime_when_reads_advance_it() {
        let conn = make_db();
        let id = make_snapshot(&conn, 1_000);
        for index in 0..100 {
            // Recently read files have atime later than mtime.
            insert_file(
                &conn,
                id,
                &format!("data/f{index:03}.bin"),
                10,
                10,
                Some(old()),
                Some(fresh()),
                Some(1000),
            );
        }

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions::default(),
        )
        .unwrap();

        assert_eq!(report.atime.reliability, AtimeReliability::Reliable);
        assert_eq!(report.time_field, TimeField::Atime);
        // Fresh atimes mean these old-mtime files are not stale.
        assert_eq!(report.files, 0);
    }

    #[test]
    fn files_directly_under_the_root_group_under_dot() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        insert_file(&conn, id, "root.bin", 10, 0, Some(old()), Some(old()), Some(1000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();

        assert_eq!(report.owners[0].dirs[0].path, ".");
    }

    #[test]
    fn unresolved_owners_get_their_own_group() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        insert_file(&conn, id, "a.bin", 10, 0, Some(old()), Some(old()), Some(4_000_000_000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();

        assert_eq!(report.owners.len(), 1);
        assert_eq!(report.owners[0].uid, Some(4_000_000_000));
        assert!(!report.owners[0].is_resolved());
        assert_eq!(report.owners[0].label(), "uid:4000000000");
    }

    #[test]
    fn csv_and_terminal_output_include_groups_and_warnings() {
        let conn = make_db();
        let id = make_snapshot(&conn, 500);
        insert_file(&conn, id, "data/one.bin", 1_000, 500, Some(old()), None, Some(1000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions::default(),
        )
        .unwrap();

        let csv = render_csv(&report);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "owner,uid,resolved,top_dir,files,apparent_bytes,allocated_bytes,team"
        );
        assert!(lines[1].contains("data,1,1000,500"), "{csv}");

        let terminal = render_terminal(&report, 20, 20);
        assert!(terminal.contains("atime: not recorded"), "{terminal}");
        assert!(
            terminal.contains("using mtime for staleness"),
            "{terminal}"
        );
        assert!(terminal.contains("reclaimable: 500 B allocated"), "{terminal}");
        assert!(terminal.contains("data"), "{terminal}");
    }

    #[test]
    fn reads_version_4_snapshots_without_a_sid_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
                 id              INTEGER PRIMARY KEY,
                 root            TEXT NOT NULL,
                 scanned_at      INTEGER NOT NULL,
                 host            TEXT,
                 tool_version    TEXT NOT NULL,
                 duration_ms     INTEGER NOT NULL,
                 entry_count     INTEGER NOT NULL,
                 total_bytes     INTEGER NOT NULL,
                 total_allocated INTEGER NOT NULL DEFAULT 0,
                 error_count     INTEGER NOT NULL,
                 scan_options    TEXT
             );
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 allocated   INTEGER NOT NULL DEFAULT 0,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, total_allocated, error_count)
             VALUES (1, '/data', 1600000000, NULL, 'test', 0, 1, 100, 100, 0);
             INSERT INTO entry
                 (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid)
             VALUES (1, 'old.bin', 0, 100, 100, 1500000000, 1500000000, 1000, 1000);
             PRAGMA user_version = 4;",
        )
        .unwrap();

        let meta = store::read_snapshot(&conn, None).unwrap();
        let report = compute(
            &conn,
            &meta,
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();

        assert_eq!(report.files, 1);
        assert_eq!(report.apparent_bytes, 100);
        assert_eq!(report.owners[0].sid, None);
    }

    #[test]
    fn reads_version_2_snapshots_without_allocated_column() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE snapshot (
                 id           INTEGER PRIMARY KEY,
                 root         TEXT NOT NULL,
                 scanned_at   INTEGER NOT NULL,
                 host         TEXT,
                 tool_version TEXT NOT NULL,
                 duration_ms  INTEGER NOT NULL,
                 entry_count  INTEGER NOT NULL,
                 total_bytes  INTEGER NOT NULL,
                 error_count  INTEGER NOT NULL
             );
             CREATE TABLE entry (
                 snapshot_id INTEGER NOT NULL,
                 path        TEXT NOT NULL,
                 kind        INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 mtime       INTEGER,
                 atime       INTEGER,
                 uid         INTEGER,
                 gid         INTEGER
             );
             INSERT INTO snapshot
                 (id, root, scanned_at, host, tool_version, duration_ms,
                  entry_count, total_bytes, error_count)
             VALUES (1, '/data', 1600000000, NULL, 'test', 0, 1, 100, 0);
             INSERT INTO entry
                 (snapshot_id, path, kind, size, mtime, atime, uid, gid)
             VALUES (1, 'old.bin', 0, 100, 1500000000, 1500000000, 1000, 1000);
             PRAGMA user_version = 2;",
        )
        .unwrap();

        let meta = store::read_snapshot(&conn, None).unwrap();
        let report = compute(
            &conn,
            &meta,
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();

        assert_eq!(report.files, 1);
        assert_eq!(report.apparent_bytes, 100);
        assert_eq!(report.allocated_bytes, 0);
        assert!(!report.allocated_available);
        assert_eq!(report.reclaimable_bytes(), 100);
        assert_eq!(report.owners[0].sid, None);
    }

    #[test]
    fn csv_neutralizes_spreadsheet_formula_prefixes() {
        let conn = make_db();
        let id = make_snapshot(&conn, 1_000);
        insert_file(
            &conn,
            id,
            "=danger,inc/old.bin",
            100,
            100,
            Some(old()),
            Some(old()),
            Some(4_000_000_000),
        );
        insert_file(
            &conn,
            id,
            "@other/old.bin",
            50,
            50,
            Some(old()),
            Some(old()),
            Some(4_000_000_001),
        );

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();
        let csv = render_csv(&report);
        assert!(csv.contains("\"'=danger,inc\""), "{csv}");
        assert!(csv.contains(",'@other,"), "{csv}");
        assert!(!csv.contains(",=danger"), "{csv}");
        assert!(!csv.contains(",@other"), "{csv}");
    }

    #[test]
    fn zero_threshold_is_rejected() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        let result = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: 0,
                time_field: None,
            },
        );
        assert!(result.is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_fields_are_unescaped() {
        assert_eq!(unescape_mount_field("/data\\040share"), "/data share");
        assert_eq!(unescape_mount_field("/plain"), "/plain");
    }

    #[test]
    fn html_report_is_self_contained_and_escapes_untrusted_text() {
        let conn = make_db();
        let id = make_snapshot(&conn, 500);

        // A SID and a path are both attacker-controlled inputs from the scanned
        // tree, so the HTML reporter must escape them.
        conn.execute(
            "INSERT INTO entry
                 (snapshot_id, path, kind, size, allocated, mtime, atime, uid, gid, sid)
             VALUES (?1, ?2, ?3, 1000, 500, ?4, ?4, NULL, NULL, ?5)",
            params![
                id,
                "<b>/old.bin",
                KIND_FILE,
                old(),
                "S-1-5-21-<script>alert(1)</script>"
            ],
        )
        .unwrap();

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();
        let html = render_html(&report, 20, 20);

        assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
        assert!(html.contains("<style>"), "{html}");
        assert!(!html.contains("<script"), "untrusted markup leaked: {html}");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{html}");
        assert!(html.contains("<code>&lt;b&gt;</code>"), "{html}");
        assert!(html.contains("Reclaimable"), "{html}");
        assert!(html.contains("2020-09-13 12:26:40 UTC"), "{html}");
        assert!(html.contains("atime reliable · explicitly selected"), "{html}");
        assert!(html.contains("500 B"), "{html}");
    }

    #[test]
    fn html_report_shows_team_summary_and_owner_sections() {
        let conn = make_db();
        let id = make_snapshot(&conn, 2_000);
        // Use a UID that does not resolve in the system account database on
        // any platform, so the owner label is deterministic across CI runners.
        let uid = 4_000_000_000;
        insert_file(&conn, id, "finance/old.bin", 1_000, 1_000, Some(old()), Some(old()), Some(uid));
        insert_file(&conn, id, "exports/old.bin", 1_000, 1_000, Some(old()), Some(old()), Some(uid));

        let mut cache = OwnerCache::new();
        cache.set_team_map(crate::owners::TeamMap::parse("uid:4000000000 = Finance\n").unwrap());
        let report = compute_with_cache(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
            &mut cache,
        )
        .unwrap();
        let html = render_html(&report, 20, 20);

        assert!(html.contains("<h2>Teams</h2>"), "{html}");
        assert!(html.contains("<td>Finance</td>"), "{html}");
        assert!(html.contains("Finance: uid:4000000000"), "{html}");
        assert!(html.contains("pill-team"), "{html}");
        assert!(html.contains("<code>finance</code>"), "{html}");
        assert!(html.contains("<code>exports</code>"), "{html}");
    }

    #[test]
    fn html_report_handles_an_empty_result_and_generic_helpers() {
        let conn = make_db();
        let id = make_snapshot(&conn, 0);
        insert_file(&conn, id, "fresh.bin", 10, 0, Some(fresh()), Some(fresh()), Some(1000));

        let report = compute(
            &conn,
            &store::read_snapshot(&conn, Some(id)).unwrap(),
            &StaleOptions {
                threshold_seconds: YEAR,
                time_field: Some(TimeField::Mtime),
            },
        )
        .unwrap();
        let html = render_html(&report, 20, 20);
        assert!(html.contains("No stale files found"), "{html}");
        assert!(html.contains("</html>"), "{html}");

        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_234_567), "1,234,567");
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(html_escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&#39;");
    }
}
