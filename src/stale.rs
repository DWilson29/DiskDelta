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
    // Databases written before format version 5 have no SID column. They are
    // readable without migration, so select a literal NULL in its place.
    let sid_column = if crate::store::has_entry_column(conn, "sid")? {
        "sid"
    } else {
        "NULL"
    };
    let sql = match time_field {
        // An entry with no atime falls back to mtime. An entry with neither is
        // counted as unknown above and never reaches this query.
        TimeField::Atime => format!(
            "SELECT path, size, allocated, uid, gid, {sid_column}, mtime, atime
               FROM entry
              WHERE snapshot_id = ?1 AND kind = ?2
                AND ((atime IS NOT NULL AND atime <= ?3)
                     OR (atime IS NULL AND mtime IS NOT NULL AND mtime <= ?3))"
        ),
        TimeField::Mtime => format!(
            "SELECT path, size, allocated, uid, gid, {sid_column}, mtime, atime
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
    let counts = conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(CASE WHEN atime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN atime IS NOT NULL AND mtime IS NOT NULL
                                   AND atime <= mtime THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN mtime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN atime IS NULL AND mtime IS NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN allocated > 0 THEN 1 ELSE 0 END), 0)
           FROM entry
          WHERE snapshot_id = ?1 AND kind = ?2",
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
        } else {
            heuristic_atime(counts)
        }
    } else {
        heuristic_atime(counts)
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

#[cfg(not(target_os = "linux"))]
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

/// Render the human-readable report.
pub fn render_terminal(report: &StaleReport, top_owners: usize, top_dirs: usize) -> String {
    let mut out = String::new();
    let threshold_days = report.threshold_seconds as f64 / SECONDS_PER_DAY as f64;
    let threshold = if (threshold_days.fract()).abs() < f64::EPSILON {
        format!("{}d", threshold_days as u64)
    } else {
        format!("{threshold_days:.1}d")
    };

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

    let atime_label = match report.atime.reliability {
        AtimeReliability::Reliable => "reliable",
        AtimeReliability::SuspectedUnreliable => "suspected unreliable",
        AtimeReliability::Unreliable => "unreliable",
        AtimeReliability::NotRecorded => "not recorded",
        AtimeReliability::NoFiles => "not applicable",
    };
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
        let mut teams: HashMap<String, (u64, u64)> = HashMap::new();
        for owner in &report.owners {
            let entry = teams
                .entry(owner.team.clone().unwrap_or_else(|| "unassigned".to_string()))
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

        let _ = writeln!(out, "\nteams:");
        for (team, bytes, files) in teams {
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
                csv_field(&owner.account_label()),
                uid,
                if owner.is_resolved() { 1 } else { 0 },
                csv_field(&dir.path),
                dir.files,
                dir.apparent_bytes,
                dir.allocated_bytes,
                csv_field(team),
            );
        }
    }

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
}
