//! Baseline growth analysis for Stage 4.
//!
//! A baseline answers a simple question: is the latest growth between two
//! snapshots unusual compared with how much this directory or owner has been
//! growing recently?
//!
//! The method is deliberately simple and documented:
//!
//! 1. Select the newest snapshot (or the one named with `--id`) as the current
//!    snapshot.
//! 2. Use up to `window` preceding snapshots (default 5) as history. The
//!    intervals between consecutive history snapshots form the baseline.
//! 3. For every directory or owner, compute each interval's growth in
//!    bytes per day (normalizing by the actual time between scans).
//! 4. The baseline is the arithmetic mean of those historical rates. The
//!    latest interval's rate is compared with `baseline * multiplier`.
//! 5. A group is flagged when its latest growth exceeds the threshold and is
//!    larger than the minimum absolute growth guard.
//!
//! Directory totals come from the persisted per-directory rollups, so the
//! directory baseline stays fast on large snapshots. Owner totals aggregate
//! regular files by identity and use the same cached owner resolver as stale
//! reports.

use std::collections::HashMap;
use std::fmt::Write as _;

use rusqlite::Connection;

use crate::owners::OwnerCache;
use crate::store::{self, SnapshotMeta};
use crate::{csv_field, human_bytes, human_bytes_signed, Result, KIND_FILE};

pub const DEFAULT_WINDOW: usize = 5;
pub const DEFAULT_MULTIPLIER: f64 = 2.0;
pub const DEFAULT_TOP: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Directory,
    Owner,
}

impl GroupBy {
    pub fn parse(value: &str) -> Option<GroupBy> {
        match value.to_ascii_lowercase().as_str() {
            "dir" | "directory" | "path" => Some(GroupBy::Directory),
            "owner" | "user" => Some(GroupBy::Owner),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GroupBy::Directory => "directory",
            GroupBy::Owner => "owner",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BaselineOptions {
    pub group_by: GroupBy,
    /// Number of preceding snapshots kept as baseline history. At least two
    /// are required so there is at least one baseline interval.
    pub window: usize,
    /// A group is flagged when its latest growth rate is greater than the
    /// rolling baseline rate multiplied by this value.
    pub multiplier: f64,
    /// Noise guard: growth must be strictly greater than this many bytes.
    pub min_growth_bytes: u64,
}

impl Default for BaselineOptions {
    fn default() -> Self {
        BaselineOptions {
            group_by: GroupBy::Directory,
            window: DEFAULT_WINDOW,
            multiplier: DEFAULT_MULTIPLIER,
            min_growth_bytes: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BaselineGroup {
    /// Directory path or resolved owner label.
    pub name: String,
    pub current_bytes: u64,
    pub previous_bytes: u64,
    /// Growth in the latest interval (current minus the previous snapshot).
    pub latest_delta: i128,
    pub latest_rate_per_day: f64,
    /// Mean of the historical interval rates (bytes per day).
    pub baseline_rate_per_day: f64,
    /// `baseline_rate_per_day * multiplier`, or zero when the baseline is not
    /// positive.
    pub threshold_rate_per_day: f64,
    /// Latest rate divided by the baseline rate, when the baseline is positive.
    pub ratio: Option<f64>,
    /// Whether this group exceeded both the multiplier threshold and the
    /// minimum absolute growth guard. A non-positive historical baseline never
    /// flags: there is no meaningful growth rate to compare against.
    pub exceeded: bool,
}

#[derive(Debug, Clone)]
pub struct BaselineReport {
    pub snapshot_id: i64,
    pub root: String,
    pub scanned_at: i64,
    pub group_by: GroupBy,
    /// Requested baseline history window.
    pub window: usize,
    /// Historical snapshots actually used, oldest first.
    pub baseline_snapshot_ids: Vec<i64>,
    pub baseline_intervals: usize,
    pub multiplier: f64,
    pub min_growth_bytes: u64,
    pub latest_elapsed_seconds: i64,
    pub groups: Vec<BaselineGroup>,
}

impl BaselineReport {
    pub fn above_baseline(&self) -> usize {
        self.groups.iter().filter(|group| group.exceeded).count()
    }
}

#[derive(Debug, Clone, Copy)]
struct SnapshotPoint {
    id: i64,
    scanned_at: i64,
}

/// Build a baseline report using the default owner resolver.
pub fn compute(
    conn: &Connection,
    current_id: Option<i64>,
    options: &BaselineOptions,
) -> Result<BaselineReport> {
    let mut cache = OwnerCache::new();
    compute_with_cache(conn, current_id, options, &mut cache)
}

/// Build a baseline report using the default owner resolver, returning `None`
/// when fewer than three same-root snapshots exist instead of an error.
pub fn compute_optional(
    conn: &Connection,
    current_id: Option<i64>,
    options: &BaselineOptions,
) -> Result<Option<BaselineReport>> {
    let mut cache = OwnerCache::new();
    compute_with_cache_optional(conn, current_id, options, &mut cache)
}

/// Build a baseline report using a caller-supplied owner resolver (for a team
/// map or optional LDAP lookup).
pub fn compute_with_cache(
    conn: &Connection,
    current_id: Option<i64>,
    options: &BaselineOptions,
    cache: &mut OwnerCache,
) -> Result<BaselineReport> {
    match compute_outcome(conn, current_id, options, cache)? {
        BaselineOutcome::Ready(report) => Ok(report),
        BaselineOutcome::NotEnough(found) => Err(format!(
            "baseline requires at least 3 snapshots (the current snapshot plus 2 earlier ones); \
             found {found}"
        )
        .into()),
    }
}

/// Typed alternative to matching the error text: returns `Ok(None)` when the
/// database has fewer than three snapshots for the current snapshot's root.
pub fn compute_with_cache_optional(
    conn: &Connection,
    current_id: Option<i64>,
    options: &BaselineOptions,
    cache: &mut OwnerCache,
) -> Result<Option<BaselineReport>> {
    Ok(match compute_outcome(conn, current_id, options, cache)? {
        BaselineOutcome::Ready(report) => Some(report),
        BaselineOutcome::NotEnough(_) => None,
    })
}

enum BaselineOutcome {
    Ready(BaselineReport),
    NotEnough(usize),
}

fn compute_outcome(
    conn: &Connection,
    current_id: Option<i64>,
    options: &BaselineOptions,
    cache: &mut OwnerCache,
) -> Result<BaselineOutcome> {
    if options.window < 2 {
        return Err("baseline window must be at least 2 snapshots".into());
    }
    if !options.multiplier.is_finite() || options.multiplier <= 0.0 {
        return Err("baseline multiplier must be a finite number greater than zero".into());
    }

    let current = store::read_snapshot(conn, current_id)?;
    let mut historical = load_historical_snapshots(conn, &current, options.window)?;
    if historical.len() < 2 {
        return Ok(BaselineOutcome::NotEnough(historical.len() + 1));
    }
    historical.reverse();

    let mut points: Vec<SnapshotPoint> = historical
        .iter()
        .map(|meta| SnapshotPoint {
            id: meta.id,
            scanned_at: meta.scanned_at,
        })
        .collect();
    points.push(SnapshotPoint {
        id: current.id,
        scanned_at: current.scanned_at,
    });

    let baseline_snapshot_ids = historical.iter().map(|meta| meta.id).collect::<Vec<_>>();
    // Clock adjustments can make scanned_at go backwards. Such intervals carry
    // no usable elapsed time, so skip them instead of clamping to one second
    // and inflating rates.
    let historical_intervals: Vec<(usize, usize, i64)> = (0..historical.len() - 1)
        .filter_map(|index| {
            positive_elapsed_seconds(points[index], points[index + 1])
                .map(|seconds| (index, index + 1, seconds))
        })
        .collect();
    let baseline_intervals = historical_intervals.len();
    let latest_elapsed_seconds =
        positive_elapsed_seconds(points[points.len() - 2], points[points.len() - 1]).unwrap_or(0);

    let values: Vec<(String, Vec<u64>)> = match options.group_by {
        GroupBy::Directory => load_directory_series(conn, &points)?.into_iter().collect(),
        GroupBy::Owner => load_owner_series(conn, &points, cache)?,
    };

    let mut groups = Vec::with_capacity(values.len());
    for (name, series) in values {
        let previous_bytes = *series.get(series.len() - 2).unwrap_or(&0);
        let current_bytes = *series.last().unwrap_or(&0);
        let latest_delta = current_bytes as i128 - previous_bytes as i128;
        let latest_rate_per_day = if latest_elapsed_seconds > 0 {
            latest_delta as f64 / days(latest_elapsed_seconds)
        } else {
            0.0
        };

        let mut baseline_sum = 0.0f64;
        for &(from_index, to_index, seconds) in &historical_intervals {
            let from = *series.get(from_index).unwrap_or(&0);
            let to = *series.get(to_index).unwrap_or(&0);
            baseline_sum += (to as i128 - from as i128) as f64 / days(seconds);
        }
        let baseline_rate_per_day = if baseline_intervals == 0 {
            0.0
        } else {
            baseline_sum / baseline_intervals as f64
        };
        let threshold_rate_per_day = if baseline_rate_per_day > 0.0 {
            baseline_rate_per_day * options.multiplier
        } else {
            0.0
        };
        let ratio = if baseline_rate_per_day > 0.0 {
            Some(latest_rate_per_day / baseline_rate_per_day)
        } else {
            None
        };
        let exceeded = latest_delta > 0
            && (latest_delta as u128) > options.min_growth_bytes as u128
            && baseline_rate_per_day > 0.0
            && latest_rate_per_day > threshold_rate_per_day;

        groups.push(BaselineGroup {
            name,
            current_bytes,
            previous_bytes,
            latest_delta,
            latest_rate_per_day,
            baseline_rate_per_day,
            threshold_rate_per_day,
            ratio,
            exceeded,
        });
    }

    groups.sort_by(|a, b| {
        b.exceeded
            .cmp(&a.exceeded)
            .then_with(|| b.latest_delta.cmp(&a.latest_delta))
            .then_with(|| b.current_bytes.cmp(&a.current_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(BaselineOutcome::Ready(BaselineReport {
        snapshot_id: current.id,
        root: current.root,
        scanned_at: current.scanned_at,
        group_by: options.group_by,
        window: options.window,
        baseline_snapshot_ids,
        baseline_intervals,
        multiplier: options.multiplier,
        min_growth_bytes: options.min_growth_bytes,
        latest_elapsed_seconds,
        groups,
    }))
}

fn load_historical_snapshots(
    conn: &Connection,
    current: &SnapshotMeta,
    limit: usize,
) -> Result<Vec<SnapshotMeta>> {
    // Only compare snapshots of the same tree (and host, when recorded) so a
    // database holding multiple roots does not mix unrelated histories.
    let host = current.host.as_deref();
    let mut statement = conn.prepare(
        "SELECT id FROM snapshot
          WHERE id < ?1 AND root = ?2
            AND (?3 IS NULL OR host IS NULL OR host = ?3)
          ORDER BY id DESC
          LIMIT ?4",
    )?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let ids = statement
        .query_map(rusqlite::params![current.id, current.root, host, limit], |row| {
            row.get::<_, i64>(0)
        })?
        .collect::<std::result::Result<Vec<i64>, _>>()?;

    let mut snapshots = Vec::with_capacity(ids.len());
    for id in ids {
        snapshots.push(store::read_snapshot(conn, Some(id))?);
    }
    Ok(snapshots)
}

fn days(seconds: i64) -> f64 {
    seconds as f64 / 86_400.0
}

fn positive_elapsed_seconds(from: SnapshotPoint, to: SnapshotPoint) -> Option<i64> {
    let difference = to.scanned_at.saturating_sub(from.scanned_at);
    (difference > 0).then_some(difference)
}

type Series = HashMap<String, Vec<u64>>;

fn load_directory_series(conn: &Connection, points: &[SnapshotPoint]) -> Result<Series> {
    let mut series: Series = HashMap::new();
    for (index, point) in points.iter().enumerate() {
        let sizes = store::load_dir_sizes(conn, point.id)?;
        for (path, total) in sizes.totals {
            let values = series
                .entry(path)
                .or_insert_with(|| vec![0; points.len()]);
            values[index] = total;
        }
    }
    Ok(series)
}

/// Raw stored ownership tuple. Series are keyed by this rather than the
/// resolved display label, so two identities resolving to the same label stay
/// separate and historical snapshots keep their stored identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OwnerIdentity {
    uid: Option<u32>,
    gid: Option<u32>,
    sid: Option<String>,
}

fn load_owner_series(
    conn: &Connection,
    points: &[SnapshotPoint],
    cache: &mut OwnerCache,
) -> Result<Vec<(String, Vec<u64>)>> {
    let sid_column = if store::has_entry_column(conn, "sid")? {
        "sid"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT uid, gid, {sid_column}, SUM(size)
           FROM entry
          WHERE snapshot_id = ?1 AND kind = ?2
          GROUP BY uid, gid, {sid_column}"
    );

    let mut series: HashMap<OwnerIdentity, (String, Vec<u64>)> = HashMap::new();

    for (index, point) in points.iter().enumerate() {
        let mut statement = conn.prepare(&sql)?;
        let mut rows = statement.query(rusqlite::params![point.id, KIND_FILE])?;
        while let Some(row) = rows.next()? {
            let uid = row
                .get::<_, Option<i64>>(0)?
                .and_then(|value| u32::try_from(value).ok());
            let gid = row
                .get::<_, Option<i64>>(1)?
                .and_then(|value| u32::try_from(value).ok());
            let sid: Option<String> = row.get(2)?;
            let size = row.get::<_, i64>(3)?.max(0) as u64;
            let identity = OwnerIdentity { uid, gid, sid };

            let entry = match series.entry(identity) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let s = entry.key();
                    let label = match s
                        .sid
                        .as_deref()
                        .map(str::trim)
                        .filter(|sid| !sid.is_empty())
                    {
                        Some(sid) => cache.resolve_sid(sid).label(),
                        None => cache.resolve_unix(s.uid, s.gid).label(),
                    };
                    entry.insert((label, vec![0; points.len()]))
                }
            };
            entry.1[index] = entry.1[index].saturating_add(size);
        }
    }

    Ok(series.into_values().collect())
}

fn format_rate(rate: f64) -> String {
    let rounded = rate.abs().round() as u64;
    let sign = if rate < 0.0 { "-" } else { "" };
    format!("{sign}{}/day", human_bytes(rounded))
}

fn format_ratio(ratio: Option<f64>) -> String {
    match ratio {
        Some(value) if value.is_finite() => format!("{value:.2}x"),
        _ => "n/a".to_string(),
    }
}

pub fn render_terminal(report: &BaselineReport, top: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "baseline: snapshot #{}  root={}  scanned_at={}",
        report.snapshot_id, report.root, report.scanned_at
    );
    let first = report.baseline_snapshot_ids.first().copied().unwrap_or(0);
    let last = report.baseline_snapshot_ids.last().copied().unwrap_or(0);
    let _ = writeln!(
        out,
        "history: snapshots #{first}..#{last} ({} snapshots, {} baseline intervals)",
        report.baseline_snapshot_ids.len(),
        report.baseline_intervals
    );
    let _ = writeln!(
        out,
        "method: rolling average per day, multiplier {:.2}x, minimum growth {}",
        report.multiplier,
        human_bytes(report.min_growth_bytes)
    );
    let _ = writeln!(
        out,
        "grouping: {}  groups: {}  above baseline: {}",
        report.group_by.as_str(),
        report.groups.len(),
        report.above_baseline()
    );
    let _ = writeln!(out);

    if report.groups.is_empty() {
        let _ = writeln!(out, "no groups found in the baseline snapshots");
        return out;
    }

    let limit = if top == 0 { usize::MAX } else { top };
    let _ = writeln!(
        out,
        "{:<5}  {:>10}  {:>12}  {:>12}  {:>12}  {:>7}  group",
        "STATE", "CURRENT", "LATEST", "RATE/DAY", "BASE/DAY", "RATIO"
    );
    for group in report.groups.iter().take(limit) {
        let _ = writeln!(
            out,
            "{:<5}  {:>10}  {:>12}  {:>12}  {:>12}  {:>7}  {}",
            if group.exceeded { "ABOVE" } else { "ok" },
            human_bytes(group.current_bytes),
            human_bytes_signed(group.latest_delta),
            format_rate(group.latest_rate_per_day),
            format_rate(group.baseline_rate_per_day),
            format_ratio(group.ratio),
            group.name,
        );
    }

    if report.groups.len() > limit {
        let _ = writeln!(
            out,
            "... {} more groups; use --top 0 to show all",
            report.groups.len() - limit
        );
    }
    out
}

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

pub fn render_csv(report: &BaselineReport, top: usize) -> String {
    let mut out = String::from(
        "status,group,current_bytes,latest_delta_bytes,latest_rate_bytes_per_day,\
         baseline_rate_bytes_per_day,threshold_bytes_per_day,ratio\n",
    );
    let limit = if top == 0 { usize::MAX } else { top };
    for group in report.groups.iter().take(limit) {
        let _ = writeln!(
            out,
            "{},{},{},{},{:.2},{:.2},{:.2},{}",
            if group.exceeded { "above" } else { "ok" },
            csv_text_field(&group.name),
            group.current_bytes,
            group.latest_delta,
            group.latest_rate_per_day,
            group.baseline_rate_per_day,
            group.threshold_rate_per_day,
            group
                .ratio
                .filter(|value| value.is_finite())
                .map(|value| format!("{value:.4}"))
                .unwrap_or_default(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self, NewSnapshot};
    use crate::{KIND_DIR, KIND_FILE};
    use rusqlite::Connection;

    fn make_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        store::configure_write(&conn).unwrap();
        store::ensure_schema(&conn).unwrap();
        conn
    }

    fn add_snapshot(conn: &Connection, scanned_at: i64, dirs: &[(&str, &[(&str, u64)])]) -> i64 {
        add_snapshot_at(conn, "/data", Some("test"), scanned_at, dirs)
    }

    fn add_snapshot_at(
        conn: &Connection,
        root: &str,
        host: Option<&str>,
        scanned_at: i64,
        dirs: &[(&str, &[(&str, u64)])],
    ) -> i64 {
        let tx = conn.unchecked_transaction().unwrap();
        let id = store::insert_snapshot(
            &tx,
            &NewSnapshot {
                root,
                scanned_at,
                host,
                tool_version: "test",
                scan_options: None,
                ntfs_state: None,
            },
        )
        .unwrap();
        tx.execute(
            "INSERT INTO entry (snapshot_id, path, kind, size, allocated, uid, gid)
             VALUES (?1, '.', ?2, 64, 64, NULL, NULL)",
            rusqlite::params![id, KIND_DIR],
        )
        .unwrap();

        let mut total_files = 0u64;
        let mut total_bytes = 64u64;
        for (dir, files) in dirs {
            if *dir != "." {
                tx.execute(
                    "INSERT INTO entry
                         (snapshot_id, path, kind, size, allocated, uid, gid)
                     VALUES (?1, ?2, ?3, 64, 64, NULL, NULL)",
                    rusqlite::params![id, dir, KIND_DIR],
                )
                .unwrap();
                total_bytes += 64;
            }
            for (name, size) in *files {
                let path = if *dir == "." {
                    (*name).to_string()
                } else {
                    format!("{dir}/{name}")
                };
                tx.execute(
                    "INSERT INTO entry
                         (snapshot_id, path, kind, size, allocated, uid, gid)
                     VALUES (?1, ?2, ?3, ?4, ?4, 1000, 1000)",
                    rusqlite::params![id, path, KIND_FILE, *size as i64],
                )
                .unwrap();
                total_files += 1;
                total_bytes += *size;
            }
        }
        store::write_directory_rollups(&tx, id).unwrap();
        store::finish_snapshot(&tx, id, 0, total_files, total_bytes, total_bytes, 0).unwrap();
        tx.commit().unwrap();
        id
    }

    #[test]
    fn flags_growth_above_rolling_average_and_respects_time_gaps() {
        let conn = make_db();
        // Growing steadily at 10 MB/day: 10, 20, 30, 40, then 100 MB (6x jump).
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 10_000_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 20_000_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 30_000_000)])]);
        add_snapshot(&conn, 3 * 86_400, &[("data", &[("a.bin", 40_000_000)])]);
        add_snapshot(&conn, 4 * 86_400, &[("data", &[("a.bin", 100_000_000)])]);

        let report = compute(&conn, None, &BaselineOptions::default()).unwrap();
        assert_eq!(report.baseline_intervals, 3);
        assert_eq!(report.baseline_snapshot_ids.len(), 4);
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        assert!((data.baseline_rate_per_day - 10_000_000.0).abs() < 1.0);
        assert!((data.latest_rate_per_day - 60_000_000.0).abs() < 1.0);
        assert!(data.exceeded);
        assert!((data.ratio.unwrap() - 6.0).abs() < 1e-6);

        // Minimum absolute growth suppresses small absolute spikes.
        let options = BaselineOptions {
            min_growth_bytes: 70_000_000,
            ..BaselineOptions::default()
        };
        let report = compute(&conn, None, &options).unwrap();
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        assert!(!data.exceeded);
    }

    #[test]
    fn window_limits_history_and_flat_baseline_does_not_flag_growth() {
        let conn = make_db();
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 1_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 1_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 1_000)])]);
        add_snapshot(&conn, 3 * 86_400, &[("data", &[("a.bin", 5_000)])]);

        let options = BaselineOptions {
            window: 2,
            ..BaselineOptions::default()
        };
        let report = compute(&conn, None, &options).unwrap();
        assert_eq!(report.baseline_snapshot_ids.len(), 2);
        assert_eq!(report.baseline_intervals, 1);
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        assert_eq!(data.baseline_rate_per_day, 0.0);
        assert!(!data.exceeded);
        assert!(data.ratio.is_none());
    }

    #[test]
    fn clock_skewed_intervals_are_skipped_instead_of_inflating_rates() {
        let conn = make_db();
        // Historical interval 1 -> 2 is positive (10 MB/day); interval
        // 2 -> 3 goes backwards and must be skipped rather than treated as 1s.
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 10_000_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 20_000_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 30_000_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 40_000_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 50_000_000)])]);

        let report = compute(&conn, None, &BaselineOptions::default()).unwrap();
        assert_eq!(report.baseline_intervals, 2);
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        // The two valid intervals are 10 MB/day and 10 MB/day.
        assert!((data.baseline_rate_per_day - 10_000_000.0).abs() < 1.0);
        assert!(!data.exceeded);
    }

    #[test]
    fn backwards_latest_interval_does_not_flag() {
        let conn = make_db();
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 1_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 2_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 3_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 1_000_000)])]);

        let report = compute(&conn, None, &BaselineOptions::default()).unwrap();
        assert_eq!(report.latest_elapsed_seconds, 0);
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        assert_eq!(data.latest_rate_per_day, 0.0);
        assert!(!data.exceeded);
    }

    #[test]
    fn history_is_filtered_to_the_same_root_and_host() {
        let conn = make_db();
        add_snapshot_at(&conn, "/a", Some("host1"), 0, &[("data", &[("a.bin", 1_000)])]);
        add_snapshot_at(&conn, "/b", Some("host1"), 1, &[("other", &[("b.bin", 9_000_000)])]);
        add_snapshot_at(&conn, "/a", Some("host2"), 2, &[("data", &[("a.bin", 8_000_000)])]);
        add_snapshot_at(&conn, "/a", Some("host1"), 86_400, &[("data", &[("a.bin", 2_000)])]);
        add_snapshot_at(&conn, "/b", Some("host1"), 2 * 86_400, &[("other", &[("b.bin", 9_000_000)])]);
        add_snapshot_at(&conn, "/a", Some("host1"), 2 * 86_400, &[("data", &[("a.bin", 3_000)])]);
        let current =
            add_snapshot_at(&conn, "/a", Some("host1"), 3 * 86_400, &[("data", &[("a.bin", 30_000)])]);

        let report = compute(&conn, None, &BaselineOptions::default()).unwrap();
        assert_eq!(report.snapshot_id, current);
        assert_eq!(report.root, "/a");
        assert_eq!(report.baseline_snapshot_ids, vec![1, 4, 6]);
        assert!(!report
            .groups
            .iter()
            .any(|group| group.name == "other"));
        let data = report.groups.iter().find(|g| g.name == "data").unwrap();
        assert!((data.baseline_rate_per_day - 1_000.0).abs() < 1.0);
        assert!(data.exceeded);
    }

    #[test]
    fn optional_api_returns_none_when_history_is_missing() {
        let conn = make_db();
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 1_000)])]);
        assert!(compute_optional(&conn, None, &BaselineOptions::default())
            .unwrap()
            .is_none());
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 2_000)])]);
        assert!(compute_with_cache_optional(
            &conn,
            None,
            &BaselineOptions::default(),
            &mut OwnerCache::new()
        )
        .unwrap()
        .is_none());
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 3_000)])]);
        assert!(compute_optional(&conn, None, &BaselineOptions::default())
            .unwrap()
            .is_some());
        // Existing entry point still reports an error.
        assert!(compute(&conn, Some(1), &BaselineOptions::default()).is_err());
    }

    #[test]
    fn owner_series_are_keyed_by_raw_identity_not_display_label() {
        let conn = make_db();
        for (index, scanned_at) in [0_i64, 86_400, 2 * 86_400].into_iter().enumerate() {
            let tx = conn.unchecked_transaction().unwrap();
            let id = store::insert_snapshot(
                &tx,
                &NewSnapshot {
                    root: "/data",
                    scanned_at,
                    host: Some("test"),
                    tool_version: "test",
                    scan_options: None,
                    ntfs_state: None,
                },
            )
            .unwrap();
            for (path, uid, gid, size) in [
                ("one.bin", 0_i64, 1_i64, 1_000_i64 + index as i64),
                ("two.bin", 0_i64, 2_i64, 2_000_i64 + index as i64),
            ] {
                tx.execute(
                    "INSERT INTO entry
                         (snapshot_id, path, kind, size, allocated, uid, gid)
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6)",
                    rusqlite::params![id, path, KIND_FILE, size, uid, gid],
                )
                .unwrap();
            }
            store::write_directory_rollups(&tx, id).unwrap();
            tx.commit().unwrap();
        }

        let options = BaselineOptions {
            group_by: GroupBy::Owner,
            ..BaselineOptions::default()
        };
        let report = compute(&conn, None, &options).unwrap();
        assert_eq!(report.groups.len(), 2);
        let mut totals: Vec<u64> = report
            .groups
            .iter()
            .map(|group| group.current_bytes)
            .collect();
        totals.sort_unstable();
        assert_eq!(totals, vec![1_002, 2_002]);
    }

    #[test]
    fn requires_enough_snapshots_and_valid_options() {
        let conn = make_db();
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 1_000)])]);
        assert!(compute(&conn, None, &BaselineOptions::default()).is_err());
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 2_000)])]);
        assert!(compute(&conn, None, &BaselineOptions::default()).is_err());

        let options = BaselineOptions {
            window: 1,
            ..BaselineOptions::default()
        };
        assert!(compute(&conn, Some(1), &options).is_err());
        let options = BaselineOptions {
            multiplier: 0.0,
            ..BaselineOptions::default()
        };
        assert!(compute(&conn, Some(1), &options).is_err());
    }

    #[test]
    fn owner_grouping_and_renderers_include_flagged_groups() {
        let conn = make_db();
        add_snapshot(&conn, 0, &[("data", &[("a.bin", 1_000_000)])]);
        add_snapshot(&conn, 86_400, &[("data", &[("a.bin", 2_000_000)])]);
        add_snapshot(&conn, 2 * 86_400, &[("data", &[("a.bin", 3_000_000)])]);
        add_snapshot(&conn, 3 * 86_400, &[("data", &[("a.bin", 9_000_000)])]);

        let options = BaselineOptions {
            group_by: GroupBy::Owner,
            ..BaselineOptions::default()
        };
        let report = compute(&conn, None, &options).unwrap();
        assert_eq!(report.groups.len(), 1);
        let owner = &report.groups[0];
        assert!(owner.exceeded);
        assert!(!owner.name.is_empty());

        let terminal = render_terminal(&report, 20);
        assert!(terminal.contains("ABOVE"), "{terminal}");
        assert!(terminal.contains("grouping: owner"), "{terminal}");
        let csv = render_csv(&report, 20);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2, "{csv}");
        assert!(lines[1].starts_with("above,"), "{csv}");
    }
}
