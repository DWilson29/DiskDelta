//! DiskDelta library: scanner, snapshot store, diff engine, and fixtures.

pub mod alerts;
pub mod baseline;
pub mod diff;
pub mod exclude;
pub mod ntfs;
pub mod owners;
pub mod retention;
pub mod scanner;
pub mod schedule;
pub mod stale;
pub mod store;
pub mod synth;

use std::time::{SystemTime, UNIX_EPOCH};

/// Errors crossing thread boundaries need to be `Send + Sync`.
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

// Compact integer values for the `entry.kind` column.
pub const KIND_FILE: i64 = 0;
pub const KIND_DIR: i64 = 1;
pub const KIND_SYMLINK: i64 = 2;
pub const KIND_OTHER: i64 = 3;

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn unix_time(time: std::io::Result<SystemTime>) -> Option<i64> {
    time.ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

/// Parent directory of a normalized, snapshot-relative path.
///
/// The snapshot root is `"."`; top-level entries therefore have `"."` as their
/// parent. Paths use `/` as the separator on every platform so snapshots remain
/// comparable across machines.
pub fn parent_dir(path: &str) -> &str {
    if path == "." {
        return ".";
    }
    match path.rfind('/') {
        Some(index) => &path[..index],
        None => ".",
    }
}

pub fn path_name(path: &str) -> &str {
    if path == "." {
        return ".";
    }
    path.rsplit('/').next().unwrap_or(path)
}

pub fn path_depth(path: &str) -> usize {
    if path == "." {
        0
    } else {
        path.bytes().filter(|&byte| byte == b'/').count() + 1
    }
}

/// All ancestors of `path`, from its immediate parent up to `"."`.
pub fn ancestors(path: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = path.to_string();
    while current != "." {
        current = parent_dir(&current).to_string();
        result.push(current.clone());
    }
    result
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Human-readable signed delta, for example `+1.5 GB` or `-200.0 MB`.
pub fn human_bytes_signed(value: i128) -> String {
    if value < 0 {
        format!("-{}", human_bytes(value.unsigned_abs() as u64))
    } else {
        format!("+{}", human_bytes(value as u64))
    }
}

/// Quote a field for CSV output when it contains a comma, quote, or newline.
pub fn csv_field(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(unix)]
pub fn hostname() -> Option<String> {
    let mut buffer = [0u8; 256];
    let result =
        unsafe { libc::gethostname(buffer.as_mut_ptr() as *mut libc::c_char, buffer.len()) };
    if result != 0 {
        return None;
    }

    let end = buffer
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8(buffer[..end].to_vec()).ok()
}

#[cfg(not(unix))]
pub fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(unix)]
pub fn peak_rss_bytes() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if result != 0 {
        return None;
    }

    let usage = unsafe { usage.assume_init() };
    let max_rss = usage.ru_maxrss as u64;

    // Linux reports ru_maxrss in KiB; macOS reports it in bytes.
    #[cfg(target_os = "linux")]
    {
        Some(max_rss.saturating_mul(1024))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(max_rss)
    }
}

#[cfg(not(unix))]
pub fn peak_rss_bytes() -> Option<u64> {
    None
}
