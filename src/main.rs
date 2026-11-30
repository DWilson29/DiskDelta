use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::UNIX_EPOCH;

use jwalk::WalkDir;

/// Walks a directory and prints one tab-separated line per entry:
///
///   path <TAB> size_bytes <TAB> accessed_unix_seconds
///
/// Directories are included with their own metadata size. Errors (permission
/// denied, files that vanish mid-scan) are counted and reported on stderr
/// rather than aborting the walk, per the Stage 2 scanner hardening notes.
fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let Some(root) = args.next() else {
        eprintln!("usage: diskdelta <directory>");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("usage: diskdelta <directory>");
        return ExitCode::from(2);
    }

    let root = Path::new(&root);
    if !root.is_dir() {
        eprintln!("error: {} is not a directory", root.display());
        return ExitCode::from(2);
    }

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let mut entries: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut errors: u64 = 0;

    for entry in WalkDir::new(root) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                errors += 1;
                eprintln!("warning: {err}");
                continue;
            }
        };

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) => {
                errors += 1;
                eprintln!("warning: {}: {err}", entry.path().display());
                continue;
            }
        };

        let size = metadata.len();
        let accessed = metadata
            .accessed()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);

        if let Err(err) = writeln!(out, "{}\t{}\t{}", entry.path().display(), size, accessed) {
            // A closed pipe (for example `| head`) is a normal way to stop.
            if err.kind() == io::ErrorKind::BrokenPipe {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: failed writing output: {err}");
            return ExitCode::FAILURE;
        }

        entries += 1;
        total_bytes = total_bytes.saturating_add(size);
    }

    if let Err(err) = out.flush() {
        if err.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("error: failed flushing output: {err}");
            return ExitCode::FAILURE;
        }
    }

    eprintln!("scanned {entries} entries, {total_bytes} bytes, {errors} errors");
    ExitCode::SUCCESS
}
