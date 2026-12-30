//! Scheduler configuration generation for unattended snapshots.
//!
//! Stage 4's scheduling requirement can be satisfied either by the long-running
//! `watch` command or by handing the cadence to the host's scheduler. This
//! module generates ready-to-install configuration for cron, systemd timers,
//! and Windows Task Scheduler from one job description.

use std::fmt;
use std::io::Write;
use std::path::Path;

use crate::{unix_now, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheduler {
    Cron,
    Systemd,
    TaskScheduler,
}

impl Scheduler {
    pub fn parse(value: &str) -> Result<Scheduler> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cron" => Ok(Scheduler::Cron),
            "systemd" | "systemd-timer" | "timer" => Ok(Scheduler::Systemd),
            "task-scheduler" | "taskscheduler" | "schtasks" | "windows" => {
                Ok(Scheduler::TaskScheduler)
            }
            other => Err(format!(
                "unknown scheduler '{other}' (use cron, systemd, or task-scheduler)"
            )
            .into()),
        }
    }

    pub fn default_for_platform() -> Scheduler {
        if cfg!(target_os = "linux") {
            Scheduler::Systemd
        } else if cfg!(target_os = "windows") {
            Scheduler::TaskScheduler
        } else {
            Scheduler::Cron
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scheduler::Cron => "cron",
            Scheduler::Systemd => "systemd",
            Scheduler::TaskScheduler => "task-scheduler",
        }
    }
}

impl fmt::Display for Scheduler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct ScheduleSpec {
    /// Used for systemd unit names and generated file names.
    pub name: String,
    pub binary: String,
    /// Arguments after the binary, including the root path and `--out`.
    pub args: Vec<String>,
    /// Short description used in generated comments and unit metadata.
    pub description: String,
    /// Required for systemd and Task Scheduler, optional for cron when an
    /// explicit cron expression is supplied.
    pub interval_seconds: Option<u64>,
    /// Five-field cron expression or an `@macro`, used only for cron.
    pub cron_expression: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub filename: String,
    pub contents: String,
}

/// Parse a watch or schedule interval such as `60`, `30s`, `15m`, `24h`, `7d`,
/// or a compound value such as `1h30m`. Plain integers are seconds.
pub fn parse_duration(input: &str) -> Result<u64> {
    let text = input.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err("interval requires a duration".into());
    }

    if text.chars().all(|ch| ch.is_ascii_digit()) {
        let seconds = text
            .parse::<u64>()
            .map_err(|_| "interval requires a non-negative whole number".to_string())?;
        return positive(seconds);
    }

    let bytes = text.as_bytes();
    let mut index = 0;
    let mut total: u64 = 0;
    while index < bytes.len() {
        let number_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if number_start == index {
            return Err(format!("invalid interval '{input}'").into());
        }
        let number: u64 = text[number_start..index]
            .parse()
            .map_err(|_| "interval is too large".to_string())?;

        let unit_start = index;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            index += 1;
        }
        if unit_start == index {
            return Err(format!("interval '{input}' is missing a unit").into());
        }
        let multiplier: u64 = match &text[unit_start..index] {
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
            "d" | "day" | "days" => 86_400,
            "w" | "wk" | "wks" | "week" | "weeks" => 604_800,
            other => {
                return Err(format!(
                    "unknown interval unit '{other}' (use s, m, h, d, or w)"
                )
                .into());
            }
        };

        let part = number
            .checked_mul(multiplier)
            .ok_or_else(|| "interval is too large".to_string())?;
        total = total
            .checked_add(part)
            .ok_or_else(|| "interval is too large".to_string())?;
    }

    positive(total)
}

fn positive(seconds: u64) -> Result<u64> {
    if seconds == 0 {
        Err("interval must be greater than zero".into())
    } else {
        Ok(seconds)
    }
}

/// Compact human-readable interval used in generated comments.
pub fn format_duration(seconds: u64) -> String {
    if seconds % 604_800 == 0 {
        format!("{}w", seconds / 604_800)
    } else if seconds % 86_400 == 0 {
        format!("{}d", seconds / 86_400)
    } else if seconds % 3_600 == 0 {
        format!("{}h", seconds / 3_600)
    } else if seconds % 60 == 0 {
        format!("{}m", seconds / 60)
    } else {
        format!("{seconds}s")
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err("schedule name must not be empty".into());
    }
    if name.starts_with('.')
        || name.contains("..")
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-')
    {
        return Err(
            "schedule name may only contain letters, digits, '.', '_', and '-'".into(),
        );
    }
    Ok(())
}

/// Validate an explicit cron expression: five whitespace-separated fields or a
/// single documented `@macro` such as `@daily`.
pub fn validate_cron_expression(expression: &str) -> Result<String> {
    reject_control_chars("cron expression", expression)?;
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return Err("cron expression must not be empty".into());
    }
    if trimmed.starts_with('@') {
        const MACROS: [&str; 8] = [
            "@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight",
            "@hourly",
        ];
        if MACROS.contains(&trimmed) {
            return Ok(trimmed.to_string());
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err("cron @macro must not contain spaces".into());
        }
        return Err(format!(
            "unknown cron macro '{trimmed}' (use @reboot, @yearly, @annually, @monthly, @weekly, @daily, @midnight, or @hourly)"
        )
        .into());
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "cron expression must have five fields (got {}): minute hour day month weekday",
            fields.len()
        )
        .into());
    }
    let bounds = [
        ("minute", 0, 59),
        ("hour", 0, 23),
        ("day", 1, 31),
        ("month", 1, 12),
        ("weekday", 0, 7),
    ];
    for (field, (name, min, max)) in fields.iter().zip(bounds) {
        validate_cron_field(field, name, min, max)?;
    }
    Ok(fields.join(" "))
}

fn validate_cron_field(field: &str, name: &str, min: u32, max: u32) -> Result<()> {
    if field.is_empty() {
        return Err(format!("cron {name} field must not be empty").into());
    }
    for item in field.split(',') {
        let base = match item.split_once('/') {
            Some((base, step)) => {
                if step.contains('/') {
                    return Err(format!("invalid cron {name} field '{field}'").into());
                }
                parse_cron_number(step)
                    .filter(|value| *value > 0 && *value <= max)
                    .ok_or_else(|| format!("invalid cron {name} step in '{field}'"))?;
                base
            }
            None => item,
        };
        if base.is_empty() {
            return Err(format!("invalid cron {name} field '{field}'").into());
        }
        if base == "*" {
            continue;
        }
        if let Some((start, end)) = base.split_once('-') {
            if end.contains('-') {
                return Err(format!("invalid cron {name} field '{field}'").into());
            }
            let start = parse_cron_number(start)
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| format!("invalid cron {name} range in '{field}'"))?;
            let end = parse_cron_number(end)
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| format!("invalid cron {name} range in '{field}'"))?;
            if start > end {
                return Err(format!("invalid cron {name} range in '{field}'").into());
            }
        } else {
            parse_cron_number(base)
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| format!("invalid cron {name} value in '{field}'"))?;
        }
    }
    Ok(())
}

fn parse_cron_number(value: &str) -> Option<u32> {
    if value.is_empty() || !value.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Convert an interval to an exact cron expression where cron can represent it.
///
/// Cron repeats fields from their boundaries, so intervals that do not divide
/// the next larger field (for example every 45 minutes or every 5 hours) cannot
/// be expressed exactly. Those return an error pointing at `--cron` or an
/// interval-aware scheduler instead of silently generating a drifting schedule.
pub fn cron_expression_for_interval(seconds: u64) -> Result<String> {
    if seconds == 0 {
        return Err("interval must be greater than zero".into());
    }

    if seconds % 86_400 == 0 {
        let days = seconds / 86_400;
        if days == 1 {
            return Ok("0 0 * * *".to_string());
        }
        if days == 7 {
            return Ok("0 0 * * 0".to_string());
        }
        return Err(format!(
            "cron cannot express an exact interval of {} days; pass --cron with an explicit \
             expression or use systemd/Task Scheduler",
            days
        )
        .into());
    }

    if seconds % 3_600 == 0 {
        let hours = seconds / 3_600;
        if hours == 1 {
            return Ok("0 * * * *".to_string());
        }
        if hours < 24 && 24 % hours == 0 {
            return Ok(format!("0 */{hours} * * *"));
        }
        return Err(format!(
            "cron cannot express an exact interval of {hours} hours; pass --cron with an \
             explicit expression or use systemd/Task Scheduler"
        )
        .into());
    }

    if seconds % 60 == 0 {
        let minutes = seconds / 60;
        if minutes == 1 {
            return Ok("* * * * *".to_string());
        }
        if minutes < 60 && 60 % minutes == 0 {
            return Ok(format!("*/{minutes} * * * *"));
        }
        return Err(format!(
            "cron cannot express an exact interval of {minutes} minutes; pass --cron with an \
             explicit expression or use systemd/Task Scheduler"
        )
        .into());
    }

    Err("cron cannot express sub-minute intervals; pass --cron or use systemd/Task Scheduler"
        .into())
}

/// Generate one or more scheduler files. Cron and Task Scheduler produce one
/// file; systemd produces a service and timer pair.
pub fn generate(scheduler: Scheduler, spec: &ScheduleSpec) -> Result<Vec<GeneratedFile>> {
    validate_name(&spec.name)?;
    if spec.binary.trim().is_empty() {
        return Err("binary path must not be empty".into());
    }

    match scheduler {
        Scheduler::Cron => generate_cron(spec),
        Scheduler::Systemd => generate_systemd(spec),
        Scheduler::TaskScheduler => generate_task_scheduler(spec),
    }
}

fn generate_cron(spec: &ScheduleSpec) -> Result<Vec<GeneratedFile>> {
    let expression = match (&spec.cron_expression, spec.interval_seconds) {
        (Some(expression), _) => validate_cron_expression(expression)?,
        (None, Some(seconds)) => cron_expression_for_interval(seconds)?,
        (None, None) => {
            return Err("cron schedule requires an interval or a cron expression".into());
        }
    };

    let description = one_line(&spec.description);
    let schedule_note = match spec.interval_seconds {
        Some(seconds) => format!("every {}", format_duration(seconds)),
        None => "custom cron schedule".to_string(),
    };
    let mut command = shell_quote(&spec.binary)?;
    for arg in &spec.args {
        command.push(' ');
        command.push_str(&shell_quote(arg)?);
    }

    let contents = format!(
        "# {description}\n\
         # schedule: {schedule_note}\n\
         # install: crontab {} (or merge this line into an existing crontab)\n\
         {expression} {command}\n",
        format!("{}.cron", spec.name)
    );

    Ok(vec![GeneratedFile {
        filename: format!("{}.cron", spec.name),
        contents,
    }])
}

fn generate_systemd(spec: &ScheduleSpec) -> Result<Vec<GeneratedFile>> {
    let seconds = spec
        .interval_seconds
        .ok_or("systemd schedule requires an interval")?;
    let interval = format_duration(seconds);
    let description = one_line(&spec.description).replace('%', "%%");
    let accuracy = if seconds < 60 { "1s" } else { "1min" };

    let mut exec_start = systemd_quote(&spec.binary)?;
    for arg in &spec.args {
        exec_start.push(' ');
        exec_start.push_str(&systemd_quote(arg)?);
    }

    let service = format!(
        "[Unit]\n\
         Description={description}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={exec_start}\n\
         Nice=10\n"
    );

    let timer = format!(
        "[Unit]\n\
         Description=Run DiskDelta snapshot every {interval}\n\
         \n\
         [Timer]\n\
         OnActiveSec={seconds}s\n\
         OnUnitActiveSec={seconds}s\n\
         AccuracySec={accuracy}\n\
         Unit={name}.service\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n",
        name = spec.name
    );

    Ok(vec![
        GeneratedFile {
            filename: format!("{}.service", spec.name),
            contents: service,
        },
        GeneratedFile {
            filename: format!("{}.timer", spec.name),
            contents: timer,
        },
    ])
}

fn generate_task_scheduler(spec: &ScheduleSpec) -> Result<Vec<GeneratedFile>> {
    let seconds = spec
        .interval_seconds
        .ok_or("Task Scheduler schedule requires an interval")?;
    let interval = iso_duration(seconds);
    reject_control_chars("Task Scheduler binary path", &spec.binary)?;
    reject_control_chars("Task Scheduler description", &spec.description)?;
    let description = xml_escape(&spec.description);

    let mut arguments = String::new();
    for (index, arg) in spec.args.iter().enumerate() {
        if index > 0 {
            arguments.push(' ');
        }
        arguments.push_str(&windows_quote(arg)?);
    }

    let contents = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
         \x20 <RegistrationInfo>\n\
         \x20   <Author>DiskDelta</Author>\n\
         \x20   <Description>{description}</Description>\n\
         \x20 </RegistrationInfo>\n\
         \x20 <Triggers>\n\
         \x20   <TimeTrigger>\n\
         \x20     <Repetition>\n\
         \x20       <Interval>{interval}</Interval>\n\
         \x20       <StopAtDurationEnd>false</StopAtDurationEnd>\n\
         \x20     </Repetition>\n\
         \x20     <StartBoundary>{start}</StartBoundary>\n\
         \x20     <Enabled>true</Enabled>\n\
         \x20   </TimeTrigger>\n\
         \x20 </Triggers>\n\
         \x20 <Principals>\n\
         \x20   <Principal id=\"Author\">\n\
         \x20     <LogonType>InteractiveToken</LogonType>\n\
         \x20     <RunLevel>LeastPrivilege</RunLevel>\n\
         \x20   </Principal>\n\
         \x20 </Principals>\n\
         \x20 <Settings>\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
         \x20   <AllowHardTerminate>true</AllowHardTerminate>\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\n\
         \x20   <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\n\
         \x20   <Enabled>true</Enabled>\n\
         \x20   <Hidden>false</Hidden>\n\
         \x20   <RunOnlyIfIdle>false</RunOnlyIfIdle>\n\
         \x20   <WakeToRun>false</WakeToRun>\n\
         \x20   <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>\n\
         \x20   <Priority>7</Priority>\n\
         \x20 </Settings>\n\
         \x20 <Actions Context=\"Author\">\n\
         \x20   <Exec>\n\
         \x20     <Command>{binary}</Command>\n\
         \x20     <Arguments>{arguments}</Arguments>\n\
         \x20   </Exec>\n\
         \x20 </Actions>\n\
         </Task>\n",
        description = description,
        interval = interval,
        start = format_utc(unix_now()),
        binary = xml_escape(&spec.binary),
        arguments = xml_escape(&arguments),
    );

    Ok(vec![GeneratedFile {
        filename: format!("{}.xml", spec.name),
        contents,
    }])
}

/// Write generated files into `directory`, creating it if needed. Returns the
/// paths written.
pub fn write_files(directory: &Path, files: &[GeneratedFile]) -> Result<Vec<std::path::PathBuf>> {
    std::fs::create_dir_all(directory)?;
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        let path = directory.join(&file.filename);
        let mut output = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!("{} already exists", path.display()).into());
            }
            Err(err) => return Err(err.into()),
        };
        output.write_all(file.contents.as_bytes())?;
        written.push(path);
    }
    Ok(written)
}

fn reject_control_chars(context: &str, value: &str) -> Result<()> {
    if value.chars().any(char::is_control) {
        return Err(format!("{context} must not contain control characters").into());
    }
    Ok(())
}

fn one_line(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn shell_quote(value: &str) -> Result<String> {
    reject_control_chars("cron command or argument", value)?;
    let quoted = if !value.is_empty()
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | ':' | '=' | '+' | '@' | ',')
        })
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    };
    // Cron treats unescaped '%' as newline/stdin even inside shell quotes.
    Ok(quoted.replace('%', "\\%"))
}

/// Quote one argument for a systemd `ExecStart=` line. Systemd performs
/// specifier (`%`) and environment (`$`) expansion inside unit files, so both
/// are doubled before the usual double-quote escaping.
fn systemd_quote(value: &str) -> Result<String> {
    reject_control_chars("systemd command or argument", value)?;
    let mut escaped = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '%' => escaped.push_str("%%"),
            '$' => escaped.push_str("$$"),
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    Ok(format!("\"{escaped}\""))
}

/// Quote one argument using the Windows command-line parsing rules.
fn windows_quote(value: &str) -> Result<String> {
    reject_control_chars("Task Scheduler argument", value)?;
    if value.is_empty() {
        return Ok("\"\"".to_string());
    }
    if !value
        .chars()
        .any(|ch| ch == ' ' || ch == '\t' || ch == '"' || ch == '\n')
    {
        return Ok(value.to_string());
    }

    let mut quoted = String::from("\"");
    let mut backslashes = 0usize;
    for ch in value.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                if backslashes > 0 {
                    quoted.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                quoted.push(ch);
            }
        }
    }
    if backslashes > 0 {
        quoted.push_str(&"\\".repeat(backslashes * 2));
    }
    quoted.push('"');
    Ok(quoted)
}

fn is_valid_xml_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if !is_valid_xml_char(ch) {
            continue;
        }
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn iso_duration(seconds: u64) -> String {
    let days = seconds / 86_400;
    let remainder = seconds % 86_400;
    let hours = remainder / 3_600;
    let minutes = (remainder % 3_600) / 60;
    let secs = remainder % 60;

    let mut out = String::from("P");
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if hours > 0 || minutes > 0 || secs > 0 {
        out.push('T');
        if hours > 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes > 0 {
            out.push_str(&format!("{minutes}M"));
        }
        if secs > 0 {
            out.push_str(&format!("{secs}S"));
        }
    }
    if out == "P" {
        out.push_str("T0S");
    }
    out
}

fn format_utc(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let remainder = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
}

/// Convert days since 1970-01-01 to a UTC civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(interval: u64) -> ScheduleSpec {
        ScheduleSpec {
            name: "diskdelta".to_string(),
            binary: "/usr/local/bin/diskdelta".to_string(),
            args: vec![
                "scan".to_string(),
                "/data/my share".to_string(),
                "--out".to_string(),
                "/var/lib/diskdelta/snapshots.db".to_string(),
            ],
            description: "DiskDelta snapshot of /data/my share".to_string(),
            interval_seconds: Some(interval),
            cron_expression: None,
        }
    }

    #[test]
    fn duration_parser_accepts_units_and_compounds() {
        assert_eq!(parse_duration("60").unwrap(), 60);
        assert_eq!(parse_duration("30s").unwrap(), 30);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("24h").unwrap(), 86_400);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400);
        assert_eq!(parse_duration("7d").unwrap(), 604_800);
        assert_eq!(parse_duration("2w").unwrap(), 1_209_600);
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("1h30").is_err());
    }

    #[test]
    fn cron_conversion_only_accepts_exact_intervals() {
        assert_eq!(cron_expression_for_interval(60).unwrap(), "* * * * *");
        assert_eq!(cron_expression_for_interval(300).unwrap(), "*/5 * * * *");
        assert_eq!(cron_expression_for_interval(3_600).unwrap(), "0 * * * *");
        assert_eq!(cron_expression_for_interval(6 * 3_600).unwrap(), "0 */6 * * *");
        assert_eq!(cron_expression_for_interval(86_400).unwrap(), "0 0 * * *");
        assert_eq!(cron_expression_for_interval(7 * 86_400).unwrap(), "0 0 * * 0");

        assert!(cron_expression_for_interval(45 * 60).is_err());
        assert!(cron_expression_for_interval(5 * 3_600).is_err());
        assert!(cron_expression_for_interval(2 * 86_400).is_err());
        assert!(cron_expression_for_interval(30).is_err());
    }

    #[test]
    fn cron_generation_quotes_paths_and_uses_explicit_expressions() {
        let files = generate(Scheduler::Cron, &spec(900)).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, "diskdelta.cron");
        let contents = &files[0].contents;
        assert!(contents.contains("*/15 * * * * /usr/local/bin/diskdelta scan '/data/my share' --out /var/lib/diskdelta/snapshots.db"), "{contents}");
        assert!(contents.contains("# schedule: every 15m"), "{contents}");

        let mut custom = spec(0);
        custom.interval_seconds = None;
        custom.cron_expression = Some("30 2 * * *".to_string());
        let files = generate(Scheduler::Cron, &custom).unwrap();
        assert!(files[0].contents.contains("30 2 * * * /usr/local/bin/diskdelta"), "{}", files[0].contents);

        let mut bad = spec(0);
        bad.cron_expression = Some("30 2 * *".to_string());
        assert!(generate(Scheduler::Cron, &bad).is_err());
    }

    #[test]
    fn systemd_generation_escapes_specifiers_and_spaces() {
        let mut job = spec(3_600);
        job.args.push("--exclude".to_string());
        job.args.push("100% done".to_string());
        let files = generate(Scheduler::Systemd, &job).unwrap();
        assert_eq!(files.len(), 2);
        let service = &files[0];
        let timer = &files[1];
        assert_eq!(service.filename, "diskdelta.service");
        assert_eq!(timer.filename, "diskdelta.timer");
        assert!(service.contents.contains("Type=oneshot"), "{}", service.contents);
        assert!(
            service
                .contents
                .contains("ExecStart=\"/usr/local/bin/diskdelta\" \"scan\" \"/data/my share\""),
            "{}",
            service.contents
        );
        assert!(
            service.contents.contains("\"100%% done\""),
            "{}",
            service.contents
        );
        assert!(timer.contents.contains("OnActiveSec=3600s"), "{}", timer.contents);
        assert!(timer.contents.contains("OnUnitActiveSec=3600s"), "{}", timer.contents);
        assert!(timer.contents.contains("Unit=diskdelta.service"), "{}", timer.contents);
        assert!(timer.contents.contains("WantedBy=timers.target"), "{}", timer.contents);
    }

    #[test]
    fn task_scheduler_generation_emits_valid_looking_xml() {
        let mut job = spec(5_400);
        job.binary = "C:\\Program Files\\DiskDelta\\diskdelta.exe".to_string();
        job.args = vec![
            "scan".to_string(),
            "C:\\Data & Share".to_string(),
            "--out".to_string(),
            "C:\\ProgramData\\diskdelta\\snapshots.db".to_string(),
        ];
        let files = generate(Scheduler::TaskScheduler, &job).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, "diskdelta.xml");
        let xml = &files[0].contents;
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"), "{xml}");
        assert!(xml.contains("<Interval>PT1H30M</Interval>"), "{xml}");
        assert!(
            xml.contains("<Command>C:\\Program Files\\DiskDelta\\diskdelta.exe</Command>"),
            "{xml}"
        );
        assert!(
            xml.contains("<Arguments>scan &quot;C:\\Data &amp; Share&quot; --out C:\\ProgramData\\diskdelta\\snapshots.db</Arguments>"),
            "{xml}"
        );
        assert!(xml.contains("<StartBoundary>"), "{xml}");
        assert!(xml.trim_end().ends_with("</Task>"), "{xml}");
    }

    #[test]
    fn cron_escapes_percent_signs_and_rejects_control_characters() {
        let mut job = spec(900);
        job.args.push("100% done".to_string());
        let files = generate(Scheduler::Cron, &job).unwrap();
        assert!(
            files[0].contents.contains("'100\\% done'"),
            "{}",
            files[0].contents
        );
        let line = files[0]
            .contents
            .lines()
            .find(|line| line.starts_with("*/15"))
            .unwrap();
        assert!(!line.replace("\\%", "").contains('%'), "{line}");

        for bad in ["line\nbreak", "line\rbreak", "line\u{1b}break"] {
            let mut job = spec(900);
            job.binary = format!("/usr/local/bin/{bad}");
            assert!(generate(Scheduler::Cron, &job).is_err());
            let mut job = spec(900);
            job.args.push(bad.to_string());
            assert!(generate(Scheduler::Cron, &job).is_err());
        }

        let mut job = spec(900);
        job.description = "first\nsecond".to_string();
        let files = generate(Scheduler::Cron, &job).unwrap();
        assert_eq!(files[0].contents.lines().count(), 4, "{}", files[0].contents);
    }

    #[test]
    fn cron_expression_validation_rejects_bad_fields_macros_and_controls() {
        for expression in ["* * * * *", "30 2 * * *", "*/15 0-23 1,15 * 0", "0 0 * * 7"] {
            assert!(validate_cron_expression(expression).is_ok(), "{expression}");
        }
        for macro_name in [
            "@reboot",
            "@yearly",
            "@annually",
            "@monthly",
            "@weekly",
            "@daily",
            "@midnight",
            "@hourly",
        ] {
            assert_eq!(validate_cron_expression(macro_name).unwrap(), macro_name);
        }
        for bad in [
            "@evil",
            "@daily extra",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "* * * * ?",
            "foo * * * *",
            "* * * *",
            "* * * * * *",
            "* * * * *\nrm -rf /",
            "30 2 * * *\r",
            "30\t2 * * *",
            "*/0 * * * *",
            "1,,2 * * * *",
            "5-1 * * * *",
        ] {
            assert!(validate_cron_expression(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn systemd_rejects_control_characters_and_keeps_escaping() {
        let mut job = spec(3_600);
        job.args.push("a$b\\c\"d".to_string());
        let files = generate(Scheduler::Systemd, &job).unwrap();
        assert!(
            files[0].contents.contains("\"a$$b\\\\c\\\"d\""),
            "{}",
            files[0].contents
        );

        for bad in [
            "line\n[Service]\nExecStart=/bin/evil",
            "line\rbreak",
            "tab\there",
            "esc\u{1b}",
        ] {
            let mut job = spec(3_600);
            job.binary = bad.to_string();
            assert!(generate(Scheduler::Systemd, &job).is_err());
            let mut job = spec(3_600);
            job.args.push(bad.to_string());
            assert!(generate(Scheduler::Systemd, &job).is_err());
        }

        let mut job = spec(3_600);
        job.description = "first\nsecond".to_string();
        let files = generate(Scheduler::Systemd, &job).unwrap();
        assert!(!files[0].contents.contains("first\nsecond"));
        assert!(files[0].contents.contains("Description=first second"));
    }

    #[test]
    fn task_scheduler_rejects_control_characters() {
        for bad in ["line\nbreak", "line\rbreak", "tab\there", "esc\u{1b}"] {
            let mut job = spec(3_600);
            job.binary = format!("C:\\DiskDelta\\{bad}.exe");
            assert!(generate(Scheduler::TaskScheduler, &job).is_err());
            let mut job = spec(3_600);
            job.args = vec![bad.to_string()];
            assert!(generate(Scheduler::TaskScheduler, &job).is_err());
            let mut job = spec(3_600);
            job.description = bad.to_string();
            assert!(generate(Scheduler::TaskScheduler, &job).is_err());
        }
        assert_eq!(xml_escape("a\u{1}b&c"), "ab&amp;c");
    }

    #[test]
    fn write_files_refuses_to_overwrite_existing_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "diskdelta-schedule-write-{}-{nanos}",
            std::process::id()
        ));
        let files = vec![GeneratedFile {
            filename: "job.cron".to_string(),
            contents: "first\n".to_string(),
        }];
        let paths = write_files(&directory, &files).unwrap();
        let err = write_files(
            &directory,
            &[GeneratedFile {
                filename: "job.cron".to_string(),
                contents: "second\n".to_string(),
            }],
        )
        .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(&paths[0]).unwrap(), "first\n");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn names_are_restricted_to_safe_filename_characters() {
        assert!(validate_name("diskdelta").is_ok());
        assert!(validate_name("diskdelta-prod_2").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("../evil").is_err());
        assert!(validate_name("a/b").is_err());
    }

    #[test]
    fn iso_durations_and_utc_dates_are_formatted() {
        assert_eq!(iso_duration(30), "PT30S");
        assert_eq!(iso_duration(3_600), "PT1H");
        assert_eq!(iso_duration(5_400), "PT1H30M");
        assert_eq!(iso_duration(86_400), "P1D");
        assert_eq!(iso_duration(604_800), "P7D");
        assert_eq!(format_utc(0), "1970-01-01T00:00:00");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00");
    }
}
