//! Alert delivery for Stage 4.
//!
//! Alerts are built from a [`BaselineReport`](crate::baseline::BaselineReport):
//! only groups marked `ABOVE` (the latest growth exceeded both the rolling
//! baseline multiplier and the minimum absolute growth guard) are delivered.
//!
//! The transport is a small webhook client implemented with the standard
//! library for `http://` URLs. `https://` endpoints are sent through `curl`
//! (override the binary with `DISKDELTA_CURL`) so the build stays
//! dependency-free while still supporting real Slack and webhook relays.
//!
//! Slack and email are thin wrappers around the same transport:
//!
//! - generic webhook: the full JSON alert document;
//! - Slack incoming webhook: `{"text": "..."}`;
//! - email relay webhook: `{"type": "email", "to": [...], "subject", "text"}`.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::baseline::{BaselineGroup, BaselineReport};
use crate::{human_bytes, human_bytes_signed, Result};

pub const DEFAULT_TIMEOUT_SECONDS: u64 = 10;

/// Destinations for alerts. All configured destinations receive the same
/// flagged groups, formatted for that destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertOptions {
    /// Generic JSON webhook URL.
    pub webhook: Option<String>,
    /// Slack incoming webhook URL.
    pub slack_webhook: Option<String>,
    /// Email relay webhook URL. Requires at least one `email_to` recipient.
    pub email_webhook: Option<String>,
    /// Recipients passed to the email relay webhook.
    pub email_to: Vec<String>,
    /// Network timeout in seconds for each delivery attempt.
    pub timeout_seconds: u64,
}

impl Default for AlertOptions {
    fn default() -> Self {
        AlertOptions {
            webhook: None,
            slack_webhook: None,
            email_webhook: None,
            email_to: Vec::new(),
            timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
        }
    }
}

impl AlertOptions {
    pub fn is_configured(&self) -> bool {
        self.webhook.is_some() || self.slack_webhook.is_some() || self.email_webhook.is_some()
    }

    /// Check option combinations and URL syntax before a scan or report runs,
    /// so a typo fails fast instead of being discovered after an alert fires.
    pub fn validate(&self) -> Result<()> {
        if self.email_webhook.is_some() != !self.email_to.is_empty() {
            return Err("--email-webhook and --email-to must be given together".into());
        }
        if self.timeout_seconds == 0 {
            return Err("alert timeout must be greater than zero".into());
        }
        for (label, url) in [
            ("--webhook", self.webhook.as_deref()),
            ("--slack-webhook", self.slack_webhook.as_deref()),
            ("--email-webhook", self.email_webhook.as_deref()),
        ] {
            if let Some(url) = url {
                parse_url(url).map_err(|err| format!("{label}: {err}"))?;
            }
        }
        Ok(())
    }

    pub fn destinations(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.webhook.is_some() {
            names.push("webhook");
        }
        if self.slack_webhook.is_some() {
            names.push("slack");
        }
        if self.email_webhook.is_some() {
            names.push("email");
        }
        names
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverySummary {
    /// Number of above-baseline groups included in the notification.
    pub groups: usize,
    /// Destinations that accepted the notification.
    pub destinations: Vec<&'static str>,
}

impl DeliverySummary {
    pub fn sent(&self) -> bool {
        !self.destinations.is_empty()
    }
}

/// Deliver a report's flagged groups to every configured destination.
///
/// When no group is above baseline this is a no-op and returns zero groups and
/// no destinations, so noise control lives entirely in the baseline decision.
pub fn deliver(report: &BaselineReport, options: &AlertOptions) -> Result<DeliverySummary> {
    options.validate()?;

    let groups = report.above_baseline();
    if groups == 0 {
        return Ok(DeliverySummary {
            groups: 0,
            destinations: Vec::new(),
        });
    }

    let timeout = Duration::from_secs(options.timeout_seconds.max(1));
    let mut destinations = Vec::new();
    let mut errors = Vec::new();

    if let Some(url) = &options.webhook {
        let body = build_webhook_payload(report);
        match post_json(url, &body, timeout) {
            Ok(()) => destinations.push("webhook"),
            Err(err) => errors.push(format!("webhook: {err}")),
        }
    }
    if let Some(url) = &options.slack_webhook {
        let body = build_slack_payload(report);
        match post_json(url, &body, timeout) {
            Ok(()) => destinations.push("slack"),
            Err(err) => errors.push(format!("slack: {err}")),
        }
    }
    if let Some(url) = &options.email_webhook {
        let body = build_email_payload(report, &options.email_to);
        match post_json(url, &body, timeout) {
            Ok(()) => destinations.push("email"),
            Err(err) => errors.push(format!("email: {err}")),
        }
    }

    if !errors.is_empty() {
        return Err(format!("alert delivery failed: {}", errors.join("; ")).into());
    }

    Ok(DeliverySummary {
        groups,
        destinations,
    })
}

fn flagged_groups(report: &BaselineReport) -> Vec<&BaselineGroup> {
    report.groups.iter().filter(|group| group.exceeded).collect()
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn push_json_f64(out: &mut String, value: f64) {
    if value.is_finite() {
        let _ = write!(out, "{value}");
    } else {
        out.push_str("null");
    }
}

fn push_groups_json(out: &mut String, report: &BaselineReport) {
    out.push('[');
    for (index, group) in flagged_groups(report).into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"group\":");
        push_json_string(out, &group.name);
        let _ = write!(
            out,
            ",\"current_bytes\":{},\"previous_bytes\":{},\"latest_delta_bytes\":{},\
             \"latest_rate_bytes_per_day\":",
            group.current_bytes, group.previous_bytes, group.latest_delta
        );
        push_json_f64(out, group.latest_rate_per_day);
        out.push_str(",\"baseline_rate_bytes_per_day\":");
        push_json_f64(out, group.baseline_rate_per_day);
        out.push_str(",\"threshold_bytes_per_day\":");
        push_json_f64(out, group.threshold_rate_per_day);
        out.push_str(",\"ratio\":");
        match group.ratio {
            Some(ratio) => push_json_f64(out, ratio),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push(']');
}

/// Generic webhook payload. It is a self-contained JSON document containing the
/// snapshot identity, baseline method, and the flagged groups.
pub fn build_webhook_payload(report: &BaselineReport) -> String {
    let mut out = String::from("{");
    out.push_str("\"event\":\"diskdelta.alert\",\"version\":1,\"root\":");
    push_json_string(&mut out, &report.root);
    let _ = write!(
        out,
        ",\"snapshot_id\":{},\"scanned_at\":{},\"group_by\":",
        report.snapshot_id, report.scanned_at
    );
    push_json_string(&mut out, report.group_by.as_str());
    let _ = write!(
        out,
        ",\"window\":{},\"baseline_intervals\":{},\"multiplier\":",
        report.window, report.baseline_intervals
    );
    push_json_f64(&mut out, report.multiplier);
    let _ = write!(
        out,
        ",\"min_growth_bytes\":{},\"above_baseline\":{},\"groups\":",
        report.min_growth_bytes,
        report.above_baseline()
    );
    push_groups_json(&mut out, report);
    out.push('}');
    out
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

/// Human-readable alert body shared by the Slack and email wrappers.
pub fn summary_text(report: &BaselineReport) -> String {
    let groups = flagged_groups(report);
    let mut out = format!(
        "DiskDelta alert: {} group(s) above baseline for {} (snapshot #{}, scanned_at {})",
        groups.len(),
        report.root,
        report.snapshot_id,
        report.scanned_at
    );
    for group in groups {
        let _ = write!(
            out,
            "\n- {}: {} (current {}, latest {}/day, baseline {}/day, threshold {}/day, ratio {})",
            group.name,
            human_bytes_signed(group.latest_delta),
            human_bytes(group.current_bytes),
            format_rate(group.latest_rate_per_day),
            format_rate(group.baseline_rate_per_day),
            format_rate(group.threshold_rate_per_day),
            format_ratio(group.ratio),
        );
    }
    out
}

/// Slack incoming webhook payload: just the `text` field Slack expects.
pub fn build_slack_payload(report: &BaselineReport) -> String {
    let mut out = String::from("{\"text\":");
    push_json_string(&mut out, &summary_text(report));
    out.push('}');
    out
}

fn email_subject(report: &BaselineReport) -> String {
    format!(
        "DiskDelta alert: {} group(s) above baseline for {}",
        report.above_baseline(),
        report.root
    )
}

/// Email relay webhook payload. The relay is expected to turn the recipients,
/// subject, and text into an email; keeping delivery behind the same webhook
/// transport avoids linking an SMTP stack into DiskDelta.
pub fn build_email_payload(report: &BaselineReport, recipients: &[String]) -> String {
    let mut out = String::from("{\"type\":\"email\",\"to\":[");
    for (index, recipient) in recipients.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_json_string(&mut out, recipient);
    }
    out.push_str("],\"subject\":");
    push_json_string(&mut out, &email_subject(report));
    out.push_str(",\"text\":");
    push_json_string(&mut out, &summary_text(report));
    let _ = write!(
        out,
        ",\"event\":\"diskdelta.alert\",\"root\":"
    );
    push_json_string(&mut out, &report.root);
    let _ = write!(
        out,
        ",\"snapshot_id\":{},\"scanned_at\":{},\"above_baseline\":{},\"groups\":",
        report.snapshot_id,
        report.scanned_at,
        report.above_baseline()
    );
    push_groups_json(&mut out, report);
    out.push('}');
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    host: String,
    port: u16,
    host_header: String,
    path: String,
    secure: bool,
}

fn parse_url(url: &str) -> Result<ParsedUrl> {
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("webhook URL '{trimmed}' must start with http:// or https://"))?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        other => {
            return Err(format!(
                "unsupported webhook URL scheme '{other}' (use http or https)"
            )
            .into());
        }
    };
    if rest.is_empty() {
        return Err("webhook URL is missing a host".into());
    }

    let split = rest.find(|ch| ch == '/' || ch == '?');
    let (authority, suffix) = match split {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("webhook URL is missing a host".into());
    }
    if authority.contains('@') {
        return Err("webhook URL credentials are not supported".into());
    }

    let default_port = if secure { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or("webhook URL has an unterminated IPv6 host")?;
        let host = stripped[..end].to_string();
        let after = &stripped[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_text) = after.strip_prefix(':') {
            parse_port(port_text)?
        } else {
            return Err("webhook URL has invalid characters after IPv6 host".into());
        };
        (host, port)
    } else if let Some((host, port_text)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("IPv6 webhook hosts must be wrapped in [brackets]".into());
        }
        (host.to_string(), parse_port(port_text)?)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err("webhook URL is missing a host".into());
    }

    let path = if suffix.is_empty() {
        "/".to_string()
    } else if suffix.starts_with('?') {
        format!("/{suffix}")
    } else {
        suffix.to_string()
    };

    Ok(ParsedUrl {
        host,
        port,
        host_header: authority.to_string(),
        path,
        secure,
    })
}

fn parse_port(text: &str) -> Result<u16> {
    let port = text
        .parse::<u16>()
        .map_err(|_| format!("webhook URL has invalid port '{text}'"))?;
    if port == 0 {
        return Err("webhook URL port must be greater than zero".into());
    }
    Ok(port)
}

fn post_json(url: &str, body: &str, timeout: Duration) -> Result<()> {
    let parsed = parse_url(url)?;
    if parsed.secure {
        return post_with_curl(url, body, timeout);
    }
    post_http(&parsed, body, timeout)
}

fn post_http(parsed: &ParsedUrl, body: &str, timeout: Duration) -> Result<()> {
    let mut addresses = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|err| format!("cannot resolve {}: {err}", parsed.host))?;
    let address = addresses
        .next()
        .ok_or_else(|| format!("no addresses found for {}", parsed.host))?;

    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|err| format!("cannot connect to {}:{}: {err}", parsed.host, parsed.port))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let request = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: diskdelta/{}\r\n\
         Content-Type: application/json\r\n\
         Accept: */*\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        parsed.path,
        parsed.host_header,
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;

    let response = read_response(&mut stream)?;
    let (status, response_body) = parse_response(&response)?;
    if !(200..300).contains(&status) {
        let excerpt = response_body.trim();
        if excerpt.is_empty() {
            return Err(format!("webhook returned HTTP {status}").into());
        }
        let excerpt: String = excerpt.chars().take(200).collect();
        return Err(format!("webhook returned HTTP {status}: {excerpt}").into());
    }
    Ok(())
}

fn read_response(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(header_end) = find_bytes(&buffer, b"\r\n\r\n") {
            let header_text = String::from_utf8_lossy(&buffer[..header_end]);
            let content_length = header_text.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            });
            if let Some(length) = content_length {
                let expected = header_end + 4 + length;
                while buffer.len() < expected {
                    let read = stream.read(&mut chunk)?;
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
            }
            break;
        }
    }
    Ok(buffer)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_response(response: &[u8]) -> Result<(u16, String)> {
    let header_end = find_bytes(response, b"\r\n\r\n");
    let (headers, body) = match header_end {
        Some(index) => (
            String::from_utf8_lossy(&response[..index]).into_owned(),
            String::from_utf8_lossy(&response[index + 4..]).into_owned(),
        ),
        None => (String::from_utf8_lossy(response).into_owned(), String::new()),
    };
    let status_line = headers.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let protocol = parts.next().unwrap_or("");
    if !protocol.starts_with("HTTP/") {
        return Err(format!("invalid webhook response: '{status_line}'").into());
    }
    let status = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid webhook status line: '{status_line}'"))?;
    Ok((status, body))
}

fn post_with_curl(url: &str, body: &str, timeout: Duration) -> Result<()> {
    let program = std::env::var_os("DISKDELTA_CURL").unwrap_or_else(|| "curl".into());
    let mut child = Command::new(program)
        .arg("--silent")
        .arg("--show-error")
        .arg("--max-time")
        .arg(timeout.as_secs().max(1).to_string())
        .arg("--request")
        .arg("POST")
        .arg("--header")
        .arg("Content-Type: application/json")
        .arg("--data-binary")
        .arg("@-")
        .arg("--write-out")
        .arg("\n%{http_code}")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            format!(
                "HTTPS webhook delivery requires curl (set DISKDELTA_CURL to override): {err}"
            )
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(body.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = stderr.trim();
        return Err(format!(
            "curl failed for webhook{}",
            if message.is_empty() {
                String::new()
            } else {
                format!(": {message}")
            }
        )
        .into());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let status = stdout
        .trim_end()
        .rsplit('\n')
        .next()
        .unwrap_or("")
        .trim();
    let code = status
        .parse::<u16>()
        .map_err(|_| format!("curl returned an invalid HTTP status '{status}'"))?;
    if !(200..300).contains(&code) {
        return Err(format!("webhook returned HTTP {code}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{BaselineGroup, GroupBy};
    use crate::owners::OwnerCache;
    use crate::store::{self, NewSnapshot};
    use crate::{KIND_DIR, KIND_FILE};
    use rusqlite::Connection;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Instant;

    fn sample_report() -> BaselineReport {
        BaselineReport {
            snapshot_id: 4,
            root: "/data/my \"share\"".to_string(),
            scanned_at: 1_796_615_561,
            group_by: GroupBy::Directory,
            window: 5,
            baseline_snapshot_ids: vec![1, 2, 3],
            baseline_intervals: 2,
            multiplier: 2.0,
            min_growth_bytes: 100_000,
            latest_elapsed_seconds: 86_400,
            groups: vec![
                BaselineGroup {
                    name: "data/logs".to_string(),
                    current_bytes: 60_000,
                    previous_bytes: 28_000,
                    latest_delta: 32_000,
                    latest_rate_per_day: 32_000.0,
                    baseline_rate_per_day: 4_000.0,
                    threshold_rate_per_day: 8_000.0,
                    ratio: Some(8.0),
                    exceeded: true,
                },
                BaselineGroup {
                    name: "data/cache".to_string(),
                    current_bytes: 1_000,
                    previous_bytes: 900,
                    latest_delta: 100,
                    latest_rate_per_day: 100.0,
                    baseline_rate_per_day: 100.0,
                    threshold_rate_per_day: 200.0,
                    ratio: Some(1.0),
                    exceeded: false,
                },
            ],
        }
    }

    fn spawn_server(
        status: &'static str,
        response_body: &'static str,
    ) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_secs(5);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_nonblocking(false);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            let request = format!(
                "{}\n{}",
                request_line.trim_end(),
                String::from_utf8_lossy(&body)
            );
            let _ = sender.send(request);

            let mut stream = reader.into_inner();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        (format!("http://{address}/hook"), receiver, handle)
    }

    #[test]
    fn webhook_payload_contains_only_flagged_groups_and_escapes_text() {
        let report = sample_report();
        let json = build_webhook_payload(&report);
        assert!(json.contains("\"event\":\"diskdelta.alert\""), "{json}");
        assert!(json.contains("\"root\":\"/data/my \\\"share\\\"\""), "{json}");
        assert!(json.contains("\"above_baseline\":1"), "{json}");
        assert!(json.contains("\"group\":\"data/logs\""), "{json}");
        assert!(!json.contains("data/cache"), "{json}");
        assert!(json.contains("\"latest_delta_bytes\":32000"), "{json}");
        assert!(json.contains("\"ratio\":8"), "{json}");

        let slack = build_slack_payload(&report);
        assert!(slack.starts_with("{\"text\":\"DiskDelta alert: 1 group(s) above baseline"), "{slack}");
        assert!(slack.contains("data/logs"), "{slack}");
        assert!(!slack.contains("data/cache"), "{slack}");
        // The newline in the message is escaped inside JSON.
        assert!(slack.contains("\\n- data/logs:"), "{slack}");

        let email = build_email_payload(&report, &["ops@example.com".to_string()]);
        assert!(email.contains("\"type\":\"email\""), "{email}");
        assert!(email.contains("\"to\":[\"ops@example.com\"]"), "{email}");
        assert!(email.contains("\"subject\":\"DiskDelta alert: 1 group(s) above baseline for /data/my \\\"share\\\"\""), "{email}");
        assert!(email.contains("\\n- data/logs:"), "{email}");
    }

    #[test]
    fn options_validate_email_pairs_and_urls() {
        let mut options = AlertOptions::default();
        assert!(!options.is_configured());
        options.validate().unwrap();

        options.email_to.push("ops@example.com".to_string());
        assert!(options.validate().is_err());
        options.email_webhook = Some("https://relay.example/jobs".to_string());
        options.validate().unwrap();
        assert_eq!(options.destinations(), vec!["email"]);

        let mut bad = AlertOptions::default();
        bad.webhook = Some("ftp://example.com/hook".to_string());
        assert!(bad.validate().is_err());
        bad.webhook = Some("https://example.com/hook".to_string());
        bad.validate().unwrap();
    }

    #[test]
    fn parse_url_handles_ports_ipv6_and_query_paths() {
        let parsed = parse_url("http://example.com:8080/a/b?x=1").unwrap();
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 8080);
        assert_eq!(parsed.path, "/a/b?x=1");
        assert!(!parsed.secure);

        let parsed = parse_url("http://[::1]:9000").unwrap();
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port, 9000);
        assert_eq!(parsed.host_header, "[::1]:9000");
        assert_eq!(parsed.path, "/");

        let parsed = parse_url("https://hooks.example.com?token=1").unwrap();
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/?token=1");
        assert!(parsed.secure);

        assert!(parse_url("example.com/hook").is_err());
        assert!(parse_url("http://").is_err());
        assert!(parse_url("http://example.com:0").is_err());
    }

    #[test]
    fn deliver_posts_to_all_configured_destinations() {
        let report = sample_report();
        let (generic_url, generic_rx, generic_handle) = spawn_server("200 OK", "ok");
        let (slack_url, slack_rx, slack_handle) = spawn_server("204 No Content", "");
        let (email_url, email_rx, email_handle) = spawn_server("200 OK", "queued");

        let options = AlertOptions {
            webhook: Some(generic_url),
            slack_webhook: Some(slack_url),
            email_webhook: Some(email_url),
            email_to: vec!["ops@example.com".to_string()],
            timeout_seconds: 5,
        };
        let summary = deliver(&report, &options).unwrap();
        assert!(summary.sent());
        assert_eq!(summary.groups, 1);
        assert_eq!(summary.destinations, vec!["webhook", "slack", "email"]);

        generic_handle.join().unwrap();
        slack_handle.join().unwrap();
        email_handle.join().unwrap();

        let generic = generic_rx.recv().unwrap();
        assert!(generic.starts_with("POST /hook HTTP/1.1"), "{generic}");
        assert!(generic.contains("\"event\":\"diskdelta.alert\""), "{generic}");
        let slack = slack_rx.recv().unwrap();
        assert!(slack.contains("\"text\":\"DiskDelta alert:"), "{slack}");
        let email = email_rx.recv().unwrap();
        assert!(email.contains("\"type\":\"email\""), "{email}");
        assert!(email.contains("\"to\":[\"ops@example.com\"]"), "{email}");
    }

    #[test]
    fn no_flagged_groups_sends_nothing_and_errors_are_reported() {
        let mut report = sample_report();
        for group in &mut report.groups {
            group.exceeded = false;
        }
        let options = AlertOptions {
            webhook: Some("http://127.0.0.1:1/hook".to_string()),
            ..AlertOptions::default()
        };
        let summary = deliver(&report, &options).unwrap();
        assert!(!summary.sent());
        assert_eq!(summary.groups, 0);

        let report = sample_report();
        let (url, _rx, handle) = spawn_server("500 Internal Server Error", "boom");
        let options = AlertOptions {
            webhook: Some(url),
            timeout_seconds: 5,
            ..AlertOptions::default()
        };
        let err = deliver(&report, &options).unwrap_err().to_string();
        assert!(err.contains("HTTP 500"), "{err}");
        handle.join().unwrap();
    }

    #[test]
    fn deliver_integrates_with_baseline_database() {
        let conn = Connection::open_in_memory().unwrap();
        store::configure_write(&conn).unwrap();
        store::ensure_schema(&conn).unwrap();

        let mut owner_cache = OwnerCache::new();
        let add = |scanned_at: i64, size: u64| {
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
            tx.execute(
                "INSERT INTO entry (snapshot_id, path, kind, size, allocated, uid, gid)
                 VALUES (?1, '.', ?2, 64, 64, NULL, NULL)",
                rusqlite::params![id, KIND_DIR],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO entry (snapshot_id, path, kind, size, allocated, uid, gid)
                 VALUES (?1, 'data', ?2, 64, 64, NULL, NULL)",
                rusqlite::params![id, KIND_DIR],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO entry (snapshot_id, path, kind, size, allocated, uid, gid)
                 VALUES (?1, 'data/a.bin', ?2, ?3, ?3, 1000, 1000)",
                rusqlite::params![id, KIND_FILE, size as i64],
            )
            .unwrap();
            store::write_directory_rollups(&tx, id).unwrap();
            store::finish_snapshot(&tx, id, 0, 1, size + 128, size + 128, 0).unwrap();
            tx.commit().unwrap();
            id
        };
        add(0, 1_000_000);
        add(86_400, 2_000_000);
        add(2 * 86_400, 3_000_000);
        add(3 * 86_400, 9_000_000);

        let report =
            crate::baseline::compute_with_cache(&conn, None, &Default::default(), &mut owner_cache)
                .unwrap();
        let data = report.groups.iter().find(|group| group.name == "data").unwrap();
        assert!(data.exceeded);
        assert!(!build_webhook_payload(&report).is_empty());
    }
}
