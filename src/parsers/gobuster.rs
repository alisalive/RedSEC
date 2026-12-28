//! Gobuster output parser (directory / vhost mode text output).

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{host_from_url, read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc, parse_url_host_port};

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\[\+\]\s+Url:\s+(?P<url>\S+)").unwrap())
}

fn result_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d+)\)(?:\s+\[Size:\s*(?P<size>\d+)\])?").unwrap()
    })
}

fn status_severity(status: i64) -> &'static str {
    match status {
        200 | 201 | 204 => "low",
        301 | 302 => "info",
        401 | 403 | 500 => "medium",
        _ => "info",
    }
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();
    let mut stats = ParseStats::new("gobuster-text");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut base_url = String::new();
    let mut target = String::new();
    let mut port: Option<i64> = None;

    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;

        if let Some(cap) = url_re().captures(trimmed.trim()) {
            base_url = cap["url"].to_string();
            let (h, p) = parse_url_host_port(&base_url);
            target = if h.contains("://") { host_from_url(&h) } else { h.to_ascii_lowercase() };
            port = p;
            stats.lines_ignored += 1;
            continue;
        }

        if let Some(cap) = result_re().captures(trimmed.trim()) {
            let path = &cap["path"];
            let status: i64 = cap["status"].parse().unwrap_or(0);
            let size = cap.name("size").map(|m| m.as_str().to_string());
            let base = if base_url.is_empty() {
                target.clone()
            } else {
                base_url.trim_end_matches('/').to_string()
            };
            let url = format!("{base}{path}");
            let description = match &size {
                Some(sz) => format!("[{status}] {url} (size={sz})"),
                None => format!("[{status}] {url}"),
            };
            let raw = json!({
                "url": url, "path": path, "status": status, "size": size,
                "source_file": abs_path,
            });
            let mut event = RedSecEvent::new(
                "gobuster",
                "dir_found",
                status_severity(status),
                &target,
                &description,
            );
            event.timestamp = ts;
            event.port = port;
            event.protocol = Some("http".to_string());
            event.raw = raw;
            event.tags = vec!["web-fuzz".to_string(), "dir-brute".to_string()];
            events.push(event);
            continue;
        }

        let t = trimmed.trim();
        if t.chars().all(|c| c == '=' || c == '-')
            || t.starts_with("Gobuster")
            || t.starts_with("[+]")
            || t.starts_with("Starting")
            || t.starts_with("Finished")
            || t.starts_with("Progress")
            || t.starts_with("by ")
            || t.starts_with("202")
        {
            stats.lines_ignored += 1;
            continue;
        }
        stats.record_unparsed(t);
    }

    Ok(ParseOutcome { events, stats })
}
