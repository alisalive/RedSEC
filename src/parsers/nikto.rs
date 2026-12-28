//! Nikto text output parser.

use chrono::{NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{host_from_url, read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\+ Target Hostname:\s*(\S+)").unwrap())
}
fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\+ Target IP:\s*(\S+)").unwrap())
}
fn port_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\+ Target Port:\s*(\d+)").unwrap())
}
fn start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\+ Start Time:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})").unwrap())
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("nikto-text");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut target = String::new();
    let mut port: Option<i64> = None;
    let mut ts = now_utc();

    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;
        let t = trimmed.trim();

        if let Some(cap) = host_re().captures(t) {
            target = host_from_url(&cap[1]);
            stats.lines_ignored += 1;
            continue;
        }
        if let Some(cap) = ip_re().captures(t) {
            if target.is_empty() {
                target = cap[1].to_string();
            }
            stats.lines_ignored += 1;
            continue;
        }
        if let Some(cap) = port_re().captures(t) {
            port = cap[1].parse::<i64>().ok();
            stats.lines_ignored += 1;
            continue;
        }
        if let Some(cap) = start_re().captures(t) {
            if let Ok(ndt) = NaiveDateTime::parse_from_str(&cap[1], "%Y-%m-%d %H:%M:%S") {
                if let Some(dt) = Utc.from_local_datetime(&ndt).single() {
                    ts = dt;
                }
            }
            stats.lines_ignored += 1;
            continue;
        }

        if let Some(rest) = t.strip_prefix("+ ") {
            // Header/info lines vs findings.
            let lower = rest.to_ascii_lowercase();
            let is_header = lower.starts_with("target ")
                || lower.starts_with("start time")
                || lower.starts_with("end time")
                || lower.starts_with("server:")
                || lower.starts_with("ssl info")
                || lower.starts_with("root page")
                || lower.starts_with("no cgi")
                || lower.ends_with("host(s) tested")
                || lower.starts_with("nikto");
            if is_header {
                stats.lines_ignored += 1;
                continue;
            }
            let host = if target.is_empty() {
                "unknown".to_string()
            } else {
                target.clone()
            };
            let description = format!("Nikto: {rest}");
            let raw = json!({ "finding": rest, "target": host, "port": port, "source_file": abs_path });
            let mut event = RedSecEvent::new("nikto", "vuln_found", "medium", &host, &description);
            event.timestamp = ts;
            event.port = port;
            event.protocol = Some("http".to_string());
            event.raw = raw;
            event.tags = vec!["web-scan".to_string(), "nikto".to_string()];
            events.push(event);
            continue;
        }

        if t.starts_with('-') || t.starts_with('+') || t.starts_with('!') || t.chars().all(|c| c == '-') {
            stats.lines_ignored += 1;
            continue;
        }
        stats.lines_ignored += 1;
    }

    Ok(ParseOutcome { events, stats })
}
