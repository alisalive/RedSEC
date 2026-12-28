//! Cobalt Strike beacon / teamserver log parser (text logs under `logs/`).
//!
//! Recognised line shapes:
//! `01/15 12:00:00 beacon> sleep 60`
//! `2024-01-15 12:00:00 [1234] dc01:4444> shell whoami`
//! `2024-01-15T12:00:00Z beacon> checkin`

use chrono::{Datelike, NaiveDate, TimeZone, Utc};
use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, fs_basename, now_utc, splitext_stem};

fn md_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<mo>\d{2})/(?P<day>\d{2}) (?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+(?:beacon>|\[[^\]]+\]\s+\S+>)\s*(?P<cmd>.*)$").unwrap()
    })
}

fn iso_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+\-]\d{2}:?\d{2})?)\s+(?:beacon>|\[[^\]]+\]\s+\S+>)\s*(?P<cmd>.*)$").unwrap()
    })
}

fn host_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[[^\]]+\]\s+(?P<host>[^\s:>]+):\d+>").unwrap())
}

fn infer_target(file_path: &str) -> Option<String> {
    let stem = splitext_stem(fs_basename(file_path));
    let cleaned = stem.trim_start_matches("beacon_").trim_start_matches("beacon-");
    let candidate = cleaned.split('_').next().unwrap_or("");
    if candidate.is_empty() {
        return None;
    }
    let looks_like_host = candidate.contains('.')
        || candidate.chars().all(|c| c.is_ascii_digit() || c == '.')
        || candidate.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    const GENERIC: [&str; 6] = ["beacon", "cobaltstrike", "teamserver", "log", "output", "unknown"];
    if looks_like_host && !GENERIC.contains(&candidate.to_ascii_lowercase().as_str()) {
        Some(candidate.to_ascii_lowercase())
    } else {
        None
    }
}

fn exec_like(cmd: &str) -> bool {
    let c = cmd.trim().to_ascii_lowercase();
    ["shell", "powershell", "powerpick", "execute", "run ", "psexec", "wmic", "cmd "]
        .iter()
        .any(|p| c.starts_with(p) || c.contains(&format!(" {p}")))
}

fn parse_ts_md(mo: u32, day: u32, h: u32, m: u32, s: u32) -> chrono::DateTime<Utc> {
    let now = now_utc();
    let mut year = now.year();
    // Cobalt Strike beacon logs omit the year; a month far in the future means
    // the log belongs to last year (December log read in January).
    if mo > now.month() + 1 {
        year -= 1;
    }
    NaiveDate::from_ymd_opt(year, mo, day)
        .and_then(|d| d.and_hms_opt(h, m, s))
        .and_then(|ndt| Utc.from_local_datetime(&ndt).single())
        .unwrap_or(now)
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("cobaltstrike-log");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let file_target = infer_target(file_path);

    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;

        let (ts, cmd) = if let Some(cap) = md_re().captures(trimmed.trim()) {
            let ts = parse_ts_md(
                cap["mo"].parse().unwrap_or(1),
                cap["day"].parse().unwrap_or(1),
                cap["h"].parse().unwrap_or(0),
                cap["m"].parse().unwrap_or(0),
                cap["s"].parse().unwrap_or(0),
            );
            (ts, cap["cmd"].to_string())
        } else if let Some(cap) = iso_re().captures(trimmed.trim()) {
            let ts = crate::util::parse_iso(&cap["ts"]).unwrap_or_else(now_utc);
            (ts, cap["cmd"].to_string())
        } else {
            stats.lines_ignored += 1;
            continue;
        };

        let host = host_token_re()
            .captures(trimmed)
            .map(|c| c["host"].to_ascii_lowercase())
            .or_else(|| file_target.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let cmd = cmd.trim();
        let is_exec = exec_like(cmd);
        let (event_type, severity) = if is_exec {
            ("command_exec", "medium")
        } else {
            ("c2_checkin", "low")
        };
        let description = if is_exec {
            format!("C2 command via Cobalt Strike on {host}: {cmd}")
        } else {
            format!("Cobalt Strike beacon activity on {host}: {cmd}")
        };
        let raw = json!({
            "command": cmd, "host": host, "source_file": abs_path,
        });
        let mut event = RedSecEvent::new("cobaltstrike", event_type, severity, &host, &description);
        event.timestamp = ts;
        event.raw = raw;
        event.tags = vec![
            "c2".to_string(),
            "cobaltstrike".to_string(),
            "command-and-control".to_string(),
        ];
        events.push(event);
    }

    Ok(ParseOutcome { events, stats })
}
