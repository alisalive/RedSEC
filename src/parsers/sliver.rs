//! Sliver C2 log parser (JSONL or text server logs, best-effort).
//!
//! JSON lines: `{"time":"2024-01-15T12:00:00Z","level":"info","msg":"..."}`
//! Text lines: `2024/01/15 12:00:00 <message>`

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc, parse_iso, pystr};

fn text_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<ts>\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2})\s+(?P<msg>.*)$").unwrap()
    })
}

fn classify(msg: &str) -> Option<(&'static str, &'static str)> {
    let m = msg.to_ascii_lowercase();
    let exec_markers = [
        "exec", "shell", "command", "run ", "spawn", "whoami", "powershell", "download", "upload",
    ];
    let checkin_markers = ["session", "implant", "beacon", "checkin", "check-in", "connect"];
    if exec_markers.iter().any(|k| m.contains(k)) {
        return Some(("command_exec", "medium"));
    }
    if checkin_markers.iter().any(|k| m.contains(k)) {
        return Some(("c2_checkin", "low"));
    }
    None
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let now = now_utc();
    let mut stats = ParseStats::new("sliver-log");
    let mut events: Vec<RedSecEvent> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_total += 1;

        let (ts, msg, host) = if trimmed.starts_with('{') {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Object(obj)) => {
                    let ts = obj
                        .get("time")
                        .or_else(|| obj.get("timestamp"))
                        .or_else(|| obj.get("ts"))
                        .and_then(|v| v.as_str())
                        .and_then(parse_iso)
                        .unwrap_or(now);
                    let msg = obj
                        .get("msg")
                        .or_else(|| obj.get("message"))
                        .or_else(|| obj.get("event"))
                        .or_else(|| obj.get("command"))
                        .map(pystr)
                        .unwrap_or_default();
                    let host = obj
                        .get("hostname")
                        .or_else(|| obj.get("host"))
                        .or_else(|| obj.get("implant"))
                        .map(pystr)
                        .map(|s| s.to_ascii_lowercase());
                    (ts, msg, host)
                }
                _ => {
                    stats.record_unparsed(trimmed);
                    continue;
                }
            }
        } else if let Some(cap) = text_re().captures(trimmed) {
            let normalized = cap["ts"].replace('/', "-").replace('T', " ");
            let ts = parse_iso(&normalized).unwrap_or(now);
            (ts, cap["msg"].to_string(), None)
        } else {
            stats.lines_ignored += 1;
            continue;
        };

        let Some((event_type, severity)) = classify(&msg) else {
            stats.lines_ignored += 1;
            continue;
        };
        let target = host.unwrap_or_else(|| "unknown".to_string());
        let description = format!("Sliver C2 activity on {target}: {}", msg.chars().take(200).collect::<String>());
        let raw = json!({ "message": msg, "host": target, "source_file": abs_path });
        let mut event = RedSecEvent::new("sliver", event_type, severity, &target, &description);
        event.timestamp = ts;
        event.raw = raw;
        event.tags = vec![
            "c2".to_string(),
            "sliver".to_string(),
            "command-and-control".to_string(),
        ];
        events.push(event);
    }

    Ok(ParseOutcome { events, stats })
}
