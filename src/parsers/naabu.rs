//! Naabu output parser (JSONL with -json, or `host:port` text with -silent).

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc, parse_iso, pyint, pystr};

fn hostport_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?P<host>\[?[0-9A-Za-z_.\-:]+\]?):(?P<port>\d{1,5})$").unwrap())
}

fn port_to_event(
    host: &str,
    port: i64,
    protocol: &str,
    ts: chrono::DateTime<chrono::Utc>,
    abs_path: &str,
) -> RedSecEvent {
    let target = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    let description = format!(
        "Open {} port {} on {}",
        protocol.to_uppercase(),
        port,
        target
    );
    let raw = json!({
        "host": target, "port": port, "protocol": protocol, "source_file": abs_path,
    });
    let mut event = RedSecEvent::new("naabu", "port_scan", "info", &target, &description);
    event.timestamp = ts;
    event.port = Some(port);
    event.protocol = Some(protocol.to_string());
    event.raw = raw;
    event.tags = vec!["port-scan".to_string(), "recon".to_string()];
    event
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let now = now_utc();
    let mut stats = ParseStats::new("naabu-jsonl");
    let mut events: Vec<RedSecEvent> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_total += 1;

        if trimmed.starts_with('{') {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Object(obj)) => {
                    let host = obj
                        .get("host")
                        .or_else(|| obj.get("ip"))
                        .map(pystr)
                        .unwrap_or_default();
                    let port = obj.get("port").and_then(pyint);
                    match (host.is_empty(), port) {
                        (false, Some(port)) => {
                            let protocol = obj
                                .get("protocol")
                                .map(pystr)
                                .unwrap_or_else(|| "tcp".to_string())
                                .to_ascii_lowercase();
                            let ts = obj
                                .get("timestamp")
                                .and_then(|v| v.as_str())
                                .and_then(parse_iso)
                                .unwrap_or(now);
                            events.push(port_to_event(&host, port, &protocol, ts, &abs_path));
                        }
                        _ => stats.record_unparsed(trimmed),
                    }
                }
                _ => stats.record_unparsed(trimmed),
            }
            continue;
        }

        if let Some(cap) = hostport_re().captures(trimmed) {
            let port: i64 = cap["port"].parse().unwrap_or(0);
            if (0..=65535).contains(&port) {
                events.push(port_to_event(&cap["host"], port, "tcp", now, &abs_path));
                continue;
            }
        }
        stats.record_unparsed(trimmed);
    }

    Ok(ParseOutcome { events, stats })
}
