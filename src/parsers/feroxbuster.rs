//! Feroxbuster JSON output parser for RedSEC.

use serde_json::{json, Map, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, parse_url_host_port, pyint, pystr, truthy};

const MITRE_TECHNIQUE: &str = "T1083";
const MITRE_TACTIC: &str = "Discovery";

fn status_severity(status: i64) -> &'static str {
    match status {
        200 | 201 | 204 => "low",
        301 | 302 => "info",
        401 | 403 | 500 => "medium",
        _ => "info",
    }
}

fn int_or_err(v: Option<&Value>, default: i64) -> Result<i64, String> {
    match v {
        None => Ok(default),
        Some(val) => pyint(val).ok_or_else(|| format!("int() argument must be a number or string, not {val}")),
    }
}

fn response_to_event(obj: &Map<String, Value>, source_file: &str) -> Result<Option<RedSecEvent>, String> {
    let url = match obj.get("url") {
        Some(v) if truthy(v) => pystr(v),
        _ => return Ok(None),
    };

    let status = int_or_err(obj.get("status"), 0)?;
    let content_length_val = match obj.get("content_length") {
        Some(v) => Some(v),
        None => obj.get("size"),
    };
    let content_length = int_or_err(content_length_val, 0)?;
    let word_count_val = match obj.get("word_count") {
        Some(v) => Some(v),
        None => obj.get("words"),
    };
    let word_count = int_or_err(word_count_val, 0)?;
    let method: String = match obj.get("method") {
        Some(v) => pystr(v),
        None => "GET".to_string(),
    };

    let (target, port) = parse_url_host_port(&url);
    let severity = status_severity(status);

    let description = format!("[{status}] {method} {url} (length={content_length})");

    let raw = json!({
        "url": url,
        "status": status,
        "content_length": content_length,
        "word_count": word_count,
        "method": method,
        "line_count": obj.get("line_count").cloned().unwrap_or(Value::Null),
        "source_file": source_file,
    });

    let mut event = RedSecEvent::new("feroxbuster", "dir_found", severity, &target, &description);
    event.port = port;
    event.protocol = Some("http".to_string());
    event.raw = raw;
    event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
    event.mitre_tactic = Some(MITRE_TACTIC.to_string());
    event.tags = vec!["web-fuzz".to_string(), "dir-brute".to_string()];
    Ok(Some(event))
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("feroxbuster-jsonl");

    let mut events: Vec<RedSecEvent> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines_total += 1;
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            stats.record_unparsed(line);
            continue;
        };
        let Value::Object(obj) = obj else {
            stats.record_unparsed(line);
            continue;
        };
        let record_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let is_response = record_type == "response";
        if !is_response {
            // statistics / banner records are expected non-event lines
            stats.lines_ignored += 1;
            continue;
        }
        match response_to_event(&obj, &abs_path)? {
            Some(event) => events.push(event),
            None => stats.record_unparsed(line),
        }
    }
    Ok(ParseOutcome { events, stats })
}
