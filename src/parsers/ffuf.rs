//! Ffuf JSON output parser for RedSEC.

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

fn result_to_event(entry: &Map<String, Value>, source_file: &str) -> Result<Option<RedSecEvent>, String> {
    let url: Option<String> = match entry.get("url") {
        Some(v) if truthy(v) => Some(pystr(v)),
        _ => match entry.get("input") {
            None => None,
            Some(Value::Object(inp)) => match inp.get("FUZZ") {
                Some(v) if truthy(v) => Some(pystr(v)),
                _ => None,
            },
            Some(Value::Null) => None,
            Some(_) => return Err("ffuf 'input' field is not an object".to_string()),
        },
    };
    let Some(url) = url else {
        return Ok(None);
    };

    let status = int_or_err(entry.get("status"), 0)?;
    let length = int_or_err(entry.get("length"), 0)?;
    let words = int_or_err(entry.get("words"), 0)?;

    let (target, port) = parse_url_host_port(&url);
    let severity = status_severity(status);

    let description = format!("[{status}] {url} (length={length}, words={words})");

    let raw = json!({
        "url": url,
        "status": status,
        "length": length,
        "words": words,
        "lines": entry.get("lines").cloned().unwrap_or(Value::Null),
        "duration": entry.get("duration").cloned().unwrap_or(Value::Null),
        "source_file": source_file,
    });

    let mut event = RedSecEvent::new("ffuf", "dir_found", severity, &target, &description);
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
    let mut stats = ParseStats::new("ffuf-json");

    let data: Value = serde_json::from_str(&text)
        .map_err(|_| format!("Malformed JSON in ffuf output: {file_path}"))?;
    let Value::Object(obj) = &data else {
        return Err(format!("Missing 'results' key in ffuf output: {file_path}"));
    };
    let Some(Value::Array(results)) = obj.get("results") else {
        return Err(format!("Missing 'results' key in ffuf output: {file_path}"));
    };
    if let Some(cmdline) = obj.get("commandline").and_then(|v| v.as_str()) {
        stats.format_version = None;
        let _ = cmdline;
    }

    let mut events: Vec<RedSecEvent> = Vec::new();
    for entry in results {
        stats.lines_total += 1;
        let Value::Object(entry) = entry else {
            stats.record_unparsed("non-object entry in ffuf results");
            continue;
        };
        match result_to_event(entry, &abs_path)? {
            Some(event) => events.push(event),
            None => stats.record_unparsed("ffuf entry without url/input.FUZZ"),
        }
    }
    Ok(ParseOutcome { events, stats })
}
