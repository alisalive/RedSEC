//! Sqlmap JSON output parser for RedSEC.

use serde_json::{json, Map, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, parse_url_host_port, pystr, truthy};

const MITRE_TECHNIQUE: &str = "T1190";
const MITRE_TACTIC: &str = "Initial Access";

fn join_techniques(v: &Value) -> String {
    match v {
        Value::Array(arr) => arr.iter().map(pystr).collect::<Vec<_>>().join(", "),
        Value::String(s) => s.chars().map(|c| c.to_string()).collect::<Vec<_>>().join(", "),
        other => pystr(other),
    }
}

fn entry_to_event(entry: &Map<String, Value>, source_file: &str) -> Option<RedSecEvent> {
    let url = match entry.get("url") {
        Some(v) if truthy(v) => pystr(v),
        _ => return None,
    };

    let dbms: String = match entry.get("dbms") {
        Some(v) => pystr(v),
        None => "unknown".to_string(),
    };
    let data: String = match entry.get("data") {
        Some(v) => pystr(v),
        None => String::new(),
    };
    let techniques: Value = entry.get("techniques").cloned().unwrap_or_else(|| json!([]));
    let place: String = match entry.get("place") {
        Some(v) => pystr(v),
        None => String::new(),
    };
    let parameter: String = match entry.get("parameter") {
        Some(v) => pystr(v),
        None => String::new(),
    };

    let (target, port) = parse_url_host_port(&url);

    let mut desc_parts: Vec<String> = vec![format!("SQL injection confirmed on {url}")];
    if !dbms.is_empty() && dbms != "unknown" {
        desc_parts.push(format!("DBMS: {dbms}"));
    }
    if !place.is_empty() && !parameter.is_empty() {
        desc_parts.push(format!("parameter: {parameter} ({place})"));
    }
    if truthy(&techniques) {
        desc_parts.push(format!("techniques: {}", join_techniques(&techniques)));
    }
    let description = desc_parts.join(" | ");

    let raw = json!({
        "url": url,
        "dbms": dbms,
        "data": data,
        "techniques": techniques,
        "place": place,
        "parameter": parameter,
        "source_file": source_file,
    });

    let mut event = RedSecEvent::new("sqlmap", "sqli_found", "high", &target, &description);
    event.port = port;
    event.protocol = Some("http".to_string());
    event.raw = raw;
    event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
    event.mitre_tactic = Some(MITRE_TACTIC.to_string());
    event.tags = vec!["sqli".to_string(), "web-exploit".to_string()];
    Some(event)
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("sqlmap-json");

    let data: Value = serde_json::from_str(&text)
        .map_err(|_| format!("Malformed JSON in sqlmap output: {file_path}"))?;
    let Value::Array(entries) = data else {
        return Err(format!(
            "Expected a JSON array in sqlmap results file: {file_path}"
        ));
    };

    let mut events: Vec<RedSecEvent> = Vec::new();
    for entry in &entries {
        stats.lines_total += 1;
        let Value::Object(entry) = entry else {
            stats.record_unparsed("non-object entry in sqlmap results");
            continue;
        };
        match entry_to_event(entry, &abs_path) {
            Some(event) => events.push(event),
            None => stats.record_unparsed("sqlmap entry without 'url'"),
        }
    }
    Ok(ParseOutcome { events, stats })
}
