//! Subfinder JSON output parser for RedSEC.

use serde_json::{json, Map, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, pystr, truthy};

const MITRE_TECHNIQUE: &str = "T1595";
const MITRE_TACTIC: &str = "Reconnaissance";

fn join_sources(v: &Value) -> String {
    match v {
        Value::Array(arr) => arr.iter().map(pystr).collect::<Vec<_>>().join(", "),
        Value::String(s) => s.clone(),
        other => pystr(other),
    }
}

fn entry_to_event(obj: &Map<String, Value>, source_file: &str) -> Option<RedSecEvent> {
    let host = match obj.get("host") {
        Some(v) if truthy(v) => pystr(v),
        _ => return None,
    };

    let input_domain: String = match obj.get("input") {
        Some(v) => pystr(v),
        None => String::new(),
    };

    let sources: Value = match obj.get("source") {
        Some(v) => v.clone(),
        None => obj.get("sources").cloned().unwrap_or_else(|| json!([])),
    };
    let ip: Value = obj.get("ip").cloned().unwrap_or(Value::Null);

    let target = if !input_domain.is_empty() {
        input_domain.clone()
    } else {
        host.clone()
    };

    let mut description = format!("Subdomain discovered: {host}");
    if !input_domain.is_empty() {
        description.push_str(&format!(" (root: {input_domain})"));
    }
    if truthy(&sources) {
        description.push_str(&format!(" via {}", join_sources(&sources)));
    }

    let raw = json!({
        "host": host,
        "input": input_domain,
        "sources": sources,
        "ip": ip,
        "source_file": source_file,
    });

    let mut event = RedSecEvent::new(
        "subfinder",
        "subdomain_found",
        "info",
        &target,
        &description,
    );
    event.raw = raw;
    event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
    event.mitre_tactic = Some(MITRE_TACTIC.to_string());
    event.tags = vec![
        "recon".to_string(),
        "subdomain".to_string(),
        "passive".to_string(),
    ];
    Some(event)
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("subfinder-jsonl");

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
        match entry_to_event(&obj, &abs_path) {
            Some(event) => events.push(event),
            None => stats.record_unparsed(line),
        }
    }
    Ok(ParseOutcome { events, stats })
}
