//! Metasploit JSON output parser for RedSEC.

use serde_json::{json, Map, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, parse_url_host_port, pystr, truthy};

const MITRE_TECHNIQUE: &str = "T1190";
const MITRE_TACTIC: &str = "Initial Access";

fn parse_target(target: &str) -> (String, Option<i64>) {
    if target.contains("://") {
        return parse_url_host_port(target);
    }
    if let Some(idx) = target.rfind(':') {
        let host = &target[..idx];
        let port_part = &target[idx + 1..];
        if !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(p) = port_part.parse::<i64>() {
                return (host.to_string(), Some(p));
            }
        }
    }
    (target.to_string(), None)
}

fn module_to_event(entry: &Map<String, Value>, source_file: &str) -> Option<RedSecEvent> {
    let target_raw: Value = match entry.get("target") {
        Some(v) if truthy(v) => v.clone(),
        _ => match entry.get("rhost") {
            Some(v) if truthy(v) => v.clone(),
            _ => return None,
        },
    };
    let target_raw_str = pystr(&target_raw);
    let (target, port) = parse_target(&target_raw_str);

    let module_name: String = match entry.get("name") {
        Some(v) => pystr(v),
        None => match entry.get("module") {
            Some(v) => pystr(v),
            None => "unknown".to_string(),
        },
    };
    let session_opened = entry.get("session_opened").map(truthy).unwrap_or(false);
    let session_id: Option<String> = {
        let sid = match entry.get("session_id") {
            Some(v) => pystr(v),
            None => String::new(),
        };
        if sid.is_empty() {
            None
        } else {
            Some(sid)
        }
    };
    let payload: Option<&Value> = entry.get("payload");

    let event_type: &str;
    let severity: &str;
    let outcome: String;
    if session_opened {
        event_type = "exploit_success";
        severity = "critical";
        outcome = match &session_id {
            Some(sid) => format!("session opened (session {sid})"),
            None => "session opened".to_string(),
        };
    } else {
        event_type = "vuln_found";
        severity = "high";
        outcome = "no session".to_string();
    }

    let mut description = format!("[{module_name}] {outcome} against {target}");
    if let Some(p) = port {
        if p != 0 {
            description.push_str(&format!(":{p}"));
        }
    }
    if let Some(pl) = payload {
        if truthy(pl) {
            description.push_str(&format!(" | payload: {}", pystr(pl)));
        }
    }

    let raw = json!({
        "module": module_name,
        "target": target_raw,
        "session_opened": session_opened,
        "session_id": session_id,
        "payload": payload.cloned().unwrap_or(Value::Null),
        "source_file": source_file,
    });

    let mut tags = vec!["exploitation".to_string(), "metasploit".to_string()];
    if session_opened {
        tags.push("session".to_string());
    }

    let mut event = RedSecEvent::new("metasploit", event_type, severity, &target, &description);
    event.port = port;
    event.raw = raw;
    event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
    event.mitre_tactic = Some(MITRE_TACTIC.to_string());
    event.tags = tags;
    Some(event)
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("metasploit-json");

    let data: Value = serde_json::from_str(&text)
        .map_err(|_| format!("Malformed JSON in Metasploit output: {file_path}"))?;
    let Value::Object(obj) = &data else {
        return Err(format!(
            "Missing 'modules' key in Metasploit output: {file_path}"
        ));
    };
    let Some(Value::Array(modules)) = obj.get("modules") else {
        return Err(format!(
            "Missing 'modules' key in Metasploit output: {file_path}"
        ));
    };

    let mut events: Vec<RedSecEvent> = Vec::new();
    for entry in modules {
        stats.lines_total += 1;
        let Value::Object(entry) = entry else {
            stats.record_unparsed("non-object entry in metasploit modules");
            continue;
        };
        match module_to_event(entry, &abs_path) {
            Some(event) => events.push(event),
            None => stats.record_unparsed("metasploit module without target/rhost"),
        }
    }
    Ok(ParseOutcome { events, stats })
}
