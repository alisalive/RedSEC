//! Nuclei JSON output parser for RedSEC.

use serde_json::{json, Map, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc, parse_iso, pystr, truthy};

fn severity_map(s: &str) -> &'static str {
    match s {
        "low" => "low",
        "medium" => "medium",
        "high" => "high",
        "critical" => "critical",
        "unknown" => "info",
        _ => "info",
    }
}

fn mitre_by_type(protocol: &str) -> (&'static str, &'static str) {
    match protocol {
        "http" | "https" | "websocket" | "headless" => ("T1190", "Initial Access"),
        "tcp" | "udp" | "network" | "ssl" => ("T1046", "Discovery"),
        "dns" => ("T1018", "Discovery"),
        "file" => ("T1083", "Discovery"),
        "code" | "javascript" => ("T1059", "Execution"),
        _ => ("T1190", "Initial Access"),
    }
}

fn strip_scheme(s: &str) -> &str {
    if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        r
    } else {
        s
    }
}

/// Resolve the best target string from a nuclei finding.
fn extract_target(finding: &Map<String, Value>) -> Option<String> {
    if let Some(Value::String(host0)) = finding.get("host") {
        if !host0.is_empty() {
            let host = strip_scheme(host0);
            let host = host.split('/').next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("");
            if !host.is_empty() {
                return Some(host.to_string());
            }
        }
    }

    let matched_at = match finding.get("matched-at") {
        Some(Value::String(s)) => s.as_str(),
        _ => "",
    };
    if !matched_at.is_empty() {
        let m = strip_scheme(matched_at);
        let m = m.split('/').next().unwrap_or("");
        let m = m.split(':').next().unwrap_or("");
        if !m.is_empty() {
            return Some(m.to_string());
        }
    }
    None
}

fn extract_port(finding: &Map<String, Value>) -> Option<i64> {
    for field in ["host", "matched-at"] {
        let value = match finding.get(field) {
            Some(Value::String(s)) => s.as_str(),
            _ => "",
        };
        if value.is_empty() {
            continue;
        }
        let value = strip_scheme(value);
        let host_part = value.split('/').next().unwrap_or("");
        if host_part.contains(':') {
            let port_str = host_part.rsplit(':').next().unwrap_or("");
            if !port_str.is_empty() && port_str.chars().all(|c| c.is_ascii_digit()) {
                if let Ok(p) = port_str.parse::<i64>() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn build_description(
    finding: &Map<String, Value>,
    info: &Map<String, Value>,
    template_id: &str,
    target: &str,
) -> String {
    let name = match info.get("name") {
        Some(v) if truthy(v) => pystr(v),
        _ => template_id.to_string(),
    };
    let matched_at = match finding.get("matched-at") {
        Some(v) => pystr(v),
        None => target.to_string(),
    };
    let matcher = finding.get("matcher-name");

    let mut desc = format!("[{template_id}] {name} detected on {matched_at}");
    if let Some(m) = matcher {
        if truthy(m) {
            desc.push_str(&format!(" (matcher: {})", pystr(m)));
        }
    }
    desc
}

fn build_tags(info: &Map<String, Value>, nuclei_severity: &str) -> Vec<String> {
    let mut tags: Vec<String> = vec![
        "vuln-scan".to_string(),
        "nuclei".to_string(),
        nuclei_severity.to_string(),
    ];

    // Nuclei tags from template metadata (list or comma-separated string).
    match info.get("tags") {
        Some(Value::String(s)) => {
            for t in s.split(',') {
                let t = t.trim();
                if !t.is_empty() {
                    tags.push(t.to_string());
                }
            }
        }
        Some(Value::Array(arr)) => {
            for t in arr {
                tags.push(pystr(t));
            }
        }
        _ => {}
    }

    // Add CVE tag if classification data is present.
    if let Some(Value::Object(class)) = info.get("classification") {
        let cve_ids: Vec<Value> = match class.get("cve-id") {
            Some(Value::String(s)) if !s.is_empty() => vec![Value::String(s.clone())],
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        for cve in cve_ids {
            if let Value::String(s) = &cve {
                if !s.is_empty() && !tags.contains(s) {
                    tags.push(s.to_uppercase());
                }
            }
        }
    }

    tags
}

fn finding_to_event(
    finding: &Map<String, Value>,
    source_file: &str,
    line_num: usize,
) -> Result<Option<RedSecEvent>, String> {
    let Some(target) = extract_target(finding) else {
        return Ok(None);
    };

    let empty = Map::new();
    let info: &Map<String, Value> = match finding.get("info") {
        None => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => return Err("nuclei 'info' field is not an object".to_string()),
    };

    let template_id: String = match finding.get("template-id") {
        Some(v) => pystr(v),
        None => match finding.get("templateID") {
            Some(v) => pystr(v),
            None => "unknown".to_string(),
        },
    };

    let nuclei_severity: String = match info.get("severity") {
        None => "info".to_string(),
        Some(v) => pystr(v).to_lowercase(),
    };
    let severity = severity_map(&nuclei_severity);

    let protocol: String = match finding.get("type") {
        Some(v) => pystr(v).to_lowercase(),
        None => match finding.get("protocol") {
            Some(v) => pystr(v).to_lowercase(),
            None => "http".to_string(),
        },
    };
    let (mitre_technique, mitre_tactic) = mitre_by_type(&protocol);

    let timestamp = match finding.get("timestamp") {
        Some(Value::String(s)) if !s.is_empty() => parse_iso(s).unwrap_or_else(now_utc),
        _ => now_utc(),
    };
    let port = extract_port(finding);
    let description = build_description(finding, info, &template_id, &target);
    let tags = build_tags(info, &nuclei_severity);

    let raw = json!({
        "template_id": template_id,
        "matched_at": finding.get("matched-at").cloned().unwrap_or(Value::Null),
        "host": finding.get("host").cloned().unwrap_or(Value::Null),
        "ip": finding.get("ip").cloned().unwrap_or(Value::Null),
        "protocol": protocol,
        "severity": nuclei_severity,
        "name": info.get("name").cloned().unwrap_or(Value::Null),
        "description": info.get("description").cloned().unwrap_or(Value::Null),
        "tags": info.get("tags").cloned().unwrap_or_else(|| json!([])),
        "classification": info.get("classification").cloned().unwrap_or_else(|| json!({})),
        "matcher_name": finding.get("matcher-name").cloned().unwrap_or(Value::Null),
        "extracted_results": finding.get("extracted-results").cloned().unwrap_or(Value::Null),
        "source_file": source_file,
        "source_line": line_num,
    });

    let mut event = RedSecEvent::new("nuclei", "vuln_found", severity, &target, &description);
    event.timestamp = timestamp;
    event.port = port;
    event.protocol = Some(protocol);
    event.raw = raw;
    event.mitre_technique = Some(mitre_technique.to_string());
    event.mitre_tactic = Some(mitre_tactic.to_string());
    event.tags = tags;
    Ok(Some(event))
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("nuclei-jsonl");

    let mut events: Vec<RedSecEvent> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_num = idx + 1;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            stats.lines_ignored += 1;
            continue;
        }
        stats.lines_total += 1;
        let Ok(finding) = serde_json::from_str::<Value>(line) else {
            // Nuclei sometimes emits non-JSON status/progress lines — count
            // them so format drift is visible instead of silently dropped.
            stats.record_unparsed(line);
            continue;
        };
        let Value::Object(finding) = finding else {
            stats.record_unparsed(line);
            continue;
        };
        match finding_to_event(&finding, &abs_path, line_num) {
            Ok(Some(event)) => events.push(event),
            Ok(None) => stats.record_unparsed(line),
            Err(_) => stats.record_unparsed(line),
        }
    }
    Ok(ParseOutcome { events, stats })
}
