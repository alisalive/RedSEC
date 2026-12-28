//! BloodHound / SharpHound JSON output parser.
//!
//! SharpHound writes one JSON object per collection type (users.json,
//! computers.json, groups.json, sessions.json, ...):
//! `{"data":[...],"meta":{"type":"users","count":N,"version":4}}`

use serde_json::{json, Value};

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc, pystr, truthy};

fn split_upn(name: &str) -> (String, String) {
    match name.rsplit_once('@') {
        Some((user, domain)) => (user.to_string(), domain.to_string()),
        None => (name.to_string(), String::new()),
    }
}

fn props_of(obj: &serde_json::Map<String, Value>) -> Option<&serde_json::Map<String, Value>> {
    obj.get("properties")
        .or_else(|| obj.get("Properties"))
        .and_then(serde_json::Value::as_object)
}

fn clean_host(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();

    let data: Value = serde_json::from_str(&text)
        .map_err(|_| format!("Malformed JSON in BloodHound output: {file_path}"))?;
    let Value::Object(root) = &data else {
        return Err(format!(
            "Expected a JSON object in BloodHound output: {file_path}"
        ));
    };
    let meta = root.get("meta").and_then(|m| m.as_object());
    let collection_type = meta
        .and_then(|m| m.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let mut stats = ParseStats::new("bloodhound-json");
    stats.format_version = meta
        .and_then(|m| m.get("version"))
        .map(pystr);

    let mut events: Vec<RedSecEvent> = Vec::new();
    let Some(Value::Array(items)) = root.get("data") else {
        stats.record_unparsed("missing 'data' array");
        return Ok(ParseOutcome { events, stats });
    };

    for item in items {
        stats.lines_total += 1;
        let Some(obj) = item.as_object() else {
            stats.record_unparsed("non-object item in data");
            continue;
        };
        match collection_type.as_str() {
            "users" | "groups" => {
                let props = props_of(obj);
                let name = props
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if name.is_empty() {
                    stats.record_unparsed("user/group item without properties.name");
                    continue;
                }
                let (sam, upn_domain) = split_upn(name);
                let domain = props
                    .and_then(|p| p.get("domain"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or(upn_domain);
                let enabled = props
                    .and_then(|p| p.get("enabled"))
                    .map(truthy)
                    .unwrap_or(false);
                let target = if domain.is_empty() {
                    "unknown".to_string()
                } else {
                    domain.to_ascii_lowercase()
                };
                let kind = if collection_type == "users" {
                    "user"
                } else {
                    "group"
                };
                let description = format!(
                    "BloodHound {kind}: {sam} ({target}, enabled={enabled})"
                );
                let raw = json!({
                    "collection": collection_type,
                    "name": name,
                    "sam": sam,
                    "domain": domain,
                    "enabled": enabled,
                    "object_id": obj.get("ObjectIdentifier").cloned().unwrap_or(Value::Null),
                    "source_file": abs_path,
                });
                let mut event =
                    RedSecEvent::new("bloodhound", "account_found", "info", &target, &description);
                event.timestamp = ts;
                event.raw = raw;
                event.user = Some(if domain.is_empty() {
                    sam
                } else {
                    format!("{sam}@{domain}")
                });
                event.tags = vec![
                    "bloodhound".to_string(),
                    "ad-enum".to_string(),
                    collection_type.clone(),
                ];
                events.push(event);
            }
            "computers" => {
                let props = props_of(obj);
                let name = props
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if name.is_empty() {
                    stats.record_unparsed("computer item without properties.name");
                    continue;
                }
                let (host, _domain) = split_upn(name);
                let target = clean_host(&host);
                let operating_system = props
                    .and_then(|p| p.get("operatingsystem"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let mut description = format!("BloodHound computer: {target}");
                if !operating_system.is_empty() {
                    description.push_str(&format!(" ({operating_system})"));
                }
                let raw = json!({
                    "collection": collection_type,
                    "name": name,
                    "host": target,
                    "operating_system": operating_system,
                    "object_id": obj.get("ObjectIdentifier").cloned().unwrap_or(Value::Null),
                    "source_file": abs_path,
                });
                let mut event =
                    RedSecEvent::new("bloodhound", "host_found", "info", &target, &description);
                event.timestamp = ts;
                event.raw = raw;
                event.tags = vec![
                    "bloodhound".to_string(),
                    "ad-enum".to_string(),
                    "computer".to_string(),
                ];
                events.push(event);
            }
            "sessions" => {
                let user = obj
                    .get("User")
                    .or_else(|| obj.get("user"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let results = obj
                    .get("Results")
                    .or_else(|| obj.get("results"))
                    .and_then(|v| v.as_array());
                let Some(results) = results else {
                    stats.record_unparsed("session item without Results");
                    continue;
                };
                for res in results {
                    let computer = res
                        .get("ComputerName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if computer.is_empty() {
                        stats.record_unparsed("session result without ComputerName");
                        continue;
                    }
                    let (host, _d) = split_upn(computer);
                    let target = clean_host(&host);
                    let description = format!("BloodHound session: user {user} logged on {target}");
                    let raw = json!({
                        "collection": collection_type,
                        "user": user,
                        "computer": computer,
                        "source_file": abs_path,
                    });
                    let mut event =
                        RedSecEvent::new("bloodhound", "session_found", "medium", &target, &description);
                    event.timestamp = ts;
                    event.raw = raw;
                    event.user = Some(user.clone());
                    event.tags = vec![
                        "bloodhound".to_string(),
                        "ad-enum".to_string(),
                        "session".to_string(),
                    ];
                    events.push(event);
                }
            }
            _ => {
                // domains / ous / gpos / containers / acl — informational
                stats.lines_ignored += 1;
            }
        }
    }

    Ok(ParseOutcome { events, stats })
}
