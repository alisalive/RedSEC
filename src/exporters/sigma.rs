//! Sigma rule exporter.
//!
//! Generates portable Sigma YAML detections for the observed event signatures
//! (one rule per tool/event_type) plus Sigma `temporal` correlation rules for
//! correlated attack chains. Rules are deterministic: ids are derived from the
//! rule content with SHA-256.

use serde_json::{json, Map, Value};

use crate::exporters::{stable_uuid, write_text};
use crate::models::chain::AttackChain;
use crate::models::event::{severity_rank, RedSecEvent};
use crate::telemetry::sigma_logsource;
use crate::util::now_utc;
use crate::VERSION;

fn level_for(severity: &str) -> &'static str {
    match severity {
        "info" => "informational",
        "low" => "low",
        "medium" => "medium",
        "high" => "high",
        "critical" => "critical",
        _ => "low",
    }
}

fn tactic_slug(tactic: &str) -> String {
    tactic
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

fn technique_tag(tid: &str) -> String {
    format!("attack.{}", tid.to_ascii_lowercase())
}

fn query_url(tid: &str) -> String {
    crate::mitre::mapper::lookup(tid)
        .map(|d| d.url.clone())
        .unwrap_or_else(|| format!("https://attack.mitre.org/techniques/{}/", tid.replace('.', "/")))
}

struct Group {
    key: (String, String), // (tool, event_type)
    targets: Vec<String>,
    technique: Option<String>,
    tactics: Vec<String>,
    severity: String,
}

/// Build the Sigma base rule for one (tool, event_type) group.
fn base_rule(group: &Group, date_str: &str) -> Value {
    let title = format!("RedSEC: {} by {}", group.key.1, group.key.0);
    let id = stable_uuid(&format!("sigma-base|{}|{}", group.key.0, group.key.1));
    let logsource = sigma_logsource(&group.key.1);

    let mut selection = Map::new();
    selection.insert("event.action".into(), json!(group.key.1));
    selection.insert("redsec.tool".into(), json!(group.key.0));
    if group.targets.len() == 1 {
        selection.insert("host.name".into(), json!(group.targets[0]));
    } else if !group.targets.is_empty() {
        selection.insert("host.name".into(), json!(group.targets));
    }

    let mut logsource_map = Map::new();
    if let Some(product) = logsource.product {
        logsource_map.insert("product".into(), json!(product));
    }
    if let Some(category) = logsource.category {
        logsource_map.insert("category".into(), json!(category));
    }
    if let Some(service) = logsource.service {
        logsource_map.insert("service".into(), json!(service));
    }

    let mut tags: Vec<String> = Vec::new();
    if let Some(tid) = &group.technique {
        tags.push(technique_tag(tid));
    }
    for tactic in &group.tactics {
        let s = tactic_slug(tactic);
        if !s.is_empty() {
            tags.push(format!("attack.{s}"));
        }
    }

    let mut rule = Map::new();
    rule.insert("title".into(), json!(title));
    rule.insert("id".into(), json!(id));
    rule.insert("status".into(), json!("experimental"));
    rule.insert(
        "description".into(),
        json!(format!(
            "Detects RedSEC '{}' events produced by {}.",
            group.key.1, group.key.0
        )),
    );
    if let Some(tid) = &group.technique {
        rule.insert("references".into(), json!([query_url(tid)]));
    }
    rule.insert("author".into(), json!(format!("RedSEC v{VERSION}")));
    rule.insert("date".into(), json!(date_str));
    rule.insert("logsource".into(), Value::Object(logsource_map));
    rule.insert(
        "detection".into(),
        json!({"selection": Value::Object(selection), "condition": "selection"}),
    );
    rule.insert(
        "fields".into(),
        json!([
            "host.name",
            "redsec.tool",
            "event.action",
            "user.name",
            "destination.port"
        ]),
    );
    rule.insert(
        "falsepositives".into(),
        json!(["Authorized security testing"]),
    );
    rule.insert("level".into(), json!(level_for(&group.severity)));
    rule.insert("tags".into(), json!(tags));
    Value::Object(rule)
}

/// Title used for a group's base rule (correlation rules reference this).
pub fn base_title(tool: &str, event_type: &str) -> String {
    format!("RedSEC: {event_type} by {tool}")
}

fn build_groups(events: &[RedSecEvent]) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for event in events {
        let key = (event.tool.clone(), event.event_type.clone());
        if let Some(g) = groups.iter_mut().find(|g| g.key == key) {
            if !g.targets.contains(&event.target) {
                g.targets.push(event.target.clone());
            }
            if g.technique.is_none() {
                g.technique = event.mitre_technique.clone();
            }
            for t in &event.mitre_tactics {
                if !g.tactics.contains(t) {
                    g.tactics.push(t.clone());
                }
            }
            if severity_rank(&event.severity) > severity_rank(&g.severity) {
                g.severity = event.severity.clone();
            }
        } else {
            groups.push(Group {
                key,
                targets: vec![event.target.clone()],
                technique: event.mitre_technique.clone(),
                tactics: event.mitre_tactics.clone(),
                severity: event.severity.clone(),
            });
        }
    }
    groups
}

/// Build a Sigma temporal correlation rule for a chain.
pub fn correlation_rule(chain: &AttackChain, date_str: &str) -> Option<Value> {
    if chain.events.len() < 2 {
        return None;
    }
    let mut titles: Vec<String> = Vec::new();
    for e in &chain.events {
        let t = base_title(&e.tool, &e.event_type);
        if !titles.contains(&t) {
            titles.push(t);
        }
    }
    if titles.len() < 2 {
        return None;
    }
    let id = stable_uuid(&format!("sigma-corr|{}|{}", chain.name, titles.join("|")));
    let title = format!("RedSEC chain: {}", chain.name);
    let minutes = (((chain.end_time - chain.start_time).num_seconds().max(0) + 59) / 60).clamp(1, 1440);
    let mut correlation = Map::new();
    correlation.insert("type".into(), json!("temporal"));
    correlation.insert("rules".into(), json!(titles));
    let first_target = &chain.events[0].target;
    if chain.events.iter().all(|e| &e.target == first_target) {
        correlation.insert("group-by".into(), json!(["host.name"]));
    }
    correlation.insert("timespan".into(), json!(format!("{minutes}m")));

    let mut tags: Vec<String> = Vec::new();
    for tid in &chain.mitre_techniques {
        tags.push(technique_tag(tid));
    }
    for tactic in &chain.mitre_tactics {
        let s = tactic_slug(tactic);
        if !s.is_empty() {
            tags.push(format!("attack.{s}"));
        }
    }

    let mut rule = Map::new();
    rule.insert("title".into(), json!(title));
    rule.insert("id".into(), json!(id));
    rule.insert("status".into(), json!("experimental"));
    rule.insert(
        "description".into(),
        json!(format!(
            "Temporal correlation for the '{}' attack chain ({} events).",
            chain.name,
            chain.events.len()
        )),
    );
    rule.insert("author".into(), json!(format!("RedSEC v{VERSION}")));
    rule.insert("date".into(), json!(date_str));
    rule.insert("correlation".into(), Value::Object(correlation));
    rule.insert("level".into(), json!(level_for(&chain.severity)));
    if !tags.is_empty() {
        rule.insert("tags".into(), json!(tags));
    }
    Some(Value::Object(rule))
}

/// Render Sigma YAML documents (base rules + chain correlation rules).
pub fn render(events: &[RedSecEvent], chains: &[AttackChain]) -> String {
    let now = now_utc();
    let date_str = now.format("%Y/%m/%d").to_string();
    let groups = build_groups(events);
    let mut docs: Vec<String> = Vec::new();
    for g in &groups {
        let rule = base_rule(g, &date_str);
        if let Ok(yaml) = serde_yaml::to_string(&rule) {
            docs.push(yaml);
        }
    }
    for chain in chains {
        if let Some(rule) = correlation_rule(chain, &date_str) {
            if let Ok(yaml) = serde_yaml::to_string(&rule) {
                docs.push(yaml);
            }
        }
    }
    let mut out = String::new();
    for (i, doc) in docs.iter().enumerate() {
        if i > 0 {
            out.push_str("---\n");
        }
        out.push_str(doc);
    }
    out
}

/// Write Sigma rules to a file.
pub fn export(events: &[RedSecEvent], chains: &[AttackChain], output_path: &str) -> Result<String, String> {
    write_text(output_path, &render(events, chains))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(tool: &str, et: &str, target: &str) -> RedSecEvent {
        let mut e = RedSecEvent::new(tool, et, "high", target, "d");
        e.mitre_technique = Some("T1110".into());
        e.mitre_tactics = vec!["Credential Access".into()];
        e
    }

    #[test]
    fn sigma_base_and_correlation_rules_are_valid_yaml() {
        let events = vec![ev("hydra", "login_failed", "10.0.0.1"), ev("hydra", "login_success", "10.0.0.1")];
        let mut chain = AttackChain::new("Credential Attack");
        chain.severity = "critical".into();
        for e in &events {
            chain.add_event(e);
        }
        let text = render(&events, &[chain]);
        assert!(text.contains("title: 'RedSEC: login_failed by hydra'") || text.contains("title: RedSEC: login_failed by hydra"));
        assert!(text.contains("correlation:"));
        assert!(text.contains("type: temporal"));
        assert!(text.contains("attack.t1110"));
        // every YAML document parses
        let docs = text.split("---\n").count();
        assert!(docs >= 3);
        for doc in text.split("---\n") {
            let v: serde_yaml::Value = serde_yaml::from_str(doc).unwrap();
            assert!(v.get("title").is_some());
        }
    }
}
