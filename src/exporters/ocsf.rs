//! OCSF (Open Cybersecurity Schema Framework) JSON-lines exporter.
//!
//! Emits Detection Finding (class_uid 2004, category_uid 2) events aligned
//! with OCSF v1.3 field names for ingestion into OCSF-aware SIEMs/data lakes.

use serde_json::{json, Map, Value};

use crate::exporters::{chain_name_for, write_text};
use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::telemetry::suggested_log_source;
use crate::VERSION;

/// OCSF severity_id: 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical.
pub fn severity_id(sev: &str) -> i64 {
    match sev.to_ascii_lowercase().as_str() {
        "info" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => 1,
    }
}

pub fn severity_name(id: i64) -> &'static str {
    match id {
        1 => "Informational",
        2 => "Low",
        3 => "Medium",
        4 => "High",
        5 => "Critical",
        _ => "Unknown",
    }
}

/// Build the OCSF Detection Finding document for one event.
pub fn event_doc(event: &RedSecEvent, chains: &[AttackChain]) -> Value {
    let sev_id = severity_id(&event.severity);
    let time_ms = event.timestamp.timestamp_millis();
    let risk_score = (event.detection_risk.unwrap_or(0.0) * 100.0).round() as i64;

    let mut doc = Map::new();
    doc.insert("class_uid".into(), json!(2004));
    doc.insert("class_name".into(), json!("Detection Finding"));
    doc.insert("category_uid".into(), json!(2));
    doc.insert("category_name".into(), json!("Findings"));
    doc.insert("activity_id".into(), json!(1));
    doc.insert("activity_name".into(), json!("Create"));
    doc.insert("type_uid".into(), json!(200401));
    doc.insert("severity_id".into(), json!(sev_id));
    doc.insert("severity".into(), json!(severity_name(sev_id)));
    doc.insert("risk_score".into(), json!(risk_score));
    doc.insert("risk_level_id".into(), json!(sev_id));
    doc.insert("time".into(), json!(time_ms));
    doc.insert("timezone_offset".into(), json!(0));

    doc.insert(
        "metadata".into(),
        json!({
            "version": "1.3.0",
            "product": {"name": "RedSEC", "vendor_name": "alisalive", "version": VERSION},
            "profiles": ["security_control"],
        }),
    );

    doc.insert(
        "finding_info".into(),
        json!({
            "uid": event.id,
            "title": event.description,
            "desc": event.description,
            "created_time": time_ms,
            "types": [event.event_type],
        }),
    );

    if let Some(user) = &event.user {
        doc.insert("actor".into(), json!({"user": {"name": user}}));
    }
    doc.insert("device".into(), json!({"hostname": event.target}));

    let mut evidence_data = Map::new();
    evidence_data.insert("tool".into(), json!(event.tool));
    evidence_data.insert("event_type".into(), json!(event.event_type));
    if let Some(tid) = &event.mitre_technique {
        evidence_data.insert("mitre_technique".into(), json!(tid));
    }
    if let Some(port) = event.port {
        evidence_data.insert("port".into(), json!(port));
    }
    doc.insert(
        "evidences".into(),
        json!([{"data": Value::Object(evidence_data)}]),
    );

    doc.insert(
        "observables".into(),
        json!([{
            "name": "target",
            "type": "Hostname",
            "type_id": 1,
            "value": event.target,
        }]),
    );

    if let Some(tid) = &event.mitre_technique {
        let mut technique = Map::new();
        technique.insert("uid".into(), json!(tid));
        if let Some(name) = &event.mitre_technique_name {
            technique.insert("name".into(), json!(name));
        }
        doc.insert("techniques".into(), json!([Value::Object(technique)]));
        if !event.mitre_tactics.is_empty() {
            let tactics: Vec<Value> = event
                .mitre_tactics
                .iter()
                .map(|t| json!({"name": t}))
                .collect();
            doc.insert("tactics".into(), json!(tactics));
        }
    }

    let mut unmapped = Map::new();
    unmapped.insert("tool".into(), json!(event.tool));
    unmapped.insert("event_type".into(), json!(event.event_type));
    unmapped.insert("severity".into(), json!(event.severity));
    unmapped.insert("detection_risk".into(), json!(event.detection_risk));
    unmapped.insert("risk_factors".into(), json!(event.risk_factors));
    unmapped.insert("mitre_techniques".into(), json!(event.mitre_techniques_list()));
    unmapped.insert("tags".into(), json!(event.tags));
    unmapped.insert(
        "log_source".into(),
        json!(event
            .log_source
            .clone()
            .unwrap_or_else(|| suggested_log_source(&event.event_type).to_string())),
    );
    unmapped.insert("chain".into(), json!(chain_name_for(chains, event)));
    doc.insert("unmapped".into(), Value::Object(unmapped));

    Value::Object(doc)
}

/// Render all events as OCSF JSON-lines.
pub fn render(events: &[RedSecEvent], chains: &[AttackChain]) -> String {
    let mut out = String::new();
    for event in events {
        let v = event_doc(event, chains);
        out.push_str(&serde_json::to_string(&v).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// Write OCSF JSON-lines to a file.
pub fn export(events: &[RedSecEvent], chains: &[AttackChain], output_path: &str) -> Result<String, String> {
    write_text(output_path, &render(events, chains))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsf_finding_fields() {
        let mut e = RedSecEvent::new("hydra", "login_success", "critical", "10.0.0.5", "Valid credential");
        e.port = Some(22);
        e.user = Some("root".into());
        e.mitre_technique = Some("T1110".into());
        e.mitre_technique_name = Some("Brute Force".into());
        e.mitre_tactics = vec!["Credential Access".into()];
        e.detection_risk = Some(0.8);
        let doc = event_doc(&e, &[]);
        assert_eq!(doc["class_uid"], 2004);
        assert_eq!(doc["category_uid"], 2);
        assert_eq!(doc["type_uid"], 200401);
        assert_eq!(doc["severity_id"], 5);
        assert_eq!(doc["severity"], "Critical");
        assert_eq!(doc["risk_score"], 80);
        assert_eq!(doc["actor"]["user"]["name"], "root");
        assert_eq!(doc["device"]["hostname"], "10.0.0.5");
        assert_eq!(doc["techniques"][0]["uid"], "T1110");
        assert_eq!(doc["tactics"][0]["name"], "Credential Access");
        assert_eq!(doc["unmapped"]["tool"], "hydra");
    }
}
