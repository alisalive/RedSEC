//! Elastic Common Schema (ECS) JSON-lines exporter.
//!
//! One document per event, aligned with ECS 8.x field names so events can be
//! shipped to Elasticsearch / Filebeat / Elastic Agent without a pipeline.

use serde_json::{json, Map, Value};

use crate::exporters::{chain_name_for, severity_index, write_text};
use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::telemetry::{ecs_category, suggested_log_source};
use crate::util::iso_py;

/// Build the ECS document for one event.
pub fn event_doc(event: &RedSecEvent, chains: &[AttackChain]) -> Value {
    let mut doc = Map::new();
    doc.insert("@timestamp".into(), json!(iso_py(&event.timestamp)));
    doc.insert("ecs".into(), json!({"version": "8.11.0"}));
    doc.insert("message".into(), json!(event.description));

    let mut ev = Map::new();
    ev.insert("kind".into(), json!("alert"));
    ev.insert("category".into(), json!([ecs_category(&event.event_type)]));
    ev.insert("type".into(), json!([event.event_type]));
    ev.insert("action".into(), json!(event.event_type));
    ev.insert("dataset".into(), json!("redsec.events"));
    ev.insert("module".into(), json!("redsec"));
    ev.insert("provider".into(), json!("redsec"));
    ev.insert("severity".into(), json!(severity_index(&event.severity)));
    ev.insert("risk_score".into(), json!(event.detection_risk));
    ev.insert("outcome".into(), json!(event.event_type));
    doc.insert("event".into(), Value::Object(ev));

    doc.insert("host".into(), json!({"name": event.target}));
    if let Some(port) = event.port {
        doc.insert("destination".into(), json!({"port": port}));
    }
    if let Some(ip) = &event.source_ip {
        doc.insert("source".into(), json!({"ip": ip}));
    }
    if let Some(user) = &event.user {
        doc.insert("user".into(), json!({"name": user}));
    }
    if let Some(proto) = &event.protocol {
        doc.insert("network".into(), json!({"transport": proto}));
    }

    doc.insert(
        "rule".into(),
        json!({"name": chain_name_for(chains, event), "ruleset": "redsec"}),
    );

    if let Some(tid) = &event.mitre_technique {
        let mut technique = Map::new();
        technique.insert("id".into(), json!(tid));
        if let Some(name) = &event.mitre_technique_name {
            technique.insert("name".into(), json!(name));
        }
        technique.insert("subtechnique".into(), json!(tid.contains('.')));
        let mut threat = Map::new();
        threat.insert("framework".into(), json!("MITRE ATT&CK"));
        threat.insert("technique".into(), Value::Object(technique));
        if let Some(tactic) = &event.mitre_tactic {
            threat.insert("tactic".into(), json!({"name": tactic}));
        }
        doc.insert("threat".into(), Value::Object(threat));
    }

    let mut redsec = Map::new();
    redsec.insert("tool".into(), json!(event.tool));
    redsec.insert("event_type".into(), json!(event.event_type));
    redsec.insert("severity".into(), json!(event.severity));
    redsec.insert("detection_risk".into(), json!(event.detection_risk));
    redsec.insert("risk_factors".into(), json!(event.risk_factors));
    redsec.insert("tags".into(), json!(event.tags));
    redsec.insert("mitre_tactics".into(), json!(event.mitre_tactics));
    redsec.insert(
        "log_source".into(),
        json!(event
            .log_source
            .clone()
            .unwrap_or_else(|| suggested_log_source(&event.event_type).to_string())),
    );
    doc.insert("redsec".into(), Value::Object(redsec));

    Value::Object(doc)
}

/// Render all events as ECS JSON-lines.
pub fn render(events: &[RedSecEvent], chains: &[AttackChain]) -> String {
    let mut out = String::new();
    for event in events {
        let doc = event_doc(event, chains);
        out.push_str(&serde_json::to_string(&doc).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// Write ECS JSON-lines to a file.
pub fn export(events: &[RedSecEvent], chains: &[AttackChain], output_path: &str) -> Result<String, String> {
    write_text(output_path, &render(events, chains))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecs_doc_contains_required_fields() {
        let mut e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "Open TCP port 445 on 10.0.0.1");
        e.port = Some(445);
        e.mitre_technique = Some("T1046".into());
        e.mitre_tactic = Some("Discovery".into());
        e.mitre_technique_name = Some("Network Service Discovery".into());
        e.detection_risk = Some(0.95);
        e.risk_factors = vec!["base:port_scan=0.85".into()];
        let doc = event_doc(&e, &[]);
        assert_eq!(doc["event"]["category"][0], "network");
        assert_eq!(doc["event"]["action"], "port_scan");
        assert_eq!(doc["host"]["name"], "10.0.0.1");
        assert_eq!(doc["destination"]["port"], 445);
        assert_eq!(doc["threat"]["technique"]["id"], "T1046");
        assert_eq!(doc["threat"]["tactic"]["name"], "Discovery");
        assert_eq!(doc["rule"]["name"], "standalone");
        assert_eq!(doc["redsec"]["tool"], "nmap");
        assert!(doc["redsec"]["log_source"].as_str().unwrap().contains("Zeek"));
        assert!(doc.get("user").is_none());
    }
}
