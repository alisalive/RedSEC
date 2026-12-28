//! Splunk HTTP Event Collector (HEC) exporter and push helper.

use serde_json::json;
use std::time::Duration;

use crate::exporters::ecs::event_doc;
use crate::exporters::write_text;
use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::util::epoch_f64;

/// Render events as Splunk HEC JSON (newline-delimited objects).
pub fn render_hec(events: &[RedSecEvent], chains: &[AttackChain]) -> String {
    let mut out = String::new();
    for event in events {
        let payload = json!({
            "time": epoch_f64(&event.timestamp),
            "host": event.target,
            "source": "redsec",
            "sourcetype": "redsec:event",
            "event": event_doc(event, chains),
        });
        out.push_str(&serde_json::to_string(&payload).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// Write HEC JSON-lines to a file.
pub fn export(events: &[RedSecEvent], chains: &[AttackChain], output_path: &str) -> Result<String, String> {
    write_text(output_path, &render_hec(events, chains))
}

/// Validate an HEC endpoint URL (http/https only).
pub fn validate_url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Ok(())
    } else {
        Err("Splunk HEC URL must start with http:// or https://".to_string())
    }
}

/// POST a payload to Splunk HEC.
pub fn push(url: &str, token: &str, payload: &str) -> Result<u16, String> {
    validate_url(url)?;
    if token.is_empty() {
        return Err("Splunk HEC token is empty".to_string());
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build();
    let resp = agent
        .post(url)
        .set("Authorization", &format!("Splunk {token}"))
        .set("Content-Type", "application/json")
        .send_string(payload);
    match resp {
        Ok(r) => Ok(r.status()),
        Err(ureq::Error::Status(code, r)) => {
            let body = r.into_string().unwrap_or_default();
            let snippet: String = body.chars().take(200).collect();
            Err(format!("Splunk HEC error (HTTP {code}): {snippet}"))
        }
        Err(e) => Err(format!("Splunk HEC request failed: {e}")),
    }
}
