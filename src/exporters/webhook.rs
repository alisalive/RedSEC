//! Generic JSON webhook exporter (POST events + chains to an HTTP endpoint).

use serde_json::{json, Value};
use std::time::Duration;

use crate::exporters::ecs::event_doc;
use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::VERSION;

/// Validate a webhook URL (http/https only).
pub fn validate_url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Ok(())
    } else {
        Err("Webhook URL must start with http:// or https://".to_string())
    }
}

/// Build the webhook payload: ECS documents for events + chain summaries.
pub fn build_payload(events: &[RedSecEvent], chains: &[AttackChain]) -> Value {
    let docs: Vec<Value> = events.iter().map(|e| event_doc(e, chains)).collect();
    let chain_summaries: Vec<Value> = chains.iter().map(|c| c.summary()).collect();
    json!({
        "redsec_version": VERSION,
        "generated_at": crate::util::iso_py(&crate::util::now_utc()),
        "total_events": events.len(),
        "total_chains": chains.len(),
        "events": docs,
        "chains": chain_summaries,
    })
}

/// POST a JSON payload to a webhook URL with an optional Bearer token.
pub fn push(url: &str, bearer_token: Option<&str>, payload: &str) -> Result<u16, String> {
    validate_url(url)?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .build();
    let mut req = agent.post(url).set("Content-Type", "application/json");
    if let Some(token) = bearer_token {
        if !token.is_empty() {
            req = req.set("Authorization", &format!("Bearer {token}"));
        }
    }
    match req.send_string(payload) {
        Ok(r) => Ok(r.status()),
        Err(ureq::Error::Status(code, r)) => {
            let body = r.into_string().unwrap_or_default();
            Err(format!(
                "Webhook error (HTTP {code}): {}",
                body.chars().take(200).collect::<String>()
            ))
        }
        Err(e) => Err(format!("Webhook request failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_payload_shape_and_url_validation() {
        let e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
        let payload = build_payload(std::slice::from_ref(&e), &[]);
        assert_eq!(payload["redsec_version"], VERSION);
        assert_eq!(payload["total_events"], 1);
        assert_eq!(payload["events"][0]["event"]["action"], "port_scan");
        assert!(validate_url("ftp://x").is_err());
        assert!(validate_url("http://127.0.0.1:9000/hook").is_ok());
    }
}
