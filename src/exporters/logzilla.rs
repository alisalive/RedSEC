//! LogZilla HTTP Event Receiver exporter for RedSEC.

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::time::Duration;

use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::util::{abspath, epoch_f64};

const PROGRAM_NAME: &str = "redsec";
const FACILITY_USER: i64 = 1;
const SEVERITY_LOW: f64 = 0.3;
const SEVERITY_HIGH: f64 = 0.7;
const SYSLOG_CRITICAL: i64 = 2;
const SYSLOG_WARNING: i64 = 4;
const SYSLOG_INFO: i64 = 6;
const REDACTED: &str = "***REDACTED***";

/// Outcome of one HTTP POST attempt (injectable for tests).
pub enum PostOutcome {
    Response { status: u16, body: Result<String, ()> },
    Timeout(String),
    ConnectionError(String),
    OtherError(String),
}

pub type PostFn<'a> = dyn Fn(&str, &[(String, String)], &str, f64) -> PostOutcome + 'a;

#[derive(Clone, Debug, Default)]
pub struct PushResult {
    pub sent: usize,
    pub failed: usize,
    pub errors: Vec<String>,
    pub status_code: Option<u16>,
}

/// Python `str(float)` — integral floats keep one decimal ("1.0").
fn py_str_f64(f: f64) -> String {
    if f == f.trunc() && f.is_finite() {
        format!("{f:.1}")
    } else {
        format!("{f}")
    }
}

fn str_opt(v: &Option<String>) -> String {
    match v {
        Some(s) => s.clone(),
        None => "None".to_string(),
    }
}

fn str_opt_f64(v: Option<f64>) -> String {
    match v {
        Some(f) => py_str_f64(f),
        None => "None".to_string(),
    }
}

pub struct LogzillaExporter;

impl LogzillaExporter {
    /// Convert a RedSecEvent into LogZilla's HTTP Receiver JSON format.
    pub fn format_event(
        &self,
        event: &RedSecEvent,
        chain_id: Option<&str>,
        use_current_time: bool,
    ) -> Value {
        let mut extra_fields = Map::new();
        extra_fields.insert(
            "mitre_technique".to_string(),
            Value::String(str_opt(&event.mitre_technique)),
        );
        extra_fields.insert(
            "mitre_tactic".to_string(),
            Value::String(str_opt(&event.mitre_tactic)),
        );
        extra_fields.insert(
            "detection_score".to_string(),
            Value::String(str_opt_f64(event.detection_risk)),
        );
        if let Some(cid) = chain_id {
            extra_fields.insert("chain_id".to_string(), Value::String(cid.to_string()));
        }

        let timestamp = if use_current_time {
            epoch_f64(&crate::util::now_utc())
        } else {
            epoch_f64(&event.timestamp)
        };

        let mut user_tags = Map::new();
        for (i, tag) in event.tags.iter().enumerate() {
            user_tags.insert(format!("tag_{i}"), Value::String(tag.clone()));
        }

        json!({
            "ts": timestamp,
            "host": event.target,
            "program": PROGRAM_NAME,
            "message": event.description,
            "priority": self.map_syslog_severity(event.detection_risk),
            "user_tags": Value::Object(user_tags),
            "extra_fields": Value::Object(extra_fields),
        })
    }

    fn map_syslog_severity(&self, score: Option<f64>) -> i64 {
        let value = score.unwrap_or(0.0);
        let severity = if value >= SEVERITY_HIGH {
            SYSLOG_CRITICAL
        } else if value >= SEVERITY_LOW {
            SYSLOG_WARNING
        } else {
            SYSLOG_INFO
        };
        FACILITY_USER * 8 + severity
    }

    fn build_chain_id_map(chains: Option<&[AttackChain]>) -> HashMap<String, String> {
        let mut map = HashMap::new();
        if let Some(chains) = chains {
            for chain in chains {
                for event in &chain.events {
                    map.insert(event.id.clone(), chain.id.clone());
                }
            }
        }
        map
    }

    /// Write events to a JSON-lines file in LogZilla HTTP Receiver format.
    pub fn export_to_file(
        &self,
        events: &[RedSecEvent],
        path: &str,
        chains: Option<&[AttackChain]>,
    ) -> Result<String, String> {
        let chain_id_map = Self::build_chain_id_map(chains);

        let abs_path = abspath(path);
        if let Some(parent) = std::path::Path::new(&abs_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
            }
        }

        let mut content = String::new();
        for event in events {
            let record = self.format_event(
                event,
                chain_id_map.get(&event.id).map(|s| s.as_str()),
                false,
            );
            content.push_str(&json!({"events": [record]}).to_string());
            content.push('\n');
        }
        std::fs::write(&abs_path, content).map_err(|e| format!("{e}"))?;
        Ok(abs_path)
    }

    /// Push events to a LogZilla HTTP Event Receiver.
    #[allow(clippy::too_many_arguments)]
    pub fn push_to_logzilla(
        &self,
        events: &[RedSecEvent],
        url: &str,
        token: &str,
        chains: Option<&[AttackChain]>,
        batch_size: usize,
        max_retries: usize,
        retry_delay: f64,
        timeout: f64,
        use_current_time: bool,
    ) -> Result<PushResult, String> {
        self.push_to_logzilla_with(
            events,
            url,
            token,
            chains,
            batch_size,
            max_retries,
            retry_delay,
            timeout,
            use_current_time,
            &real_post,
        )
    }

    /// `push_to_logzilla` with an injectable POST transport (used by tests).
    #[allow(clippy::too_many_arguments)]
    pub fn push_to_logzilla_with(
        &self,
        events: &[RedSecEvent],
        url: &str,
        token: &str,
        chains: Option<&[AttackChain]>,
        batch_size: usize,
        max_retries: usize,
        retry_delay: f64,
        timeout: f64,
        use_current_time: bool,
        post: &PostFn,
    ) -> Result<PushResult, String> {
        if url.is_empty() {
            return Err("LogZilla push failed: 'url' is required and cannot be empty.".to_string());
        }
        if token.is_empty() {
            return Err(
                "LogZilla push failed: 'token' is required and cannot be empty.".to_string(),
            );
        }

        let endpoint = format!("{}/incoming", url.trim_end_matches('/'));
        let headers: Vec<(String, String)> = vec![
            ("Authorization".to_string(), format!("token {token}")),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let chain_id_map = Self::build_chain_id_map(chains);
        let formatted: Vec<Value> = events
            .iter()
            .map(|event| {
                self.format_event(
                    event,
                    chain_id_map.get(&event.id).map(|s| s.as_str()),
                    use_current_time,
                )
            })
            .collect();

        let mut sent = 0usize;
        let mut failed = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut last_status: Option<u16> = None;

        let step = if batch_size == 0 { 1 } else { batch_size };
        for batch in formatted.chunks(step) {
            let bulk_payload = json!({"events": batch}).to_string();
            let (bulk_ok, status, _detail) = self.post_with_retry(
                &endpoint,
                &headers,
                &bulk_payload,
                max_retries,
                retry_delay,
                timeout,
                token,
                post,
            );
            if let Some(s) = status {
                last_status = Some(s);
            }
            if bulk_ok {
                sent += batch.len();
                continue;
            }

            // Bulk request failed — fall back to sequential per-event POSTs.
            for item in batch {
                let payload_one = json!({"events": [item]}).to_string();
                let (ok, status, detail) = self.post_with_retry(
                    &endpoint,
                    &headers,
                    &payload_one,
                    max_retries,
                    retry_delay,
                    timeout,
                    token,
                    post,
                );
                if let Some(s) = status {
                    last_status = Some(s);
                }
                if ok {
                    sent += 1;
                } else {
                    failed += 1;
                    errors.push(if detail.is_empty() {
                        "Failed to push event to LogZilla after retries.".to_string()
                    } else {
                        detail
                    });
                }
            }
        }

        Ok(PushResult {
            sent,
            failed,
            errors,
            status_code: last_status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn post_with_retry(
        &self,
        endpoint: &str,
        headers: &[(String, String)],
        payload: &str,
        max_retries: usize,
        retry_delay: f64,
        timeout: f64,
        token: &str,
        post: &PostFn,
    ) -> (bool, Option<u16>, String) {
        let mut last_status: Option<u16> = None;
        let mut last_detail = String::new();

        for attempt in 1..=max_retries {
            match post(endpoint, headers, payload, timeout) {
                PostOutcome::Timeout(msg) => {
                    last_status = None;
                    last_detail = format!("Network error (timeout): {}", sanitize_error(&msg, token));
                }
                PostOutcome::ConnectionError(msg) => {
                    last_status = None;
                    last_detail = format!(
                        "Network error (host unreachable): {}",
                        sanitize_error(&msg, token)
                    );
                }
                PostOutcome::OtherError(msg) => {
                    last_status = None;
                    last_detail = format!("Network error: {}", sanitize_error(&msg, token));
                }
                PostOutcome::Response { status, body } => {
                    last_status = Some(status);
                    if status < 300 {
                        return (true, Some(status), String::new());
                    }
                    if status == 401 || status == 403 {
                        let b = response_body(&body, token);
                        return (
                            false,
                            Some(status),
                            format!("Authentication failed (HTTP {status}): {b}"),
                        );
                    }
                    if status < 500 {
                        let b = response_body(&body, token);
                        return (
                            false,
                            Some(status),
                            format!("LogZilla rejected the request (HTTP {status}): {b}"),
                        );
                    }
                    last_detail = format!("LogZilla server error (HTTP {status})");
                }
            }

            if attempt < max_retries {
                std::thread::sleep(Duration::from_secs_f64(retry_delay.max(0.0)));
            }
        }

        (
            false,
            last_status,
            if last_detail.is_empty() {
                "Failed after retries".to_string()
            } else {
                last_detail
            },
        )
    }
}

fn sanitize_error(msg: &str, token: &str) -> String {
    if token.is_empty() {
        msg.to_string()
    } else {
        msg.replace(token, REDACTED)
    }
}

fn response_body(body: &Result<String, ()>, token: &str) -> String {
    match body {
        Err(()) => "<unreadable response body>".to_string(),
        Ok(text) => sanitize_error(text, token).chars().take(500).collect(),
    }
}

/// Real HTTP transport (ureq).
fn real_post(endpoint: &str, headers: &[(String, String)], payload: &str, timeout: f64) -> PostOutcome {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs_f64(timeout.max(0.1)))
        .build();
    let mut req = agent.post(endpoint);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    match req.send_string(payload) {
        Ok(resp) => {
            let status = resp.status();
            let body = match resp.into_string() {
                Ok(s) => Ok(s),
                Err(_) => Err(()),
            };
            PostOutcome::Response { status, body }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = match resp.into_string() {
                Ok(s) => Ok(s),
                Err(_) => Err(()),
            };
            PostOutcome::Response { status: code, body }
        }
        Err(ureq::Error::Transport(t)) => {
            let msg = t.to_string();
            let low = msg.to_lowercase();
            if low.contains("timed out") || low.contains("timeout") {
                PostOutcome::Timeout(msg)
            } else {
                PostOutcome::ConnectionError(msg)
            }
        }
    }
}
