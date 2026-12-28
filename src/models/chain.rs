//! Attack chain model for RedSEC.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::models::event::{new_uuid, py_datetime, severity_rank, RedSecEvent};
use crate::util::now_utc;

fn default_severity() -> String {
    "info".to_string()
}

/// A correlated sequence of events forming a single attack path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttackChain {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub events: Vec<RedSecEvent>,
    #[serde(with = "py_datetime")]
    pub start_time: DateTime<Utc>,
    #[serde(with = "py_datetime")]
    pub end_time: DateTime<Utc>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub pair_type: Option<String>,
    #[serde(default)]
    pub pair_on_match: Option<String>,
    #[serde(default)]
    pub pair_on_timeout: Option<String>,
    #[serde(default)]
    pub pair_window_seconds: Option<i64>,
    #[serde(default)]
    pub pair_second_type: Option<String>,
    #[serde(default)]
    pub is_synthetic: bool,
    /// Correlation group key (e.g. the target host when a rule uses group_by).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    /// Name of the YAML rule that produced this chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    /// All tactics covered by the chain's techniques.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_tactics: Vec<String>,
}

impl AttackChain {
    pub fn new(name: &str) -> Self {
        Self {
            id: new_uuid(),
            name: name.to_string(),
            events: Vec::new(),
            start_time: now_utc(),
            end_time: now_utc(),
            mitre_techniques: Vec::new(),
            severity: "info".to_string(),
            pair_type: None,
            pair_on_match: None,
            pair_on_timeout: None,
            pair_window_seconds: None,
            pair_second_type: None,
            is_synthetic: false,
            group_key: None,
            rule_name: None,
            mitre_tactics: Vec::new(),
        }
    }

    /// Add an event and update derived fields (time bounds, MITRE techniques,
    /// severity promotion).
    pub fn add_event(&mut self, event: &RedSecEvent) {
        self.events.push(event.clone());

        let event_time = event.timestamp;
        if event_time < self.start_time {
            self.start_time = event_time;
        }
        if event_time > self.end_time {
            self.end_time = event_time;
        }

        if let Some(t) = &event.mitre_technique {
            if !t.is_empty() && !self.mitre_techniques.contains(t) {
                self.mitre_techniques.push(t.clone());
            }
        }

        if severity_rank(&event.severity) > severity_rank(&self.severity) {
            self.severity = event.severity.clone();
        }
    }

    /// Concise summary (used by reports/logging).
    pub fn summary(&self) -> Value {
        let mut targets: Vec<String> = Vec::new();
        for e in &self.events {
            if !targets.contains(&e.target) {
                targets.push(e.target.clone());
            }
        }
        let duration = (self.end_time - self.start_time).num_microseconds().unwrap_or(0) as f64
            / 1_000_000.0;
        json!({
            "id": self.id,
            "name": self.name,
            "event_count": self.events.len(),
            "start_time": crate::util::iso_py(&self.start_time),
            "end_time": crate::util::iso_py(&self.end_time),
            "duration_seconds": duration,
            "mitre_techniques": self.mitre_techniques,
            "severity": self.severity,
            "targets": targets,
        })
    }
}
