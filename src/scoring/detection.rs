//! Detection risk heuristic scorer for RedSEC.
//!
//! NOTE: this is a transparent heuristic ("noise / exposure score"), not a
//! measured probability of SOC detection. Since v2 every score is stored with
//! its open breakdown in `event.risk_factors` (base value, tool delta, port
//! delta) so analysts can audit and override individual contributions.

use serde_json::{json, Value};

use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::util::py_round;

/// Float in [0.0, 1.0] -> "LOW" | "MEDIUM" | "HIGH" | "CRITICAL".
pub fn risk_level(score: f64) -> &'static str {
    if score < 0.30 {
        "LOW"
    } else if score < 0.60 {
        "MEDIUM"
    } else if score < 0.85 {
        "HIGH"
    } else {
        "CRITICAL"
    }
}

const SENSITIVE_PORTS: [i64; 5] = [22, 445, 3389, 1433, 3306];
const PORT_MODIFIER: f64 = 0.10;

/// Base score per event type (documented heuristic).
pub fn base_score(event_type: &str) -> f64 {
    match event_type {
        "port_scan" => 0.85,
        "subdomain_found" => 0.20,
        "dir_found" => 0.60,
        "vuln_found" => 0.50,
        "sqli_found" => 0.70,
        "login_failed" => 0.75,
        "login_success" => 0.40,
        "exploit_success" => 0.90,
        "lateral_movement" => 0.95,
        "credential_dumped" => 0.98,
        // v2 event types
        "host_found" => 0.35,
        "account_found" => 0.30,
        "share_found" => 0.45,
        "hash_captured" => 0.70,
        "kerberoast" => 0.65,
        "asrep_roast" => 0.65,
        "dcsync" => 0.95,
        "certificate_found" => 0.55,
        "session_found" => 0.40,
        "c2_checkin" => 0.50,
        "command_exec" => 0.80,
        "persistence" => 0.75,
        _ => 0.50,
    }
}

/// Tool modifier (documented heuristic).
pub fn tool_modifier(tool: &str) -> f64 {
    match tool {
        "nmap" => 0.10,
        "hydra" => 0.10,
        "metasploit" => 0.15,
        "nuclei" => -0.05,
        "subfinder" => -0.20,
        // v2 tools
        "crackmapexec" | "netexec" => 0.10,
        "responder" => 0.15,
        "rubeus" => 0.10,
        "evilwinrm" => 0.10,
        "kerbrute" => 0.10,
        "bloodhound" => -0.15,
        "masscan" => 0.05,
        "cobaltstrike" | "sliver" => -0.10,
        _ => 0.0,
    }
}

/// Open breakdown of a single event's risk score.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoreBreakdown {
    pub base: f64,
    pub tool_delta: f64,
    pub port_delta: f64,
    pub raw: f64,
    pub final_score: f64,
    pub rounded: f64,
    pub risk_level: &'static str,
    pub factors: Vec<String>,
}

pub struct DetectionScorer;

impl DetectionScorer {
    /// Score an event and return the full breakdown.
    pub fn score_with_breakdown(&self, event: &mut RedSecEvent) -> ScoreBreakdown {
        let base = base_score(&event.event_type);
        let tool_delta = tool_modifier(&event.tool);
        let mut port_delta = 0.0;
        let mut factors: Vec<String> = vec![format!("base:{}={:.2}", event.event_type, base)];
        if tool_delta != 0.0 {
            factors.push(format!("tool:{}={:+.2}", event.tool, tool_delta));
        }
        if let Some(port) = event.port {
            if SENSITIVE_PORTS.contains(&port) {
                port_delta = PORT_MODIFIER;
                factors.push(format!("sensitive_port:{port}={:+.2}", PORT_MODIFIER));
            }
        }

        let raw = base + tool_delta + port_delta;
        let final_score = raw.clamp(0.0, 1.0);
        let rounded = py_round(final_score, 4);

        event.detection_risk = Some(rounded);
        event.risk_factors = factors.clone();

        ScoreBreakdown {
            base,
            tool_delta,
            port_delta,
            raw,
            final_score,
            rounded,
            risk_level: risk_level(rounded),
            factors,
        }
    }

    /// Score a single event and write the result to `event.detection_risk`
    /// (and the open breakdown to `event.risk_factors`).
    pub fn score(&self, event: &mut RedSecEvent) -> f64 {
        self.score_with_breakdown(event).rounded
    }

    /// Score all events in a chain and return aggregate risk statistics.
    pub fn score_chain(&self, chain: &mut AttackChain) -> Value {
        if chain.events.is_empty() {
            return json!({
                "average_risk": 0.0,
                "max_risk": 0.0,
                "min_risk": 0.0,
                "highest_risk_event": "",
                "risk_level": "LOW",
            });
        }

        let mut scores: Vec<f64> = Vec::with_capacity(chain.events.len());
        for event in chain.events.iter_mut() {
            scores.push(self.score(event));
        }

        let sum: f64 = scores.iter().sum();
        let avg = py_round(sum / scores.len() as f64, 4);
        let max_score = scores.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let min_score = scores.iter().cloned().fold(f64::INFINITY, f64::min);

        let max_idx = scores
            .iter()
            .position(|s| *s == max_score)
            .unwrap_or(0);
        let riskiest = &chain.events[max_idx];

        json!({
            "average_risk": avg,
            "max_risk": py_round(max_score, 4),
            "min_risk": py_round(min_score, 4),
            "highest_risk_event": riskiest.description,
            "risk_level": risk_level(avg),
        })
    }

    /// Score every event in the list (sets `detection_risk` in place).
    pub fn enrich_events(&self, events: &mut [RedSecEvent]) {
        for event in events.iter_mut() {
            self.score(event);
        }
    }
}
