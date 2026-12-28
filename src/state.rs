//! Cross-run engagement state and baseline diff.
//!
//! `redsec scan --state state.json` loads the previous run (if any), reports
//! what is new / resolved since the baseline, and writes the merged state back.
//! Fingerprints are content-based (tool, type, target, port, description,
//! technique) and stored as SHA-256 hashes — no raw secrets in the state file.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;

pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct StateEvent {
    pub fingerprint: String,
    pub tool: String,
    pub event_type: String,
    pub target: String,
    pub severity: String,
    pub first_seen: String,
    pub last_seen: String,
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct StateChain {
    pub signature: String,
    pub name: String,
    pub severity: String,
    pub targets: Vec<String>,
    pub techniques: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RunState {
    pub schema_version: u32,
    pub redsec_version: String,
    pub saved_at: String,
    pub events: Vec<StateEvent>,
    pub chains: Vec<StateChain>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DiffSummary {
    pub baseline_loaded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_events: Vec<StateEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_events: Vec<StateEvent>,
    pub unchanged_events: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_chains: Vec<StateChain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_chains: Vec<StateChain>,
    pub unchanged_chains: usize,
}

impl DiffSummary {
    pub fn total_changes(&self) -> usize {
        self.new_events.len()
            + self.resolved_events.len()
            + self.new_chains.len()
            + self.resolved_chains.len()
    }
}

/// Content-based event fingerprint (sha256 hex of tool|type|target|port|desc|technique).
pub fn event_fingerprint(event: &RedSecEvent) -> String {
    let material = format!(
        "{}|{}|{}|{}|{}|{}",
        event.tool,
        event.event_type,
        event.target,
        event.port.map(|p| p.to_string()).unwrap_or_default(),
        event.description,
        event.mitre_technique.clone().unwrap_or_default()
    );
    crate::util::sha256_hex(material.as_bytes())
}

/// Signature of a chain from its name and the sorted fingerprints of its events.
pub fn chain_signature(chain: &AttackChain) -> String {
    let mut fps: Vec<String> = chain.events.iter().map(event_fingerprint).collect();
    fps.sort();
    fps.dedup();
    crate::util::sha256_hex(format!("{}|{}", chain.name, fps.join(",")).as_bytes())
}

fn state_event_from(event: &RedSecEvent, _now_iso: &str) -> StateEvent {
    StateEvent {
        fingerprint: event_fingerprint(event),
        tool: event.tool.clone(),
        event_type: event.event_type.clone(),
        target: event.target.clone(),
        severity: event.severity.clone(),
        first_seen: crate::util::iso_py(&event.timestamp),
        last_seen: crate::util::iso_py(&event.timestamp),
        count: 1,
    }
}

fn state_chain_from(chain: &AttackChain, _now_iso: &str) -> StateChain {
    let mut targets: Vec<String> = Vec::new();
    for e in &chain.events {
        if !targets.contains(&e.target) {
            targets.push(e.target.clone());
        }
    }
    StateChain {
        signature: chain_signature(chain),
        name: chain.name.clone(),
        severity: chain.severity.clone(),
        targets,
        techniques: chain.mitre_techniques.clone(),
        first_seen: crate::util::iso_py(&chain.start_time),
        last_seen: crate::util::iso_py(&chain.end_time),
        count: 1,
    }
}

/// Merge the current run into a previous state and compute the diff.
pub fn build_state(
    prev: Option<&RunState>,
    events: &[RedSecEvent],
    chains: &[AttackChain],
    now_iso: &str,
) -> (RunState, DiffSummary) {
    let baseline_loaded = prev.is_some();

    // ── Events (aggregate current occurrences by fingerprint) ───────────────
    let mut current_events: Vec<StateEvent> = Vec::new();
    for event in events {
        let fp = event_fingerprint(event);
        let ts = crate::util::iso_py(&event.timestamp);
        if let Some(existing) = current_events.iter_mut().find(|e| e.fingerprint == fp) {
            existing.count += 1;
            if ts < existing.first_seen {
                existing.first_seen = ts.clone();
            }
            if ts > existing.last_seen {
                existing.last_seen = ts;
            }
        } else {
            let mut se = state_event_from(event, now_iso);
            se.fingerprint = fp;
            current_events.push(se);
        }
    }
    // Carry forward first_seen/last_seen/count history from the previous state.
    if let Some(prev) = prev {
        for se in current_events.iter_mut() {
            if let Some(old) = prev.events.iter().find(|e| e.fingerprint == se.fingerprint) {
                if old.first_seen < se.first_seen {
                    se.first_seen = old.first_seen.clone();
                }
                if old.last_seen > se.last_seen {
                    se.last_seen = old.last_seen.clone();
                }
                se.count = se.count.saturating_add(old.count);
            }
        }
    }

    // ── Chains ───────────────────────────────────────────────────────────────
    let mut current_chains: Vec<StateChain> = Vec::new();
    for chain in chains {
        let sig = chain_signature(chain);
        if let Some(existing) = current_chains.iter_mut().find(|c| c.signature == sig) {
            existing.count += 1;
            if chain.start_time < crate::util::parse_iso(&existing.first_seen).unwrap_or(chain.start_time) {
                existing.first_seen = crate::util::iso_py(&chain.start_time);
            }
            if chain.end_time > crate::util::parse_iso(&existing.last_seen).unwrap_or(chain.end_time) {
                existing.last_seen = crate::util::iso_py(&chain.end_time);
            }
        } else {
            let mut sc = state_chain_from(chain, now_iso);
            sc.signature = sig;
            current_chains.push(sc);
        }
    }
    if let Some(prev) = prev {
        for sc in current_chains.iter_mut() {
            if let Some(old) = prev.chains.iter().find(|c| c.signature == sc.signature) {
                if old.first_seen < sc.first_seen {
                    sc.first_seen = old.first_seen.clone();
                }
                if old.last_seen > sc.last_seen {
                    sc.last_seen = old.last_seen.clone();
                }
                sc.count = sc.count.saturating_add(old.count);
            }
        }
    }

    // ── Diff ─────────────────────────────────────────────────────────────────
    let mut diff = DiffSummary {
        baseline_loaded,
        ..Default::default()
    };
    if let Some(prev) = prev {
        let prev_ev: HashSet<&str> = prev.events.iter().map(|e| e.fingerprint.as_str()).collect();
        let cur_ev: HashSet<&str> = current_events.iter().map(|e| e.fingerprint.as_str()).collect();
        diff.new_events = current_events
            .iter()
            .filter(|e| !prev_ev.contains(e.fingerprint.as_str()))
            .cloned()
            .collect();
        diff.resolved_events = prev
            .events
            .iter()
            .filter(|e| !cur_ev.contains(e.fingerprint.as_str()))
            .cloned()
            .collect();
        diff.unchanged_events = current_events
            .iter()
            .filter(|e| prev_ev.contains(e.fingerprint.as_str()))
            .count();

        let prev_ch: HashSet<&str> = prev.chains.iter().map(|c| c.signature.as_str()).collect();
        let cur_ch: HashSet<&str> = current_chains.iter().map(|c| c.signature.as_str()).collect();
        diff.new_chains = current_chains
            .iter()
            .filter(|c| !prev_ch.contains(c.signature.as_str()))
            .cloned()
            .collect();
        diff.resolved_chains = prev
            .chains
            .iter()
            .filter(|c| !cur_ch.contains(c.signature.as_str()))
            .cloned()
            .collect();
        diff.unchanged_chains = current_chains
            .iter()
            .filter(|c| prev_ch.contains(c.signature.as_str()))
            .count();
    }

    let state = RunState {
        schema_version: STATE_SCHEMA_VERSION,
        redsec_version: crate::VERSION.to_string(),
        saved_at: now_iso.to_string(),
        events: current_events,
        chains: current_chains,
    };
    (state, diff)
}

/// Load a state file. Returns Ok(None) if the file does not exist.
pub fn load_state(path: &str) -> Result<Option<RunState>, String> {
    if !std::path::Path::new(path).exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{e}"))?;
    let state: RunState = serde_json::from_str(&text)
        .map_err(|e| format!("invalid state file {path}: {e}"))?;
    if state.schema_version > STATE_SCHEMA_VERSION {
        return Err(format!(
            "state file {path} has schema_version {} (this build supports {})",
            state.schema_version, STATE_SCHEMA_VERSION
        ));
    }
    Ok(Some(state))
}

/// Save a state file (creates parent directories).
pub fn save_state(path: &str, state: &RunState) -> Result<String, String> {
    let abs = crate::util::abspath(path);
    if let Some(parent) = std::path::Path::new(&abs).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
        }
    }
    let text = serde_json::to_string_pretty(state).map_err(|e| format!("{e}"))?;
    std::fs::write(&abs, text).map_err(|e| format!("{e}"))?;
    Ok(abs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(desc: &str) -> RedSecEvent {
        RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", desc)
    }

    #[test]
    fn first_run_is_baseline_then_new_and_resolved_detected() {
        let e1 = ev("a");
        let e2 = ev("b");
        let (state1, diff1) = build_state(None, std::slice::from_ref(&e1), &[], "2026-01-01T00:00:00+00:00");
        assert!(!diff1.baseline_loaded);
        assert_eq!(diff1.new_events.len(), 0);
        assert_eq!(state1.events.len(), 1);

        // second run: e1 again + a new e2
        let (state2, diff2) = build_state(Some(&state1), &[e1.clone(), e2.clone()], &[], "2026-01-02T00:00:00+00:00");
        assert!(diff2.baseline_loaded);
        assert_eq!(diff2.new_events.len(), 1);
        assert_eq!(diff2.resolved_events.len(), 0);
        assert_eq!(diff2.unchanged_events, 1);
        assert_eq!(state2.events.len(), 2);
        assert_eq!(state2.events.iter().find(|e| e.fingerprint == event_fingerprint(&e1)).unwrap().count, 2);

        // third run: only e2 → e1 resolved
        let (_, diff3) = build_state(Some(&state2), std::slice::from_ref(&e2), &[], "2026-01-03T00:00:00+00:00");
        assert_eq!(diff3.resolved_events.len(), 1);
        assert_eq!(diff3.new_events.len(), 0);
    }

    #[test]
    fn state_roundtrip_and_hash_only_storage() {
        let e = ev("password=supersecret");
        let (state, _) = build_state(None, std::slice::from_ref(&e), &[], "2026-01-01T00:00:00+00:00");
        let json = serde_json::to_string(&state).unwrap();
        assert!(!json.contains("supersecret"));
        assert!(json.contains(&event_fingerprint(&e)));
        let back: RunState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.events.len(), 1);
    }
}
