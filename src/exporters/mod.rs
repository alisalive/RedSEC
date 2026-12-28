//! Exporters: SEC .conf rules, HTML reports, LogZilla JSON/push, and the v2
//! SIEM / detection-engineering formats (ECS, OCSF, CEF, Sigma, Splunk HEC).

pub mod cef;
pub mod ecs;
pub mod html;
pub mod logzilla;
pub mod ocsf;
pub mod sec;
pub mod sigma;
pub mod splunk;
pub mod webhook;

use crate::models::chain::AttackChain;
use crate::models::event::{severity_rank, RedSecEvent};

/// Find the first chain that contains the given event (matched by id).
pub fn chain_for_event<'a>(chains: &'a [AttackChain], event: &RedSecEvent) -> Option<&'a AttackChain> {
    if event.id.is_empty() {
        return None;
    }
    chains
        .iter()
        .find(|c| c.events.iter().any(|e| e.id == event.id))
}

/// Chain name for an event ("standalone" when uncorrelated).
pub fn chain_name_for<'a>(chains: &'a [AttackChain], event: &RedSecEvent) -> &'a str {
    chain_for_event(chains, event)
        .map(|c| c.name.as_str())
        .unwrap_or("standalone")
}

/// Numeric severity rank 0..=4 (info..critical).
pub fn severity_index(sev: &str) -> i64 {
    severity_rank(sev) as i64
}

/// Deterministic UUID-shaped id derived from a string (sha256 prefix).
pub fn stable_uuid(seed: &str) -> String {
    let hex = crate::util::sha256_hex(seed.as_bytes());
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Write text to `output_path`, creating parent directories.
pub fn write_text(output_path: &str, content: &str) -> Result<String, String> {
    let abs_path = crate::util::abspath(output_path);
    if let Some(parent) = std::path::Path::new(&abs_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
        }
    }
    std::fs::write(&abs_path, content).map_err(|e| format!("{e}"))?;
    Ok(abs_path)
}
