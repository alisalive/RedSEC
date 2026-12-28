// Shared test helpers; not every test binary uses every helper.
#![allow(dead_code)]

//! Shared helpers for RedSEC integration tests.

use chrono::{DateTime, TimeZone, Utc};
use redsec::models::chain::AttackChain;
use redsec::models::event::RedSecEvent;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub struct TmpDir(pub PathBuf);

impl TmpDir {
    pub fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "redsec-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TmpDir(dir)
    }

    pub fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn ts(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
}

/// Minimal event for correlation tests (nmap tool, "test event" description).
pub fn make_event(event_type: &str, offset_seconds: i64) -> RedSecEvent {
    make_event_target(event_type, offset_seconds, "192.168.1.1")
}

pub fn make_event_target(event_type: &str, offset_seconds: i64, target: &str) -> RedSecEvent {
    let base = ts(2024, 1, 1, 12, 0, 0);
    let mut e = RedSecEvent::new("nmap", event_type, "info", target, "test event");
    e.timestamp = base + chrono::Duration::seconds(offset_seconds);
    e
}

/// Minimal chain for exporter tests.
pub fn make_chain(events: Vec<RedSecEvent>, name: &str, severity: &str) -> AttackChain {
    let now = ts(2024, 1, 1, 12, 0, 0);
    let mut c = AttackChain::new(name);
    c.start_time = now;
    c.end_time = now;
    c.severity = severity.to_string();
    c.mitre_techniques = events
        .iter()
        .filter_map(|e| e.mitre_technique.clone())
        .collect();
    for e in &events {
        c.add_event(e);
    }
    c
}

/// Exporter-test event factory.
pub fn make_exp_event(tool: &str, event_type: &str, target: &str, severity: &str) -> RedSecEvent {
    let mut e = RedSecEvent::new(
        tool,
        event_type,
        severity,
        target,
        &format!("{tool} {event_type} on {target}"),
    );
    e.mitre_technique = Some("T1046".to_string());
    e
}
