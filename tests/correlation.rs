//! Correlation engine tests (ported from tests/test_correlation.py).

mod common;

use common::{ts, TmpDir};
use redsec::correlation::engine::{CorrelationEngine, Rule};
use redsec::models::event::RedSecEvent;

fn rules_dir() -> String {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("correlation")
        .join("rules")
        .to_string_lossy()
        .into_owned()
}

fn pair_event(event_type: &str, offset_seconds: i64) -> RedSecEvent {
    let base = ts(2024, 6, 1, 0, 0, 0);
    let mut e = RedSecEvent::new("nmap", event_type, "info", "10.0.0.1", "pair test event");
    e.timestamp = base + chrono::Duration::seconds(offset_seconds);
    e
}

fn ctx_event(event_type: &str, offset_seconds: i64, target: &str) -> RedSecEvent {
    let base = ts(2024, 9, 1, 0, 0, 0);
    let mut e = RedSecEvent::new("nmap", event_type, "info", target, "ctx test event");
    e.timestamp = base + chrono::Duration::seconds(offset_seconds);
    e
}

fn synth_event(event_type: &str, offset_seconds: i64, target: &str) -> RedSecEvent {
    let base = ts(2024, 10, 1, 0, 0, 0);
    let mut e = RedSecEvent::new("nmap", event_type, "info", target, "synth test event");
    e.timestamp = base + chrono::Duration::seconds(offset_seconds);
    e
}

fn write_rule(dir: &TmpDir, name: &str, yaml: &str) {
    std::fs::write(dir.path(name), yaml).unwrap();
}

const PAIR_YAML: &str = "rules:\n  - name: \"Test Recon Pair\"\n    description: \"Test pair rule.\"\n    type: pair_with_window\n    first: port_scan\n    second: exploit_success\n    window_seconds: 300\n    chain_name: \"Test Recon Pair\"\n    severity: critical\n    on_match: \"MATCH: attack confirmed\"\n    on_timeout: \"TIMEOUT: recon only\"\n";

const CTX_YAML: &str = "rules:\n  - name: \"Test Context Attack\"\n    description: \"Trigger and match on same target.\"\n    type: context\n    trigger: port_scan\n    context_field: target\n    match: vuln_found\n    window_seconds: 300\n    chain_name: \"Test Context Attack\"\n    severity: high\n    on_match: \"FOCUSED: same target\"\n    on_miss: \"SCATTERED: different targets\"\n";

const SYNTH_YAML: &str = "rules:\n  - name: \"Test Mass Scan\"\n    description: \"Three port scans in 60s triggers a synthetic event.\"\n    type: synthetic\n    trigger: port_scan\n    threshold: 3\n    window_seconds: 60\n    synthetic_event_type: vuln_found\n    synthetic_severity: high\n    chain_name: \"Test Mass Scan\"\n    severity: high\n    message: \"SYNTHETIC: mass scan detected\"\n";

// ── Basic sequence rules (default rules dir) ─────────────────────────────────

#[test]
fn loads_default_rules() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    assert!(!engine.rules.is_empty());
}

#[test]
fn empty_event_list_returns_no_chains() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    assert!(engine.correlate(&[]).is_empty());
}

#[test]
fn single_event_returns_no_chains() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let events = vec![common::make_event("subdomain_found", 0)];
    assert!(engine.correlate(&events).is_empty());
}

#[test]
fn recon_chain_matched() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let events = vec![
        common::make_event("port_scan", 0),
        common::make_event("dir_found", 60),
    ];
    let chains = engine.correlate(&events);
    let names: Vec<&str> = chains.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"Recon Chain"));
    let recon = chains.iter().find(|c| c.name == "Recon Chain").unwrap();
    assert_eq!(recon.events.len(), 2);
    assert_eq!(recon.severity, "low");
}

#[test]
fn web_attack_and_credential_chains() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let events = vec![
        common::make_event("dir_found", 0),
        common::make_event("vuln_found", 120),
    ];
    let chains = engine.correlate(&events);
    assert!(chains.iter().any(|c| c.name == "Web Attack Chain"));

    let events = vec![
        common::make_event("login_failed", 0),
        common::make_event("login_success", 30),
    ];
    let chains = engine.correlate(&events);
    assert!(chains.iter().any(|c| c.name == "Credential Attack"));
}

#[test]
fn events_outside_window_no_match() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let events = vec![
        common::make_event("port_scan", 0),
        common::make_event("dir_found", 86400 * 2),
    ];
    let chains = engine.correlate(&events);
    assert!(!chains.iter().any(|c| c.name == "Recon Chain"));
}

#[test]
fn invalid_rules_dir_raises() {
    assert!(CorrelationEngine::new("/nonexistent/rules/dir").is_err());
}

// ── PairWithWindow ───────────────────────────────────────────────────────────

#[test]
fn pair_rules_loaded_from_yaml() {
    let d = TmpDir::new("pair");
    write_rule(&d, "pair.yaml", PAIR_YAML);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 1);
    assert!(matches!(engine.rules[0], Rule::Pair(_)));
}

#[test]
fn default_rules_include_all_rule_types() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let pairs: Vec<&str> = engine
        .rules
        .iter()
        .filter_map(|r| match r {
            Rule::Pair(p) => Some(p.name.as_str()),
            _ => None,
        })
        .collect();
    assert!(pairs.contains(&"Recon to Exploit Pair"));
    assert!(pairs.contains(&"Credential Attack Pair"));
    assert!(pairs.contains(&"Lateral Movement Pair"));

    let ctxs: Vec<&str> = engine
        .rules
        .iter()
        .filter_map(|r| match r {
            Rule::Context(c) => Some(c.name.as_str()),
            _ => None,
        })
        .collect();
    assert!(ctxs.contains(&"Same Target Attack"));
    assert!(ctxs.contains(&"Same Target Credential Attack"));

    let synths: Vec<&str> = engine
        .rules
        .iter()
        .filter_map(|r| match r {
            Rule::Synthetic(s) => Some(s.name.as_str()),
            _ => None,
        })
        .collect();
    assert!(synths.contains(&"Mass Port Scan Detected"));
    assert!(synths.contains(&"Brute Force Storm"));
}

#[test]
fn pair_match_and_timeout() {
    let d = TmpDir::new("pair2");
    write_rule(&d, "pair.yaml", PAIR_YAML);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();

    // match within window
    let events = vec![
        pair_event("port_scan", 0),
        pair_event("exploit_success", 60),
    ];
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].events.len(), 2);
    assert_eq!(chains[0].name, "Test Recon Pair");
    assert_eq!(chains[0].severity, "critical");
    assert_eq!(chains[0].pair_type.as_deref(), Some("pair_with_window"));
    assert_eq!(chains[0].pair_on_match.as_deref(), Some("MATCH: attack confirmed"));
    assert_eq!(chains[0].pair_second_type.as_deref(), Some("exploit_success"));
    assert_eq!(chains[0].pair_window_seconds, Some(300));

    // timeout: no second event
    let events = vec![pair_event("port_scan", 0)];
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].events.len(), 1);
    assert_eq!(chains[0].pair_on_timeout.as_deref(), Some("TIMEOUT: recon only"));
    assert_eq!(chains[0].pair_type.as_deref(), Some("pair_with_window"));

    // timeout: outside window
    let events = vec![
        pair_event("port_scan", 0),
        pair_event("exploit_success", 400),
    ];
    let chains = engine.correlate(&events);
    let timeout_chains: Vec<_> = chains.iter().filter(|c| c.events.len() == 1).collect();
    assert!(!timeout_chains.is_empty());
    assert_eq!(
        timeout_chains[0].pair_on_timeout.as_deref(),
        Some("TIMEOUT: recon only")
    );

    // multiple first events each produce a chain
    let events = vec![
        pair_event("port_scan", 0),
        pair_event("port_scan", 100),
        pair_event("exploit_success", 120),
    ];
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 2);

    // no first event -> empty
    let events = vec![pair_event("dir_found", 0)];
    assert!(engine.correlate(&events).is_empty());
}

#[test]
fn pair_rule_missing_field_skipped() {
    let d = TmpDir::new("badpair");
    write_rule(
        &d,
        "bad.yaml",
        "rules:\n  - name: \"Bad Pair\"\n    type: pair_with_window\n    first: port_scan\n    second: exploit_success\n    window_seconds: 60\n    chain_name: \"Bad Pair\"\n    severity: critical\n    on_timeout: \"timeout message\"\n",
    );
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 0);
}

#[test]
fn pair_rule_unknown_event_type_skipped() {
    let d = TmpDir::new("badpair2");
    write_rule(
        &d,
        "bad.yaml",
        "rules:\n  - name: \"Bad Pair\"\n    type: pair_with_window\n    first: nonexistent_type\n    second: exploit_success\n    window_seconds: 60\n    chain_name: \"Bad Pair\"\n    severity: critical\n    on_match: \"match\"\n    on_timeout: \"timeout\"\n",
    );
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 0);
}

// ── Context rules ────────────────────────────────────────────────────────────

#[test]
fn context_rule_loaded_and_matches() {
    let d = TmpDir::new("ctx");
    write_rule(&d, "ctx.yaml", CTX_YAML);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 1);
    assert!(matches!(engine.rules[0], Rule::Context(_)));

    // same target
    let events = vec![
        ctx_event("port_scan", 0, "10.0.0.1"),
        ctx_event("vuln_found", 60, "10.0.0.1"),
    ];
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 1);
    let chain = &chains[0];
    assert_eq!(chain.events.len(), 2);
    assert_eq!(chain.pair_type.as_deref(), Some("context"));
    assert_eq!(chain.pair_on_match.as_deref(), Some("FOCUSED: same target"));
    assert_eq!(chain.name, "Test Context Attack");
    assert_eq!(chain.pair_window_seconds, Some(300));
    assert_eq!(chain.pair_second_type.as_deref(), Some("vuln_found"));

    // different target
    let events = vec![
        ctx_event("port_scan", 0, "10.0.0.1"),
        ctx_event("vuln_found", 60, "10.0.0.2"),
    ];
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 1);
    assert_eq!(
        chains[0].pair_on_timeout.as_deref(),
        Some("SCATTERED: different targets")
    );

    // no match event -> no chain
    let events = vec![ctx_event("port_scan", 0, "10.0.0.1")];
    assert!(engine.correlate(&events).is_empty());

    // match outside window -> no chain
    let events = vec![
        ctx_event("port_scan", 0, "10.0.0.1"),
        ctx_event("vuln_found", 400, "10.0.0.1"),
    ];
    assert!(engine.correlate(&events).is_empty());

    // multiple triggers each produce a chain
    let events = vec![
        ctx_event("port_scan", 0, "10.0.0.1"),
        ctx_event("port_scan", 50, "10.0.0.2"),
        ctx_event("vuln_found", 100, "10.0.0.2"),
    ];
    assert_eq!(engine.correlate(&events).len(), 2);
}

#[test]
fn context_rule_invalid_field_skipped() {
    let d = TmpDir::new("badctx");
    write_rule(
        &d,
        "bad.yaml",
        "rules:\n  - name: \"Bad Context\"\n    type: context\n    trigger: port_scan\n    context_field: nonexistent_field\n    match: vuln_found\n    window_seconds: 60\n    chain_name: \"Bad Context\"\n    severity: high\n    on_match: \"match\"\n    on_miss: \"miss\"\n",
    );
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 0);
}

// ── Synthetic rules ──────────────────────────────────────────────────────────

#[test]
fn synthetic_rule_threshold_and_fields() {
    let d = TmpDir::new("synth");
    write_rule(&d, "synth.yaml", SYNTH_YAML);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 1);
    assert!(matches!(engine.rules[0], Rule::Synthetic(_)));

    // exactly threshold events in window
    let events: Vec<RedSecEvent> = (0..3)
        .map(|i| synth_event("port_scan", i * 10, "10.0.0.1"))
        .collect();
    let chains = engine.correlate(&events);
    assert_eq!(chains.len(), 1);
    let chain = &chains[0];
    assert_eq!(chain.events.len(), 4); // 3 triggers + 1 synthetic
    let syn = chain.events.last().unwrap();
    assert_eq!(syn.tool, "redsec");
    assert_eq!(syn.event_type, "vuln_found");
    assert_eq!(syn.description, "SYNTHETIC: mass scan detected");
    assert!(chain.is_synthetic);
    assert_eq!(chain.name, "Test Mass Scan");
    assert_eq!(syn.target, "10.0.0.1");

    // below threshold
    let events: Vec<RedSecEvent> = (0..2)
        .map(|i| synth_event("port_scan", i * 10, "10.0.0.1"))
        .collect();
    assert!(engine.correlate(&events).is_empty());

    // outside window
    let events = vec![
        synth_event("port_scan", 0, "10.0.0.1"),
        synth_event("port_scan", 10, "10.0.0.1"),
        synth_event("port_scan", 120, "10.0.0.1"),
    ];
    assert!(engine.correlate(&events).is_empty());

    // most common target
    let events = vec![
        synth_event("port_scan", 0, "10.0.0.5"),
        synth_event("port_scan", 5, "10.0.0.5"),
        synth_event("port_scan", 10, "10.0.0.9"),
    ];
    let chains = engine.correlate(&events);
    assert_eq!(chains[0].events.last().unwrap().target, "10.0.0.5");
}

#[test]
fn synthetic_rule_validation() {
    let d = TmpDir::new("badsynth");
    write_rule(
        &d,
        "bad.yaml",
        "rules:\n  - name: \"Bad Synth\"\n    type: synthetic\n    trigger: port_scan\n    threshold: 3\n    window_seconds: 60\n    synthetic_event_type: vuln_found\n    synthetic_severity: high\n    chain_name: \"Bad Synth\"\n    severity: high\n",
    );
    assert_eq!(
        CorrelationEngine::new(&d.0.to_string_lossy())
            .unwrap()
            .rules
            .len(),
        0
    );

    let d2 = TmpDir::new("badsynth2");
    write_rule(
        &d2,
        "bad.yaml",
        "rules:\n  - name: \"Bad Threshold\"\n    type: synthetic\n    trigger: port_scan\n    threshold: 1\n    window_seconds: 60\n    synthetic_event_type: vuln_found\n    synthetic_severity: high\n    chain_name: \"Bad Threshold\"\n    severity: high\n    message: \"too low\"\n",
    );
    assert_eq!(
        CorrelationEngine::new(&d2.0.to_string_lossy())
            .unwrap()
            .rules
            .len(),
        0
    );
}
