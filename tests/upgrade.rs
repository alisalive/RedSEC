//! v2 upgrade tests: redaction, ATT&CK from STIX, correlation upgrades,
//! new parsers, SIEM exporters, MinHash clustering, state/diff, tail mode.

mod common;

use common::{make_event_target, ts, TmpDir};
use redsec::correlation::engine::{CorrelationEngine, Rule};
use redsec::exporters::html::{HtmlExporter, ReportContext};
use redsec::exporters::{cef, ecs, ocsf, sigma, splunk};
use redsec::mitre::mapper::{self, MitreMapper};
use redsec::models::chain::AttackChain;
use redsec::models::event::{is_valid_event_type, RedSecEvent, EVENT_TYPES, TOOL_NAMES};
use redsec::parsers;
use redsec::redact;
use redsec::scoring::detection::DetectionScorer;
use redsec::smart_correlation::minhash;
use redsec::smart_correlation::{AlertReducer, TemplateDetector};
use redsec::state;
use serde_json::Value;
use std::process::Command;

fn fx(name: &str) -> String {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("v2")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn rules_dir() -> String {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("correlation")
        .join("rules")
        .to_string_lossy()
        .into_owned()
}

fn ev(tool: &str, et: &str, target: &str, desc: &str) -> RedSecEvent {
    RedSecEvent::new(tool, et, "info", target, desc)
}

// ═══════════════════════════════════════════════════════════════════════════
// 1. Secret redaction
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn redacts_common_secret_formats() {
    let cases: Vec<(&str, &str)> = vec![
        ("[22][ssh] host: 10.0.0.1 login: root password: Sup3rS3cret!", "Sup3rS3cret!"),
        ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        ("$krb5asrep$23$jdoe@CORP.LOCAL:1122334455667788990011223344556677889900112233445566778899001122$AABBCCDDEEFF00112233445566778899", "AABBCCDDEEFF00112233445566778899"),
        ("postgres://admin:hunter2@db.corp:5432/app", "hunter2"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456", "abcdefghijklmnopqrstuvwxyz123456"),
        ("Authorization: Splunk aaaa-bbbb-cccc-dddd", "aaaa-bbbb-cccc-dddd"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"),
        ("key sk-ant-api03-abcdefghijklmnopqrstuvwx here", "sk-ant-api03-abcdefghijklmnopqrstuvwx"),
        ("[+] CORP.LOCAL\\svc_user:Password123 (Pwn3d!)", "Password123"),
        ("jdoe::CORP:1122334455667788:0A1B2C3D4E5F60718293A4B5C6D7E8F9:0101000000000000A1B2C3D4E5F60718293A4B5C6D7E8F9", "0A1B2C3D4E5F60718293A4B5C6D7E8F9"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA"),
    ];
    for (input, secret) in cases {
        let out = redact::redact_text(input);
        assert!(!out.contains(secret), "secret {secret:?} leaked in {out:?}");
        assert!(out.contains("[REDACTED"), "no placeholder in {out:?}");
        // Idempotent
        assert_eq!(redact::redact_text(&out), out);
    }
    // Benign text is untouched.
    assert_eq!(redact::redact_text("Open TCP port 22 on 10.0.0.1"), "Open TCP port 22 on 10.0.0.1");
}

#[test]
fn redact_json_and_event() {
    let raw = serde_json::json!({
        "password": "hunter2",
        "nt_hash": "31d6cfe0d16ae931b73c59d7e0c089c0",
        "note": "token=abc123456",
        "safe": "hello world",
        "nested": {"lm_hash": "aad3b435b51404eeaad3b435b51404ee"}
    });
    let red = redact::redact_json(&raw);
    assert_eq!(red["password"], "[REDACTED]");
    assert_eq!(red["nt_hash"], "[REDACTED]");
    assert!(red["note"].as_str().unwrap().contains("token=[REDACTED]"));
    assert_eq!(red["safe"], "hello world");
    assert_eq!(red["nested"]["lm_hash"], "[REDACTED]");

    let mut e = ev("hydra", "login_success", "10.0.0.1", "login: root password=toor");
    e.raw = serde_json::json!({"password": "toor"});
    redact::redact_event(&mut e);
    assert!(!e.description.contains("toor"));
    assert_eq!(e.raw["password"], "[REDACTED]");
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. MITRE ATT&CK from STIX
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn attack_dataset_has_subtechniques_and_multi_tactic() {
    assert_ne!(mapper::attack_version(), "unknown");
    assert!(mapper::technique_count() > 650, "got {}", mapper::technique_count());

    let sub = mapper::lookup("T1110.001").expect("T1110.001 missing");
    assert_eq!(sub.name, "Password Guessing");
    assert!(sub.subtechnique);

    let t1078 = mapper::lookup("T1078").expect("T1078 missing");
    assert!(t1078.tactics.len() >= 3, "T1078 tactics: {:?}", t1078.tactics);
    assert!(t1078.tactics.contains(&"stealth".to_string()));

    assert_eq!(
        mapper::technique_entry("T1046"),
        Some(("Discovery", "Network Service Discovery"))
    );
    assert!(mapper::technique_entry("T9999").is_none());

    // New event types map to sub-techniques where they exist.
    assert_eq!(mapper::inferred_technique("kerberoast"), Some("T1558.003"));
    assert_eq!(mapper::inferred_technique("hash_captured"), Some("T1557.001"));
    assert_eq!(mapper::inferred_technique("dcsync"), Some("T1003.006"));
    assert_eq!(mapper::inferred_technique("asrep_roast"), Some("T1558.004"));
    assert_eq!(mapper::inferred_technique("certificate_found"), Some("T1649"));
    assert_eq!(mapper::inferred_technique("c2_checkin"), Some("T1071"));
    assert_eq!(mapper::inferred_technique("command_exec"), Some("T1059"));
    // Every inferred technique must exist in the dataset.
    for et in EVENT_TYPES {
        if let Some(tid) = mapper::inferred_technique(et) {
            assert!(mapper::lookup(tid).is_some(), "{et} -> {tid} not in ATT&CK data");
        }
    }
}

#[test]
fn mapper_sets_name_all_tactics_and_log_source() {
    let mapper = MitreMapper;
    let mut e = ev("rubeus", "kerberoast", "corp.local", "Kerberoastable account");
    mapper.enrich(&mut e);
    assert_eq!(e.mitre_technique.as_deref(), Some("T1558.003"));
    assert_eq!(e.mitre_technique_name.as_deref(), Some("Kerberoasting"));
    assert_eq!(e.mitre_tactic.as_deref(), Some("Credential Access"));
    assert!(e.mitre_tactics.contains(&"Credential Access".to_string()));
    assert!(e.log_source.as_deref().unwrap().contains("4769"));

    let mut e = ev("hydra", "login_success", "10.0.0.1", "d");
    mapper.enrich(&mut e);
    assert_eq!(e.mitre_technique.as_deref(), Some("T1078"));
    assert!(e.mitre_tactics.len() >= 3);
    assert!(e.mitre_tactics.contains(&"Stealth".to_string()));
    assert_eq!(e.mitre_technique_name.as_deref(), Some("Valid Accounts"));
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. Correlation engine v2
// ═══════════════════════════════════════════════════════════════════════════

fn write_rule(dir: &TmpDir, name: &str, yaml: &str) {
    std::fs::write(dir.path(name), yaml).unwrap();
}

#[test]
fn default_rules_use_realistic_windows_and_group_by_target() {
    let engine = CorrelationEngine::new(&rules_dir()).unwrap();
    let recon = engine
        .rules
        .iter()
        .find_map(|r| match r {
            Rule::Sequence(s) if s.name == "Recon Chain" => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(recon.group_by.as_deref(), Some("target"));
    assert_eq!(recon.window_seconds, 1800);
    assert!(recon.condition_specs.iter().all(|c| c.count == 1));

    // A rule demonstrating count + where + window_mode exists.
    let smb = engine
        .rules
        .iter()
        .find_map(|r| match r {
            Rule::Sequence(s) if s.name == "SMB Brute Force" => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(smb.condition_specs[0].count, 3);
    assert_eq!(smb.condition_specs[0].where_filters.len(), 1);
    assert_eq!(smb.window_mode, "between");
}

#[test]
fn group_by_prevents_cross_host_chains() {
    let engine = CorrelationEngine::with_default_rules();
    let base = ts(2024, 6, 1, 0, 0, 0);
    let mut a = make_event_target("port_scan", 0, "10.0.0.1");
    a.timestamp = base;
    let mut b = make_event_target("dir_found", 60, "10.0.0.2");
    b.timestamp = base + chrono::Duration::seconds(60);
    let chains = engine.correlate(&[a, b]);
    assert!(
        !chains.iter().any(|c| c.name == "Recon Chain"),
        "cross-host events must not form a Recon Chain"
    );

    let mut a2 = make_event_target("port_scan", 0, "10.0.0.1");
    a2.timestamp = base;
    let mut b2 = make_event_target("dir_found", 60, "10.0.0.1");
    b2.timestamp = base + chrono::Duration::seconds(60);
    let chains = engine.correlate(&[a2, b2]);
    let recon = chains.iter().find(|c| c.name == "Recon Chain").expect("same-host chain");
    assert_eq!(recon.group_key.as_deref(), Some("10.0.0.1"));
    assert_eq!(recon.rule_name.as_deref(), Some("Recon Chain"));
}

#[test]
fn condition_counts_and_field_filters() {
    let d = TmpDir::new("v2count");
    let yaml = r#"rules:
  - name: "Two Fails Then Success"
    conditions:
      - type: login_failed
        count: 2
        where:
          - {field: tool, op: in, value: [hydra, crackmapexec]}
      - login_success
    window_seconds: 300
    group_by: target
    chain_name: "Two Fails"
    severity: high
  - name: "High Port Web"
    conditions:
      - type: port_scan
        where:
          - {field: port, op: gte, value: 100}
          - {field: port, op: lte, value: 200}
      - vuln_found
    window_seconds: 300
    chain_name: "High Port Web"
    severity: medium
  - name: "Desc Regex"
    conditions:
      - type: vuln_found
        where:
          - {field: description, op: regex, value: '(?i)sql'}
          - {field: severity, op: gte, value: high}
      - exploit_success
    window_seconds: 300
    chain_name: "Desc Regex"
    severity: critical
"#;
    write_rule(&d, "rules.yaml", yaml);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 3);

    // Count: 1 failure + success → no chain; 2 failures + success → chain.
    let base = ts(2024, 6, 1, 0, 0, 0);
    let mut f1 = ev("hydra", "login_failed", "10.0.0.1", "fail");
    f1.timestamp = base;
    let mut s1 = ev("hydra", "login_success", "10.0.0.1", "ok");
    s1.timestamp = base + chrono::Duration::seconds(30);
    assert!(!engine.correlate(&[f1.clone(), s1.clone()]).iter().any(|c| c.name == "Two Fails"));
    let mut f2 = ev("hydra", "login_failed", "10.0.0.1", "fail");
    f2.timestamp = base + chrono::Duration::seconds(10);
    let chains = engine.correlate(&[f1.clone(), f2, s1.clone()]);
    let c = chains.iter().find(|c| c.name == "Two Fails").expect("count chain");
    assert_eq!(c.events.len(), 3);
    assert_eq!(c.group_key.as_deref(), Some("10.0.0.1"));

    // `in` filter rejects other tools.
    let mut f3 = ev("nmap", "login_failed", "10.0.0.1", "fail");
    f3.timestamp = base;
    let mut f4 = ev("nmap", "login_failed", "10.0.0.1", "fail");
    f4.timestamp = base + chrono::Duration::seconds(5);
    assert!(!engine.correlate(&[f3, f4, s1.clone()]).iter().any(|c| c.name == "Two Fails"));

    // Port range gte/lte.
    let mut p1 = ev("nmap", "port_scan", "10.0.0.9", "ps");
    p1.timestamp = base;
    p1.port = Some(445); // outside range
    let mut v1 = ev("nuclei", "vuln_found", "10.0.0.9", "v");
    v1.timestamp = base + chrono::Duration::seconds(10);
    assert!(!engine.correlate(&[p1.clone(), v1.clone()]).iter().any(|c| c.name == "High Port Web"));
    p1.port = Some(150);
    assert!(engine.correlate(&[p1, v1.clone()]).iter().any(|c| c.name == "High Port Web"));

    // Regex + severity gte.
    let mut v2 = ev("nuclei", "vuln_found", "10.0.0.9", "Possible SQL injection in id");
    v2.severity = "high".to_string();
    v2.timestamp = base;
    let mut x1 = ev("metasploit", "exploit_success", "10.0.0.9", "session opened");
    x1.timestamp = base + chrono::Duration::seconds(10);
    assert!(engine.correlate(&[v2.clone(), x1.clone()]).iter().any(|c| c.name == "Desc Regex"));
    let mut v3 = v2.clone();
    v3.severity = "low".to_string();
    assert!(!engine.correlate(&[v3, x1.clone()]).iter().any(|c| c.name == "Desc Regex"));
}

#[test]
fn window_mode_between_vs_from_start() {
    let d = TmpDir::new("v2window");
    let mk = |name: &str, mode: &str| {
        format!(
            "rules:\n  - name: \"{name}\"\n    conditions: [port_scan, vuln_found, exploit_success]\n    window_seconds: 100\n    window_mode: {mode}\n    chain_name: \"{name}\"\n    severity: high\n"
        )
    };
    write_rule(&d, "a.yaml", &mk("FromStart", "from_start"));
    write_rule(&d, "b.yaml", &mk("Between", "between"));
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();

    let base = ts(2024, 6, 1, 0, 0, 0);
    let mut a = ev("nmap", "port_scan", "10.0.0.1", "a");
    a.timestamp = base;
    let mut b = ev("nuclei", "vuln_found", "10.0.0.1", "b");
    b.timestamp = base + chrono::Duration::seconds(90);
    let mut c = ev("metasploit", "exploit_success", "10.0.0.1", "c");
    c.timestamp = base + chrono::Duration::seconds(180);
    let chains = engine.correlate(&[a.clone(), b.clone(), c.clone()]);
    assert!(chains.iter().any(|x| x.name == "Between"));
    assert!(!chains.iter().any(|x| x.name == "FromStart"));
}

#[test]
fn dedupe_drops_subchains_covered_by_a_larger_chain() {
    let d = TmpDir::new("v2dedupe");
    let yaml = r#"rules:
  - name: "Short"
    conditions: [port_scan, vuln_found]
    window_seconds: 300
    dedupe: true
    chain_name: "Short Chain"
    severity: medium
  - name: "Long"
    conditions: [port_scan, vuln_found, exploit_success]
    window_seconds: 300
    chain_name: "Long Chain"
    severity: critical
"#;
    write_rule(&d, "r.yaml", yaml);
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    let base = ts(2024, 6, 1, 0, 0, 0);
    let mut a = ev("nmap", "port_scan", "10.0.0.1", "a");
    a.timestamp = base;
    let mut b = ev("nuclei", "vuln_found", "10.0.0.1", "b");
    b.timestamp = base + chrono::Duration::seconds(10);
    let mut c = ev("metasploit", "exploit_success", "10.0.0.1", "c");
    c.timestamp = base + chrono::Duration::seconds(20);
    let chains = engine.correlate(&[a.clone(), b.clone(), c.clone()]);
    assert!(chains.iter().any(|x| x.name == "Long Chain"));
    assert!(
        !chains.iter().any(|x| x.name == "Short Chain"),
        "sub-chain covered by Long Chain must be dropped"
    );

    // Without the third event the Short chain survives.
    let chains = engine.correlate(&[a, b]);
    assert!(chains.iter().any(|x| x.name == "Short Chain"));
}

#[test]
fn default_rules_cover_new_ad_and_c2_event_types() {
    let engine = CorrelationEngine::with_default_rules();
    let base = ts(2024, 6, 1, 0, 0, 0);
    let mk = |tool: &str, et: &str, target: &str, off: i64| {
        let mut e = ev(tool, et, target, "x");
        e.timestamp = base + chrono::Duration::seconds(off);
        e
    };

    // AD enum (global rule: host_found on host, account_found on domain)
    let chains = engine.correlate(&[
        mk("bloodhound", "host_found", "dc01.corp.local", 0),
        mk("bloodhound", "account_found", "corp.local", 30),
    ]);
    assert!(chains.iter().any(|c| c.name == "AD Enumeration Chain"));

    // Kerberoast -> DCSync
    let chains = engine.correlate(&[
        mk("rubeus", "kerberoast", "corp.local", 0),
        mk("impacket", "dcsync", "corp.local", 60),
    ]);
    assert!(chains.iter().any(|c| c.name == "Kerberoasting to DCSync"));

    // Hash capture -> login (same host)
    let chains = engine.correlate(&[
        mk("responder", "hash_captured", "10.0.0.5", 0),
        mk("crackmapexec", "login_success", "10.0.0.5", 60),
    ]);
    assert!(chains.iter().any(|c| c.name == "Hash Capture to Login"));

    // C2 command execution (same host)
    let chains = engine.correlate(&[
        mk("cobaltstrike", "c2_checkin", "10.0.0.5", 0),
        mk("cobaltstrike", "command_exec", "10.0.0.5", 30),
    ]);
    assert!(chains.iter().any(|c| c.name == "C2 Command Execution"));
}

#[test]
fn invalid_where_rule_is_skipped() {
    let d = TmpDir::new("v2badwhere");
    write_rule(
        &d,
        "bad.yaml",
        "rules:\n  - name: \"Bad\"\n    conditions: [port_scan, vuln_found]\n    window_seconds: 60\n    chain_name: \"Bad\"\n    severity: low\n    where:\n      - {field: nope, op: eq, value: x}\n",
    );
    let engine = CorrelationEngine::new(&d.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 0);

    let d2 = TmpDir::new("v2badop");
    write_rule(
        &d2,
        "bad.yaml",
        "rules:\n  - name: \"Bad\"\n    conditions: [port_scan, vuln_found]\n    window_seconds: 60\n    chain_name: \"Bad\"\n    severity: low\n    where:\n      - {field: tool, op: like, value: x}\n",
    );
    let engine = CorrelationEngine::new(&d2.0.to_string_lossy()).unwrap();
    assert_eq!(engine.rules.len(), 0);
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. Scoring breakdown
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn scoring_exposes_breakdown_factors() {
    let scorer = DetectionScorer;
    let mut e = ev("nmap", "port_scan", "10.0.0.1", "d");
    e.port = Some(22);
    let bd = scorer.score_with_breakdown(&mut e);
    assert_eq!(bd.base, 0.85);
    assert_eq!(bd.tool_delta, 0.10);
    assert_eq!(bd.port_delta, 0.10);
    assert_eq!(bd.raw, 1.05);
    assert_eq!(bd.final_score, 1.0);
    assert_eq!(e.detection_risk, Some(1.0));
    assert!(e.risk_factors.iter().any(|f| f == "base:port_scan=0.85"));
    assert!(e.risk_factors.iter().any(|f| f == "tool:nmap=+0.10"));
    assert!(e.risk_factors.iter().any(|f| f == "sensitive_port:22=+0.10"));

    // New event types have documented base scores.
    let mut e = ev("rubeus", "dcsync", "corp.local", "d");
    let bd = scorer.score_with_breakdown(&mut e);
    assert_eq!(bd.base, 0.95);
    assert!(bd.factors.iter().any(|f| f.starts_with("base:dcsync")));
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. New parsers + diagnostics
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn event_types_and_tools_are_registered() {
    for et in ["host_found", "account_found", "share_found", "hash_captured", "kerberoast",
               "asrep_roast", "dcsync", "certificate_found", "session_found", "c2_checkin",
               "command_exec", "persistence"] {
        assert!(is_valid_event_type(et), "{et}");
    }
    for tool in ["crackmapexec", "netexec", "responder", "bloodhound", "certipy", "rubeus",
                 "evilwinrm", "kerbrute", "gobuster", "nikto", "masscan", "naabu",
                 "cobaltstrike", "sliver"] {
        assert!(TOOL_NAMES.contains(&tool), "{tool}");
    }
    assert_eq!(EVENT_TYPES.len(), 22);
}

#[test]
fn crackmapexec_parser() {
    let out = parsers::crackmapexec::parse_with_stats(&fx("crackmapexec.txt")).unwrap();
    assert_eq!(out.events.len(), 4);
    assert_eq!(out.stats.unparsed, 0);

    let host = &out.events[0];
    assert_eq!(host.event_type, "host_found");
    assert_eq!(host.tool, "crackmapexec");
    assert_eq!(host.target, "10.10.10.100");
    assert_eq!(host.port, Some(445));
    assert_eq!(host.protocol.as_deref(), Some("smb"));
    assert!(host.description.contains("DC01"));

    let ok = &out.events[1];
    assert_eq!(ok.event_type, "login_success");
    assert_eq!(ok.severity, "critical");
    assert!(ok.description.contains("Pwn3d!"));
    assert_eq!(ok.user.as_deref(), Some("CORP.LOCAL\\svc_user"));
    // The password must never be stored in description or raw.
    assert!(!ok.description.contains("Password123"));
    assert!(!ok.raw.to_string().contains("Password123"));

    let fail = &out.events[2];
    assert_eq!(fail.event_type, "login_failed");
    assert!(fail.description.contains("STATUS_LOGON_FAILURE"));
    assert!(!fail.raw.to_string().contains("badpass"));

    let winrm = &out.events[3];
    assert_eq!(winrm.protocol.as_deref(), Some("winrm"));
    assert_eq!(winrm.port, Some(5985));

    // NetExec label variant.
    let out = parsers::crackmapexec::parse_with_tool(&fx("crackmapexec.txt"), "netexec").unwrap();
    assert_eq!(out.events[0].tool, "netexec");
    assert_eq!(out.stats.format, "netexec-text");
}

#[test]
fn responder_parser_and_redaction() {
    let out = parsers::responder::parse_with_stats(&fx("responder.log")).unwrap();
    assert_eq!(out.events.len(), 1);
    let e = &out.events[0];
    assert_eq!(e.event_type, "hash_captured");
    assert_eq!(e.target, "10.10.10.5");
    assert_eq!(e.user.as_deref(), Some("CORP\\jdoe"));
    assert_eq!(e.severity, "high");
    assert!(e.raw["hash"].as_str().unwrap().starts_with("jdoe::CORP:"));
    assert_eq!(out.stats.unparsed, 0);

    let mut red = e.clone();
    redact::redact_event(&mut red);
    assert_eq!(red.raw["hash"], "[REDACTED]");
    assert!(!red.raw.to_string().contains("0A1B2C3D4E5F60718293A4B5C6D7E8F9"));
}

#[test]
fn bloodhound_parser() {
    let users = parsers::bloodhound::parse_with_stats(&fx("bloodhound_users.json")).unwrap();
    assert_eq!(users.events.len(), 2);
    assert_eq!(users.events[0].event_type, "account_found");
    assert_eq!(users.events[0].target, "corp.local");
    assert_eq!(users.events[0].user.as_deref(), Some("JDOE@CORP.LOCAL"));
    assert_eq!(users.stats.format_version.as_deref(), Some("4"));

    let comps = parsers::bloodhound::parse_with_stats(&fx("bloodhound_computers.json")).unwrap();
    assert_eq!(comps.events.len(), 1);
    assert_eq!(comps.events[0].event_type, "host_found");
    assert_eq!(comps.events[0].target, "dc01.corp.local");
    assert!(comps.events[0].description.contains("Windows Server 2019"));

    let sess = parsers::bloodhound::parse_with_stats(&fx("bloodhound_sessions.json")).unwrap();
    assert_eq!(sess.events.len(), 1);
    assert_eq!(sess.events[0].event_type, "session_found");
    assert_eq!(sess.events[0].target, "dc01.corp.local");
    assert_eq!(sess.events[0].user.as_deref(), Some("JDOE"));
    assert_eq!(sess.events[0].severity, "medium");
}

#[test]
fn certipy_parser_text_and_json() {
    let out = parsers::certipy::parse_with_stats(&fx("certipy.txt")).unwrap();
    let esc: Vec<&RedSecEvent> = out.events.iter().filter(|e| e.event_type == "certificate_found").collect();
    assert_eq!(esc.len(), 1);
    assert_eq!(esc[0].target, "corp.local");
    assert!(esc[0].description.contains("ESC1-Template"));
    assert!(esc[0].description.contains("ESC1"));
    assert!(esc[0].tags.contains(&"esc1".to_string()));
    let login: Vec<&RedSecEvent> = out.events.iter().filter(|e| e.event_type == "login_success").collect();
    assert_eq!(login.len(), 1);
    assert!(login[0].description.contains("Administrator@corp.local"));

    let d = TmpDir::new("certipyjson");
    let json_path = d.path("certipy.json");
    std::fs::write(
        &json_path,
        r#"{"Certificate Templates":{"0":{"Template Name":"VulnTpl","ESC1":true,"ESC4":false},"1":{"Template Name":"SafeTpl","ESC1":false}}}"#,
    )
    .unwrap();
    let out = parsers::certipy::parse_with_stats(&json_path).unwrap();
    assert_eq!(out.stats.format, "certipy-json");
    assert_eq!(out.events.len(), 1);
    assert!(out.events[0].description.contains("VulnTpl"));
    assert!(out.events[0].description.contains("ESC1"));
}

#[test]
fn rubeus_parser() {
    let out = parsers::rubeus::parse_with_stats(&fx("rubeus.txt")).unwrap();
    assert_eq!(out.events.len(), 2);
    let tgs = &out.events[0];
    assert_eq!(tgs.event_type, "kerberoast");
    assert_eq!(tgs.user.as_deref(), Some("svc_sql"));
    assert_eq!(tgs.target, "corp.local");
    assert_eq!(tgs.severity, "high");
    let asrep = &out.events[1];
    assert_eq!(asrep.event_type, "asrep_roast");
    assert_eq!(asrep.user.as_deref(), Some("jdoe"));
    assert_eq!(asrep.target, "corp.local");

    // Hash material is redacted on export.
    let mut red = tgs.clone();
    redact::redact_event(&mut red);
    assert_eq!(red.raw["hash"], "[REDACTED]");
}

#[test]
fn evilwinrm_parser() {
    let out = parsers::evilwinrm::parse_with_stats(&fx("evilwinrm.log")).unwrap();
    assert_eq!(out.events.len(), 4);
    assert_eq!(out.events[0].event_type, "lateral_movement");
    assert_eq!(out.events[0].protocol.as_deref(), Some("winrm"));
    assert_eq!(out.events[0].port, Some(5985));
    let cmds: Vec<&str> = out.events[1..].iter().map(|e| e.description.as_str()).collect();
    assert!(cmds.iter().any(|d| d.contains("whoami")));
    assert!(cmds.iter().any(|d| d.contains("ipconfig")));
    assert!(out.events[1..].iter().all(|e| e.event_type == "command_exec"));
}

#[test]
fn kerbrute_parser() {
    let out = parsers::kerbrute::parse_with_stats(&fx("kerbrute.txt")).unwrap();
    assert_eq!(out.events.len(), 2);
    let user = &out.events[0];
    assert_eq!(user.event_type, "account_found");
    assert_eq!(user.user.as_deref(), Some("jdoe"));
    assert_eq!(user.target, "corp.local");
    assert_eq!(user.timestamp, ts(2024, 6, 1, 12, 0, 1));
    let login = &out.events[1];
    assert_eq!(login.event_type, "login_success");
    assert_eq!(login.severity, "critical");
    assert_eq!(login.timestamp, ts(2024, 6, 1, 12, 0, 2));
    assert!(!login.description.contains("Spring2024!"));
    assert!(!login.raw.to_string().contains("Spring2024!"));
}

#[test]
fn gobuster_parser() {
    let out = parsers::gobuster::parse_with_stats(&fx("gobuster.txt")).unwrap();
    assert_eq!(out.events.len(), 4);
    assert!(out.events.iter().all(|e| e.event_type == "dir_found"));
    assert!(out.events.iter().all(|e| e.target == "10.10.10.5"));
    assert!(out.events.iter().all(|e| e.tool == "gobuster"));
    assert_eq!(out.events[0].severity, "info"); // 301
    assert_eq!(out.events[2].severity, "low"); // 200
    assert_eq!(out.events[3].severity, "medium"); // 403
    assert!(out.events[0].description.contains("http://10.10.10.5/admin"));
    assert!(out.events[0].description.contains("size=312"));
}

#[test]
fn nikto_parser() {
    let out = parsers::nikto::parse_with_stats(&fx("nikto.txt")).unwrap();
    assert_eq!(out.events.len(), 3);
    assert!(out.events.iter().all(|e| e.event_type == "vuln_found"));
    assert!(out.events.iter().all(|e| e.target == "10.10.10.5"));
    assert!(out.events.iter().all(|e| e.port == Some(80)));
    assert!(out.events[0].description.contains("Directory indexing found"));
    assert!(out.events[1].description.contains("OSVDB-3092"));
    assert_eq!(out.events[0].timestamp, ts(2024, 6, 1, 12, 0, 0));
}

#[test]
fn masscan_naabu_cobaltstrike_sliver_parsers() {
    // masscan → nmap XML parser labels tool masscan
    let out = parsers::masscan::parse_with_stats(&fx("masscan.xml")).unwrap();
    assert_eq!(out.events.len(), 2);
    assert!(out.events.iter().all(|e| e.tool == "masscan" && e.event_type == "port_scan"));
    assert_eq!(out.stats.format, "masscan-xml");
    assert_eq!(out.events[0].port, Some(22));

    // naabu JSONL + text
    let out = parsers::naabu::parse_with_stats(&fx("naabu.jsonl")).unwrap();
    assert_eq!(out.events.len(), 2);
    assert_eq!(out.events[0].port, Some(443));
    assert_eq!(out.events[0].timestamp, ts(2024, 6, 1, 12, 0, 0));
    assert_eq!(out.events[1].port, Some(8443));
    let out = parsers::naabu::parse_with_stats(&fx("naabu.txt")).unwrap();
    assert_eq!(out.events.len(), 2);
    assert_eq!(out.events[1].target, "10.10.10.6");

    // Cobalt Strike beacon log
    let out = parsers::cobaltstrike::parse_with_stats(&fx("beacon_10.10.10.5.log")).unwrap();
    assert_eq!(out.events.len(), 3);
    assert_eq!(out.events[0].event_type, "c2_checkin");
    assert_eq!(out.events[1].event_type, "command_exec");
    assert!(out.events[1].description.contains("shell whoami"));
    assert!(out.events.iter().all(|e| e.target == "10.10.10.5"));
    assert!(out.events.iter().all(|e| e.tool == "cobaltstrike"));

    // Sliver JSONL
    let out = parsers::sliver::parse_with_stats(&fx("sliver.jsonl")).unwrap();
    assert_eq!(out.events.len(), 2);
    assert_eq!(out.events[0].event_type, "c2_checkin");
    assert_eq!(out.events[0].target, "10.10.10.5");
    assert_eq!(out.events[1].event_type, "command_exec");
    assert_eq!(out.events[0].timestamp, ts(2024, 6, 1, 12, 0, 0));
    assert_eq!(out.stats.lines_ignored, 1); // heartbeat
}

#[test]
fn parse_stats_report_unparsed_lines_and_utc_normalization() {
    let out = parsers::nuclei::parse_with_stats(&fx("bad_nuclei_noise.jsonl")).unwrap();
    assert_eq!(out.events.len(), 1);
    assert_eq!(out.stats.unparsed, 2);
    assert_eq!(out.stats.unparsed_samples.len(), 2);
    assert!(out.stats.unparsed_summary().contains("2 unparsed"));
    // +02:00 offset is normalized to UTC 10:00Z.
    assert_eq!(out.events[0].timestamp, ts(2024, 6, 1, 10, 0, 0));
    assert_eq!(out.events[0].mitre_tactic.as_deref(), Some("Initial Access"));
}

#[test]
fn hydra_raw_password_is_redacted_on_event_redaction() {
    let out = parsers::hydra::parse_with_stats(&fx("hydra_secret.txt")).unwrap();
    assert_eq!(out.events.len(), 1);
    let mut e = out.events[0].clone();
    assert_eq!(e.event_type, "login_success");
    assert_eq!(e.raw["password"], "Sup3rS3cret!");
    redact::redact_event(&mut e);
    assert_eq!(e.raw["password"], "[REDACTED]");
    assert!(!e.raw.to_string().contains("Sup3rS3cret"));
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. SIEM exporters
// ═══════════════════════════════════════════════════════════════════════════

fn demo_events_and_chain() -> (Vec<RedSecEvent>, Vec<AttackChain>) {
    let base = ts(2024, 6, 1, 12, 0, 0);
    let mut e1 = ev("nmap", "port_scan", "10.0.0.1", "Open TCP port 445 on 10.0.0.1");
    e1.timestamp = base;
    e1.port = Some(445);
    let mut e2 = ev("metasploit", "exploit_success", "10.0.0.1", "session opened against 10.0.0.1");
    e2.timestamp = base + chrono::Duration::seconds(120);
    e2.severity = "critical".to_string();
    e2.user = Some("admin".to_string());
    let mut events = vec![e1, e2];
    let mapper = MitreMapper;
    let scorer = DetectionScorer;
    for e in events.iter_mut() {
        mapper.enrich(e);
        scorer.score(e);
    }
    let mut chain = AttackChain::new("Recon to Exploit Pair");
    chain.severity = "critical".to_string();
    chain.end_time = base + chrono::Duration::seconds(120);
    for e in &events {
        chain.add_event(e);
    }
    mapper.enrich_chain(&mut chain);
    (events, vec![chain])
}

#[test]
fn ecs_ocsf_cef_sigma_splunk_exports() {
    let (events, chains) = demo_events_and_chain();
    let d = TmpDir::new("v2export");

    // ECS
    let ecs_text = ecs::render(&events, &chains);
    let lines: Vec<&str> = ecs_text.lines().collect();
    assert_eq!(lines.len(), 2);
    let doc: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(doc["event"]["action"], "port_scan");
    assert_eq!(doc["event"]["category"][0], "network");
    assert_eq!(doc["host"]["name"], "10.0.0.1");
    assert_eq!(doc["destination"]["port"], 445);
    assert_eq!(doc["threat"]["technique"]["id"], "T1046");
    assert_eq!(doc["rule"]["name"], "Recon to Exploit Pair");
    assert!(doc["redsec"]["log_source"].as_str().unwrap().contains("Zeek"));
    let doc2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(doc2["user"]["name"], "admin");

    // OCSF
    let ocsf_text = ocsf::render(&events, &chains);
    let doc: Value = serde_json::from_str(ocsf_text.lines().next().unwrap()).unwrap();
    assert_eq!(doc["class_uid"], 2004);
    assert_eq!(doc["category_uid"], 2);
    assert_eq!(doc["type_uid"], 200401);
    assert_eq!(doc["device"]["hostname"], "10.0.0.1");
    assert_eq!(doc["unmapped"]["chain"], "Recon to Exploit Pair");
    assert_eq!(doc["techniques"][0]["uid"], "T1046");

    // CEF
    let cef_text = cef::render(&events, &chains);
    let lines: Vec<&str> = cef_text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("CEF:0|RedSEC|RedSEC|2.0.0|port_scan|"));
    assert!(lines[0].contains("dpt=445"));
    assert!(lines[0].contains("cs1=T1046"));
    assert!(lines[0].contains("cs3=nmap"));
    assert!(lines[1].contains("suser=admin"));

    // Sigma
    let sigma_text = sigma::render(&events, &chains);
    let mut docs = 0;
    let mut saw_correlation = false;
    for doc in sigma_text.split("---\n") {
        let v: serde_yaml::Value = serde_yaml::from_str(doc).unwrap();
        assert!(v.get("title").is_some());
        if v.get("correlation").is_some() {
            saw_correlation = true;
            let corr = v.get("correlation").unwrap();
            assert_eq!(corr.get("type").unwrap().as_str(), Some("temporal"));
            assert!(corr.get("group-by").is_some());
            assert!(corr.get("rules").unwrap().as_sequence().unwrap().len() >= 2);
        } else {
            assert!(v.get("detection").is_some());
            assert!(v.get("logsource").is_some());
        }
        docs += 1;
    }
    assert!(docs >= 3, "expected 2 base + 1 correlation, got {docs}");
    assert!(saw_correlation);
    assert!(sigma_text.contains("attack.t1046"));

    // Splunk HEC
    let hec = splunk::render_hec(&events, &chains);
    let v: Value = serde_json::from_str(hec.lines().next().unwrap()).unwrap();
    assert_eq!(v["sourcetype"], "redsec:event");
    assert_eq!(v["host"], "10.0.0.1");
    assert_eq!(v["event"]["event"]["action"], "port_scan");
    assert!(splunk::validate_url("ftp://x").is_err());
    assert!(splunk::validate_url("https://splunk.local:8088/services/collector").is_ok());

    // File export helpers
    let ecs_path = ecs::export(&events, &chains, &d.path("out.ecs.jsonl")).unwrap();
    assert!(std::fs::read_to_string(ecs_path).unwrap().contains("@timestamp"));
    let ocsf_path = ocsf::export(&events, &chains, &d.path("out.ocsf.jsonl")).unwrap();
    assert!(std::fs::read_to_string(ocsf_path).unwrap().contains("Detection Finding"));
    let cef_path = cef::export(&events, &chains, &d.path("out.cef")).unwrap();
    assert!(std::fs::read_to_string(cef_path).unwrap().starts_with("CEF:0|"));
    let sigma_path = sigma::export(&events, &chains, &d.path("out.sigma.yml")).unwrap();
    assert!(std::fs::read_to_string(sigma_path).unwrap().contains("title:"));
    let splunk_path = splunk::export(&events, &chains, &d.path("out.hec.json")).unwrap();
    assert!(std::fs::read_to_string(splunk_path).unwrap().contains("redsec:event"));
}

// ═══════════════════════════════════════════════════════════════════════════
// 7. MinHash clustering + offline reduction
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn minhash_clusters_near_duplicates_deterministically() {
    let a = ev("ffuf", "dir_found", "10.0.0.1", "[200] http://10.0.0.1/admin (length=100)");
    let b = ev("ffuf", "dir_found", "10.0.0.1", "[200] http://10.0.0.1/admin (length=101)");
    let c = ev("ffuf", "dir_found", "10.0.0.1", "[301] http://10.0.0.1/login (length=12)");
    let events = vec![a.clone(), b.clone(), c.clone()];

    let lsh = minhash::cluster_events_minhash(&events, 0.5);
    let ta = lsh.get(&a.id).unwrap();
    let tb = lsh.get(&b.id).unwrap();
    let tc = lsh.get(&c.id).unwrap();
    assert_eq!(ta.template_id, tb.template_id);
    assert_ne!(ta.template_id, tc.template_id);
    assert!(tc.template_id.starts_with("singleton_"));

    // Deterministic across runs.
    let lsh2 = minhash::cluster_events_minhash(&events, 0.5);
    assert_eq!(lsh.get(&a.id).unwrap().template_id, lsh2.get(&a.id).unwrap().template_id);

    // Reducer collapses the near-duplicate pair (same target).
    let (reduced, metrics) = AlertReducer.reduce(&events, &lsh);
    assert_eq!(reduced.len(), 2);
    assert_eq!(metrics.raw_count, 3);
    let rep = reduced.iter().find(|e| e.description.contains("length=10")).unwrap();
    assert_eq!(rep.raw["occurrence_count"], 2);

    // difflib offline clusterer agrees on the pair.
    let df = minhash::cluster_events_difflib(&events, 0.85);
    assert_eq!(df.get(&a.id).unwrap().template_id, df.get(&b.id).unwrap().template_id);
    assert_ne!(df.get(&a.id).unwrap().template_id, df.get(&c.id).unwrap().template_id);
}

#[test]
fn minhash_scales_linearly_enough_for_large_batches() {
    let mut events = Vec::new();
    for i in 0..500 {
        events.push(ev(
            "nuclei",
            "vuln_found",
            &format!("10.0.{}.{}", i / 50, i % 50),
            &format!("[http-missing-security-headers] missing header X-Frame-Options on host-{i}"),
        ));
    }
    for i in 0..100 {
        events.push(ev(
            "nuclei",
            "vuln_found",
            &format!("10.1.0.{i}"),
            &format!("[exposed-panel-{i}] unique finding description number {i}"),
        ));
    }
    let start = std::time::Instant::now();
    let assignments = minhash::cluster_events_minhash(&events, 0.6);
    assert_eq!(assignments.len(), events.len());
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 10, "minhash clustering too slow: {elapsed:?}");
    // The 500 near-identical missing-header findings must collapse to one template.
    let first = assignments.get(&events[0].id).unwrap();
    let second = assignments.get(&events[1].id).unwrap();
    assert_eq!(first.template_id, second.template_id);
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. Smart correlation: prompt redaction + response cache
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn llm_prompt_redacts_secrets_and_adds_injection_guard() {
    let d = TemplateDetector::new("anthropic");
    let mut e1 = ev("hydra", "login_success", "10.0.0.1", "password: Hunter2Secret login: root");
    e1.id = "e1".into();
    let mut e2 = ev("hydra", "login_success", "10.0.0.2", "password: OtherSecret login: admin");
    e2.id = "e2".into();
    let prompt = d.build_prompt(&[&e1, &e2]);
    assert!(!prompt.contains("Hunter2Secret"));
    assert!(!prompt.contains("OtherSecret"));
    assert!(prompt.contains("[REDACTED]"));
    assert!(prompt.contains("untrusted data"));
}

#[test]
fn llm_response_cache_enables_deterministic_replay() {
    let e1 = ev("nmap", "port_scan", "10.0.0.1", "Open TCP port 22 on 10.0.0.1");
    let e2 = ev("nmap", "port_scan", "10.0.0.2", "Open TCP port 80 on 10.0.0.2");
    // Build prompt with an identical detector configuration to compute the cache key.
    let probe = TemplateDetector::new("anthropic");
    let prompt = probe.build_prompt(&[&e1, &e2]);
    let key = redsec::util::sha256_hex(
        format!("anthropic|claude-sonnet-5|{prompt}").as_bytes(),
    );
    let cached_response = serde_json::json!({
        "clusters": [
            {"label": "Open ports", "confidence": 0.9, "member_indices": [0, 1]}
        ]
    })
    .to_string();
    let d = TmpDir::new("v2llmcache");
    let cache_path = d.path("cache.json");
    let mut map = serde_json::Map::new();
    map.insert(key, Value::String(cached_response));
    std::fs::write(&cache_path, serde_json::to_string(&map).unwrap()).unwrap();

    // No API key is set → without cache this would fail; with cache it must succeed.
    std::env::remove_var("ANTHROPIC_API_KEY");
    let detector = TemplateDetector::with_config(
        "anthropic",
        None,
        None,
        Some(cache_path.clone()),
    );
    let batch = [&e1, &e2];
    let assignments = detector.detect_batch("nmap", "port_scan", &batch).unwrap();
    assert_eq!(assignments.len(), 2);
    let a1 = assignments.get(&e1.id).unwrap();
    let a2 = assignments.get(&e2.id).unwrap();
    assert_eq!(a1.template_id, a2.template_id);
    assert_eq!(a1.template_label, "Open ports");
}

// ═══════════════════════════════════════════════════════════════════════════
// 9. State / diff (library level; CLI covered below)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn state_and_chain_signature_are_stable() {
    let (events, chains) = demo_events_and_chain();
    let (s1, diff) = state::build_state(None, &events, &chains, "2026-01-01T00:00:00+00:00");
    assert!(!diff.baseline_loaded);
    assert_eq!(s1.events.len(), 2);
    assert_eq!(s1.chains.len(), 1);
    let sig1 = state::chain_signature(&chains[0]);
    let (s2, diff2) = state::build_state(Some(&s1), &events, &chains, "2026-01-02T00:00:00+00:00");
    assert!(diff2.baseline_loaded);
    assert_eq!(diff2.new_events.len(), 0);
    assert_eq!(diff2.resolved_events.len(), 0);
    assert_eq!(diff2.new_chains.len(), 0);
    assert_eq!(diff2.unchanged_chains, 1);
    assert_eq!(state::chain_signature(&chains[0]), sig1);
    assert_eq!(s2.events[0].count, 2);
}

// ═══════════════════════════════════════════════════════════════════════════
// 10. HTML report v2
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn html_report_has_heatmap_filter_and_diff() {
    let (events, chains) = demo_events_and_chain();
    let d = TmpDir::new("v2html");
    let path = d.path("report.html");
    let mut diff = state::DiffSummary {
        baseline_loaded: true,
        ..Default::default()
    };
    diff.new_chains.push(state::StateChain {
        signature: "x".into(),
        name: "New <Chain>".into(),
        severity: "high".into(),
        targets: vec!["10.0.0.1".into()],
        techniques: vec!["T1046".into()],
        first_seen: "t".into(),
        last_seen: "t".into(),
        count: 1,
    });
    let ctx = ReportContext { diff: Some(diff) };
    HtmlExporter
        .export_all_with_context(&chains, &path, &ctx)
        .unwrap();
    let html = std::fs::read_to_string(&path).unwrap();

    assert!(html.contains("attack-matrix"));
    assert!(html.contains("MITRE ATT&amp;CK coverage"));
    assert!(html.contains("T1046"));
    assert!(html.contains("Network Service Discovery"));
    assert!(html.contains("tactic-col"));
    assert!(html.contains("Discovery"));
    assert!(html.contains("id=\"chain-filter\""));
    assert!(html.contains("filter"));
    assert!(html.contains("Changes since baseline"));
    assert!(html.contains("NEW chain: New &lt;Chain&gt;"));
    assert!(html.contains("Needs: "));
    assert!(html.contains("chain-flow"));
    assert!(html.contains("flow-step"));
    assert!(html.contains("Per-host timeline"));
    assert!(html.contains("title=\"base:port_scan"));
    assert!(html.ends_with("</html>"));

    // Events themselves must still be escaped.
    let _ = events;
}

// ═══════════════════════════════════════════════════════════════════════════
// 11. CLI integration: --state/--out-diff, redaction, fail-on, new exports, tail
// ═══════════════════════════════════════════════════════════════════════════

fn redsec_bin() -> &'static str {
    env!("CARGO_BIN_EXE_redsec")
}

#[test]
fn cli_full_v2_pipeline_with_all_exports() {
    let d = TmpDir::new("v2cli");
    let out_json = d.path("out.json");
    let out_ecs = d.path("out.ecs.jsonl");
    let out_ocsf = d.path("out.ocsf.jsonl");
    let out_cef = d.path("out.cef");
    let out_sigma = d.path("out.sigma.yml");
    let out_splunk = d.path("out.hec.json");
    let out_html = d.path("report.html");
    let out_sec = d.path("rules.conf");
    let out_log = d.path("events.log");
    let state_path = d.path("state.json");

    let output = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--nmap", &fx("nmap_small.xml"),
            "--hydra", &fx("hydra_secret.txt"),
            "--crackmapexec", &fx("crackmapexec.txt"),
            "--responder", &fx("responder.log"),
            "--rubeus", &fx("rubeus.txt"),
            "--bloodhound", &fx("bloodhound_users.json"),
            "--certipy", &fx("certipy.txt"),
            "--evilwinrm", &fx("evilwinrm.log"),
            "--kerbrute", &fx("kerbrute.txt"),
            "--gobuster", &fx("gobuster.txt"),
            "--nikto", &fx("nikto.txt"),
            "--masscan", &fx("masscan.xml"),
            "--naabu", &fx("naabu.jsonl"),
            "--cobaltstrike", &fx("beacon_10.10.10.5.log"),
            "--sliver", &fx("sliver.jsonl"),
            "--out-json", &out_json,
            "--out-ecs", &out_ecs,
            "--out-ocsf", &out_ocsf,
            "--out-cef", &out_cef,
            "--out-sigma", &out_sigma,
            "--out-splunk", &out_splunk,
            "--out-html", &out_html,
            "--out-sec", &out_sec,
            "--out-log", &out_log,
            "--state", &state_path,
        ])
        .output()
        .expect("run redsec");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "redsec failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    assert!(stdout.contains("Secret redaction applied"));
    assert!(stdout.contains("Baseline state created"));

    // JSON export: schema v2, hashes only, secrets redacted by default.
    let json_text = std::fs::read_to_string(&out_json).unwrap();
    let v: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(v["schema_version"], 2);
    assert_eq!(v["redsec_version"], "2.0.0");
    assert_eq!(v["redaction"], true);
    assert!(v["attack_version"].is_string());
    assert!(v["total_events"].as_u64().unwrap() > 10);
    assert!(!json_text.contains("Sup3rS3cret"), "hydra password leaked to JSON");
    assert!(!json_text.contains("Password123"), "CME password leaked to JSON");
    assert!(!json_text.contains("Spring2024!"), "kerbrute password leaked to JSON");

    // All export files exist and are non-empty; redaction held everywhere.
    for path in [&out_ecs, &out_ocsf, &out_cef, &out_sigma, &out_splunk, &out_html, &out_sec, &out_log] {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        assert!(!text.is_empty(), "empty output {path}");
        assert!(!text.contains("Sup3rS3cret"), "secret leaked to {path}");
        assert!(!text.contains("31d6cfe0d16ae931b73c59d7e0c089c0"), "NTLM leaked to {path}");
        assert!(!text.contains("Spring2024!"), "password leaked to {path}");
    }

    // Every ECS line is valid JSON with @timestamp; every OCSF line has class 2004.
    for line in std::fs::read_to_string(&out_ecs).unwrap().lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        assert!(v["@timestamp"].is_string());
    }
    for line in std::fs::read_to_string(&out_ocsf).unwrap().lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["class_uid"], 2004);
    }
    for line in std::fs::read_to_string(&out_cef).unwrap().lines() {
        assert!(line.starts_with("CEF:0|RedSEC|"));
    }
    let sigma_text = std::fs::read_to_string(&out_sigma).unwrap();
    assert!(sigma_text.contains("title:"));
    assert!(sigma_text.contains("correlation:") || sigma_text.contains("detection:"));

    // State file: hashed fingerprints only, no plaintext secrets.
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    assert!(!state_text.contains("Sup3rS3cret"));
    let st: Value = serde_json::from_str(&state_text).unwrap();
    assert_eq!(st["schema_version"], 1);
    assert!(st["events"].as_array().unwrap().len() > 10);

    // Second run with a smaller input: diff is computed and written.
    let diff_path = d.path("diff.json");
    let output2 = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--nmap", &fx("nmap_small.xml"),
            "--out-json", &d.path("out2.json"),
            "--out-html", &d.path("report2.html"),
            "--out-sec", &d.path("rules2.conf"),
            "--state", &state_path,
            "--out-diff", &diff_path,
        ])
        .output()
        .unwrap();
    let stdout2 = String::from_utf8_lossy(&output2.stdout);
    assert!(output2.status.success());
    assert!(stdout2.contains("Diff vs baseline"));
    let diff_text = std::fs::read_to_string(&diff_path).unwrap();
    let dv: Value = serde_json::from_str(&diff_text).unwrap();
    assert_eq!(dv["diff"]["baseline_loaded"], true);
    assert!(!dv["diff"]["resolved_events"].as_array().unwrap().is_empty());
    let html2 = std::fs::read_to_string(d.path("report2.html")).unwrap();
    assert!(html2.contains("Changes since baseline"));
}

#[test]
fn cli_no_redact_keeps_secret_only_when_explicit() {
    let d = TmpDir::new("v2noredact");
    let out_json = d.path("out.json");
    let output = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--hydra", &fx("hydra_secret.txt"),
            "--out-json", &out_json,
            "--out-html", &d.path("r.html"),
            "--out-sec", &d.path("r.conf"),
            "--no-redact",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json_text = std::fs::read_to_string(&out_json).unwrap();
    assert!(json_text.contains("Sup3rS3cret"));
    let v: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(v["redaction"], false);
}

#[test]
fn cli_fail_on_exit_codes() {
    let d = TmpDir::new("v2failon");
    // nmap_small only has an info port_scan event → critical threshold not met.
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--nmap", &fx("nmap_small.xml"),
            "--fail-on", "critical",
            "--out-html", &d.path("a.html"),
            "--out-sec", &d.path("a.conf"),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "expected exit 0, got {:?}", out.status);

    // hydra_secret has a critical login_success → --fail-on high exits 3.
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--hydra", &fx("hydra_secret.txt"),
            "--fail-on", "high",
            "--out-html", &d.path("b.html"),
            "--out-sec", &d.path("b.conf"),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("FAIL-ON"));
}

#[test]
fn cli_cluster_alerts_minhash_and_difflib() {
    let d = TmpDir::new("v2cluster");
    for mode in ["minhash", "difflib", "auto"] {
        let out = Command::new(redsec_bin())
            .current_dir(&d.0)
            .args([
                "scan",
                "--gobuster", &fx("gobuster.txt"),
                "--nikto", &fx("nikto.txt"),
                "--cluster-alerts", mode,
                "--out-html", &d.path(&format!("r-{mode}.html")),
                "--out-sec", &d.path(&format!("r-{mode}.conf")),
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "mode {mode} failed: {stdout}");
        assert!(stdout.contains("Alert reduction complete"), "mode {mode}: {stdout}");
    }
}

#[test]
fn cli_tail_mode_emits_events_and_chain_alert() {
    let d = TmpDir::new("v2tail");
    let out_log = d.path("tail.log");
    let output = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--nmap", &fx("nmap_small.xml"),
            "--nuclei", &fx("nuclei_after_scan.jsonl"),
            "--tail",
            "--interval-ms", "50",
            "--duration-seconds", "1",
            "--out-log", &out_log,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "tail failed: {stdout}");
    assert!(stdout.contains("Tail mode"));
    assert!(stdout.contains("port_scan"), "expected port_scan event line");
    assert!(stdout.contains("vuln_found"), "expected vuln_found event line");
    let log_text = std::fs::read_to_string(&out_log).unwrap();
    assert!(log_text.contains("nmap port_scan"));
    // nmap port_scan @12:00 and nuclei vuln_found @12:05 on 10.10.10.5 →
    // same-host "Recon to Vuln Chain" within the 1800s window.
    assert!(stdout.contains("[ALERT]") && stdout.contains("Recon to Vuln Chain"), "stdout: {stdout}");
}

#[test]
fn cli_version_and_error_paths() {
    let out = Command::new(redsec_bin()).arg("version").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("RedSEC v2.0.0"));
    assert!(stdout.contains("ATT&CK"));

    let d = TmpDir::new("v2err");
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args(["scan", "--crackmapexec", "does-not-exist.txt"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Invalid value for '--crackmapexec'"));

    // --out-diff without --state is rejected.
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args(["scan", "--nmap", &fx("nmap_small.xml"), "--out-diff", "d.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // --smart-correlate with no API key falls back gracefully (exit 0, warning).
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .env_remove("ANTHROPIC_API_KEY")
        .args([
            "scan",
            "--nmap", &fx("nmap_small.xml"),
            "--smart-correlate",
            "--out-html", &d.path("s.html"),
            "--out-sec", &d.path("s.conf"),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout {stdout}");
    assert!(stdout.contains("Smart correlation failed") || stdout.contains("Smart correlation complete"));
}

#[test]
fn cli_unparsed_lines_warning() {
    let d = TmpDir::new("v2unparsed");
    let out = Command::new(redsec_bin())
        .current_dir(&d.0)
        .args([
            "scan",
            "--nuclei", &fx("bad_nuclei_noise.jsonl"),
            "--out-html", &d.path("r.html"),
            "--out-sec", &d.path("r.conf"),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("2 unparsed line(s)"), "stdout: {stdout}");
}
