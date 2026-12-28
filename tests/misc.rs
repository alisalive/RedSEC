//! MITRE mapper, detection scoring, difflib, and HTML exporter tests.

mod common;

use common::{make_chain, make_exp_event, ts, TmpDir};
use redsec::exporters::html::{duration_str, esc, overall_severity, HtmlExporter};
use redsec::mitre::mapper::MitreMapper;
use redsec::models::chain::AttackChain;
use redsec::models::event::RedSecEvent;
use redsec::scoring::detection::{risk_level, DetectionScorer};
use redsec::smart_correlation::difflib::sequence_matcher_ratio;

// ── MITRE mapper ─────────────────────────────────────────────────────────────

#[test]
fn mitre_infers_techniques() {
    let mapper = MitreMapper;
    let cases = [
        ("port_scan", "T1046", "Discovery"),
        ("subdomain_found", "T1595", "Reconnaissance"),
        ("dir_found", "T1083", "Discovery"),
        ("vuln_found", "T1190", "Initial Access"),
        ("sqli_found", "T1190", "Initial Access"),
        ("login_failed", "T1110", "Credential Access"),
        // ATT&CK v20.2 (renamed Defense Evasion -> Stealth): T1078's first
        // tactic is Stealth; the full multi-tactic set is in mitre_tactics.
        ("login_success", "T1078", "Stealth"),
        ("exploit_success", "T1190", "Initial Access"),
        ("lateral_movement", "T1021", "Lateral Movement"),
        ("credential_dumped", "T1003", "Credential Access"),
    ];
    for (et, tid, tactic) in cases {
        let mut e = RedSecEvent::new("nmap", et, "info", "10.0.0.1", "d");
        mapper.enrich(&mut e);
        assert_eq!(e.mitre_technique.as_deref(), Some(tid), "type {et}");
        assert_eq!(e.mitre_tactic.as_deref(), Some(tactic), "type {et}");
    }
    assert!(mapper.get_technique("T1046").is_some());
    assert!(mapper.get_technique("T9999").is_none());
}

#[test]
fn mitre_existing_technique_kept_and_synced() {
    let mapper = MitreMapper;
    let mut e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
    e.mitre_technique = Some("T1190".to_string());
    e.mitre_tactic = Some("Wrong".to_string());
    mapper.enrich(&mut e);
    assert_eq!(e.mitre_technique.as_deref(), Some("T1190"));
    assert_eq!(e.mitre_tactic.as_deref(), Some("Initial Access"));

    // unknown technique left untouched
    let mut e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
    e.mitre_technique = Some("T9999".to_string());
    e.mitre_tactic = Some("Custom".to_string());
    mapper.enrich(&mut e);
    assert_eq!(e.mitre_technique.as_deref(), Some("T9999"));
    assert_eq!(e.mitre_tactic.as_deref(), Some("Custom"));
}

#[test]
fn mitre_enrich_chain_dedups() {
    let mapper = MitreMapper;
    let mut e1 = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
    let mut e2 = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.2", "d");
    e1.mitre_technique = None;
    e2.mitre_technique = Some("T1046".to_string());
    let mut chain = AttackChain::new("c");
    chain.add_event(&e1);
    chain.add_event(&e2);
    mapper.enrich_chain(&mut chain);
    assert_eq!(chain.mitre_techniques, vec!["T1046".to_string()]);
}

// ── Detection scoring ────────────────────────────────────────────────────────

#[test]
fn scoring_base_and_modifiers() {
    let scorer = DetectionScorer;

    let mut e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
    e.port = Some(22);
    let s = scorer.score(&mut e);
    assert_eq!(s, 1.0); // 0.85 + 0.10 + 0.10 = 1.05 -> 1.0
    assert_eq!(e.detection_risk, Some(1.0));

    let mut e = RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "d");
    let s = scorer.score(&mut e);
    assert_eq!(s, 0.95);
    assert_eq!(e.detection_risk, Some(0.95));

    let mut e = RedSecEvent::new("subfinder", "subdomain_found", "info", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 0.0);

    let mut e = RedSecEvent::new("nuclei", "vuln_found", "high", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 0.45);

    let mut e = RedSecEvent::new("hydra", "login_success", "critical", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 0.5);

    let mut e = RedSecEvent::new("impacket", "credential_dumped", "critical", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 0.98);

    let mut e = RedSecEvent::new("metasploit", "exploit_success", "critical", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 1.0);

    let mut e = RedSecEvent::new("nmap", "lateral_movement", "critical", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 1.0);

    let mut e = RedSecEvent::new("nuclei", "dir_found", "low", "10.0.0.1", "d");
    e.port = Some(3389);
    assert_eq!(scorer.score(&mut e), 0.65); // 0.60 - 0.05 + 0.10

    let mut e = RedSecEvent::new("unknown", "unknown_type", "info", "10.0.0.1", "d");
    assert_eq!(scorer.score(&mut e), 0.5);
}

#[test]
fn scoring_risk_levels() {
    assert_eq!(risk_level(0.0), "LOW");
    assert_eq!(risk_level(0.29), "LOW");
    assert_eq!(risk_level(0.30), "MEDIUM");
    assert_eq!(risk_level(0.59), "MEDIUM");
    assert_eq!(risk_level(0.60), "HIGH");
    assert_eq!(risk_level(0.84), "HIGH");
    assert_eq!(risk_level(0.85), "CRITICAL");
    assert_eq!(risk_level(1.0), "CRITICAL");
}

#[test]
fn scoring_chain_stats() {
    let scorer = DetectionScorer;
    let mut c = AttackChain::new("c");
    c.add_event(&RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "scan"));
    c.add_event(&RedSecEvent::new("nuclei", "vuln_found", "high", "10.0.0.1", "vuln"));
    let stats = scorer.score_chain(&mut c);
    assert_eq!(stats["average_risk"], 0.7); // (0.95 + 0.45) / 2
    assert_eq!(stats["max_risk"], 0.95);
    assert_eq!(stats["min_risk"], 0.45);
    assert_eq!(stats["highest_risk_event"], "scan");
    assert_eq!(stats["risk_level"], "HIGH");

    let empty = AttackChain::new("empty");
    let stats = scorer.score_chain(&mut AttackChain::new("x"));
    assert_eq!(stats["average_risk"], 0.0);
    assert_eq!(stats["risk_level"], "LOW");
    let _ = empty;
}

#[test]
fn enrich_events_scores_all() {
    let scorer = DetectionScorer;
    let mut events = vec![
        RedSecEvent::new("nmap", "port_scan", "info", "10.0.0.1", "a"),
        RedSecEvent::new("nuclei", "vuln_found", "high", "10.0.0.2", "b"),
    ];
    scorer.enrich_events(&mut events);
    assert_eq!(events[0].detection_risk, Some(0.95));
    assert_eq!(events[1].detection_risk, Some(0.45));
}

// ── difflib ──────────────────────────────────────────────────────────────────

#[test]
fn difflib_matches_python_ratios() {
    let cases: [(&str, &str, f64); 8] = [
        ("Weak SSL/TLS Cipher Suite", "Weak SSL/TLS Cipher Suite Enabled", 0.8620689655172413),
        ("Missing X-Frame-Options Security Header", "Exposed AWS S3 Bucket Listing", 0.14705882352941177),
        ("hello world", "hello there", 0.6363636363636364),
        ("abcdef", "abqdef", 0.8333333333333334),
        ("", "", 1.0),
        ("abc", "", 0.0),
        ("Default Nginx Welcome Page Exposed", "Missing X-Frame-Options Security Header", 0.2191780821917808),
        ("Reflected XSS detected on web endpoint", "Reflected XSS detected on web endpoint", 1.0),
    ];
    for (a, b, expected) in cases {
        let got = sequence_matcher_ratio(a, b);
        assert!(
            (got - expected).abs() < 1e-12,
            "ratio({a:?}, {b:?}) = {got}, expected {expected}"
        );
    }
}

// ── HTML exporter ────────────────────────────────────────────────────────────

#[test]
fn html_escape_helper() {
    assert_eq!(esc("a<b>&\"'"), "a&lt;b&gt;&amp;&#34;&#39;");
}

#[test]
fn html_duration_and_overall_severity() {
    let mut c = AttackChain::new("c");
    c.start_time = ts(2024, 1, 1, 12, 0, 0);
    c.end_time = ts(2024, 1, 1, 12, 0, 45);
    assert_eq!(duration_str(&c), "45s");
    c.end_time = ts(2024, 1, 1, 12, 3, 20);
    assert_eq!(duration_str(&c), "3m 20s");
    c.end_time = ts(2024, 1, 1, 13, 3, 5);
    assert_eq!(duration_str(&c), "1h 3m 5s");

    let mut c1 = AttackChain::new("a");
    c1.severity = "low".to_string();
    let mut c2 = AttackChain::new("b");
    c2.severity = "high".to_string();
    let mut c3 = AttackChain::new("c");
    c3.severity = "medium".to_string();
    assert_eq!(overall_severity(&[c1, c2, c3]), "high");
    assert_eq!(overall_severity(&[]), "info");
}

#[test]
fn html_export_chain_and_all() {
    let d = TmpDir::new("html");
    let mut e = make_exp_event("nmap", "port_scan", "10.0.0.1", "info");
    e.port = Some(22);
    e.description = "Open TCP port 22 on 10.0.0.1".to_string();
    e.detection_risk = Some(0.95);
    let mut e2 = RedSecEvent::new("nuclei", "vuln_found", "high", "10.0.0.1", "XSS <script>alert(1)</script>");
    e2.timestamp = ts(2024, 1, 1, 12, 3, 20);
    e2.mitre_technique = Some("T1190".to_string());

    let mut chain = make_chain(vec![e], "Test \"Chain\" <x>", "high");
    chain.start_time = ts(2024, 1, 1, 12, 0, 0);
    chain.end_time = ts(2024, 1, 1, 12, 3, 20);

    let path = d.path("rep.html");
    HtmlExporter.export_all(&[chain], &path).unwrap();
    let html = std::fs::read_to_string(&path).unwrap();

    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<title>RedSEC Report</title>"));
    assert!(html.contains("Test &#34;Chain&#34; &lt;x&gt;"));
    assert!(!html.contains("2</div><div class=\"card-label\">Total Events</div>"));
    assert!(html.contains("width:95%;"));
    assert!(html.contains("background:#ff4444"));
    assert!(html.contains("<span class=\"risk-val\">0.95</span>"));
    assert!(html.contains("T1046"));
    assert!(html.contains("MITRE ATT&CK"));
    assert!(html.contains("<td class=\"port\">22</td>"));
    assert!(html.contains("redsec export --format sec --chain \"Test &#34;Chain&#34; &lt;x&gt;\" --output report.conf"));
    assert!(html.ends_with("</html>"));
    assert!(!html.ends_with("</html>\n"));

    // chain without detection risk / port / mitre list
    let path2 = d.path("rep2.html");
    let e2b = RedSecEvent::new("nuclei", "vuln_found", "info", "10.0.0.1", "XSS <script>alert(1)</script>");
    let mut c2 = AttackChain::new("Second");
    c2.severity = "medium".to_string();
    c2.add_event(&e2b);
    let _ = e2; // silence unused variable warning
    HtmlExporter.export_chain(&c2, &path2).unwrap();
    let html2 = std::fs::read_to_string(&path2).unwrap();
    assert!(html2.contains("XSS &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html2.contains("<td class=\"port\">&amp;mdash;</td>"));
    assert!(html2.contains("<span style=\"color:var(--text-dim)\">—</span>"));
    assert!(html2.contains("color:#111"));
    assert!(!html2.contains("class=\"mitre-list\""));
}
