//! SEC exporter tests (ported from tests/test_sec_exporter.py).

mod common;

use common::{make_chain, make_exp_event, TmpDir};
use redsec::exporters::sec::{safe_label, SecExporter};
use redsec::models::event::RedSecEvent;

fn write_conf(events: &[RedSecEvent]) -> String {
    let d = TmpDir::new("sec");
    let path = d.path("out.conf");
    SecExporter.export_events(events, &path).unwrap();
    std::fs::read_to_string(&path).unwrap()
}

#[test]
fn single_rule_per_event() {
    let events = vec![
        make_exp_event("nmap", "port_scan", "10.0.0.1", "low"),
        make_exp_event("nuclei", "vuln_found", "10.0.0.1", "high"),
    ];
    let content = write_conf(&events);
    assert_eq!(content.matches("type=Single\n").count(), 2);
    assert!(content.contains("ptype=RegExp"));
    assert!(!content.contains("172\\.16\\.0\\.5"));
}

#[test]
fn single_rule_pattern_contents() {
    let content = write_conf(&[make_exp_event("nmap", "port_scan", "172.16.0.5", "low")]);
    assert!(content.contains("172\\.16\\.0\\.5"));
    assert!(content.contains("action=write -"));
    assert!(content.contains("%s"));
    assert!(!content.contains("%0"));
    assert!(content.contains("EVENT: port_scan"));
    assert!(content.contains("TARGET: 172.16.0.5"));
    assert!(content.contains("MITRE: T1046"));
}

#[test]
fn port_suffix_in_pattern() {
    let mut event = RedSecEvent::new("nmap", "port_scan", "low", "10.0.0.1", "Open port 22/tcp on 10.0.0.1");
    event.mitre_technique = Some("T1046".to_string());
    event.port = Some(22);
    event.protocol = Some("tcp".to_string());
    let content = write_conf(&[event]);
    assert!(content.contains(".*port 22"));
}

#[test]
fn no_port_suffix_without_port() {
    let content = write_conf(&[make_exp_event("nmap", "port_scan", "10.0.0.2", "low")]);
    assert!(!content.contains(".*port"));
}

#[test]
fn pattern_uses_url_from_description() {
    let mut event = RedSecEvent::new(
        "ffuf",
        "dir_found",
        "low",
        "scanme.nmap.org",
        "[403] http://scanme.nmap.org/.svn trailing",
    );
    event.mitre_technique = Some("T1083".to_string());
    let content = write_conf(&[event]);
    assert!(content.contains(r".*http://scanme\.nmap\.org/\.svn"));
    assert!(!content.split("pattern=").nth(1).unwrap().lines().next().unwrap().contains("trailing"));
}

#[test]
fn pattern_falls_back_to_last_word() {
    let mut event = RedSecEvent::new(
        "nuclei",
        "vuln_found",
        "high",
        "10.0.0.1",
        "Reflected XSS via search param",
    );
    event.mitre_technique = Some("T1190".to_string());
    let content = write_conf(&[event]);
    assert!(content.contains(".*param"));
}

#[test]
fn distinct_ports_give_distinct_patterns() {
    let mut e1 = RedSecEvent::new("nmap", "port_scan", "low", "10.0.0.1", "Open port 22/tcp");
    e1.mitre_technique = Some("T1046".to_string());
    e1.port = Some(22);
    let mut e2 = RedSecEvent::new("nmap", "port_scan", "low", "10.0.0.1", "Open port 80/tcp");
    e2.mitre_technique = Some("T1046".to_string());
    e2.port = Some(80);
    let content = write_conf(&[e1, e2]);
    assert!(content.contains(".*port 22"));
    assert!(content.contains(".*port 80"));
}

#[test]
fn empty_events_writes_header_only() {
    let content = write_conf(&[]);
    assert!(!content.contains("type=Single"));
    assert!(content.contains("RedSEC"));
}

#[test]
fn export_chain_completion_rule() {
    let events = vec![
        make_exp_event("nmap", "port_scan", "10.0.0.1", "low"),
        make_exp_event("metasploit", "exploit_success", "10.0.0.1", "critical"),
    ];
    let chain = make_chain(events, "Test Chain", "high");
    let d = TmpDir::new("secchain");
    let path = d.path("chain.conf");
    SecExporter.export_chain(&chain, &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("type=SingleWithThreshold"));
    assert!(content.contains("thresh=2"));
    assert!(content.contains("pattern=CHAIN: Test Chain"));
    assert!(content.contains("REDSEC CHAIN COMPLETE: Test Chain"));
    // add_event promotes chain severity to the highest member event (critical)
    assert!(content.contains("severity=critical"));
    assert!(content.contains("window=86400"));
    let single_pos = content.find("type=Single\n").unwrap();
    let threshold_pos = content.find("type=SingleWithThreshold").unwrap();
    assert!(single_pos < threshold_pos);
    assert!(!content.contains("\nsub="));
    assert!(content.contains("# Events  : 2"));
}

#[test]
fn export_chain_single_event_thresh_one() {
    let chain = make_chain(
        vec![make_exp_event("nmap", "port_scan", "10.0.0.1", "low")],
        "Recon Chain",
        "critical",
    );
    let d = TmpDir::new("secchain2");
    let path = d.path("chain.conf");
    SecExporter.export_chain(&chain, &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("thresh=1"));
    assert!(content.contains("severity=critical"));
}

#[test]
fn safe_label_works() {
    assert_eq!(safe_label("Full Attack Chain"), "FULL_ATTACK_CHAIN");
    assert_eq!(safe_label("  a-b  c "), "A_B_C");
}

#[test]
fn export_all_writes_chain_sections() {
    let c1 = make_chain(
        vec![make_exp_event("nmap", "port_scan", "10.0.0.1", "low")],
        "Chain One",
        "high",
    );
    let c2 = make_chain(
        vec![make_exp_event("nuclei", "vuln_found", "10.0.0.2", "high")],
        "Chain Two",
        "critical",
    );
    let d = TmpDir::new("secall");
    let path = d.path("all.conf");
    SecExporter.export_all(&[c1, c2], &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("# Total chains: 2"));
    assert!(content.contains("# CHAIN 1/2: Chain One"));
    assert!(content.contains("# CHAIN 2/2: Chain Two"));
}

#[test]
fn pair_with_window_export() {
    let mut chain = make_chain(
        vec![
            make_exp_event("nmap", "port_scan", "10.0.0.1", "low"),
            make_exp_event("metasploit", "exploit_success", "10.0.0.1", "critical"),
        ],
        "Pair Chain",
        "critical",
    );
    chain.pair_type = Some("pair_with_window".to_string());
    chain.pair_on_match = Some("MATCHED".to_string());
    chain.pair_on_timeout = Some("TIMED OUT".to_string());
    chain.pair_window_seconds = Some(300);
    chain.pair_second_type = Some("exploit_success".to_string());

    let d = TmpDir::new("secpair");
    let path = d.path("pair.conf");
    SecExporter.export_chain(&chain, &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("type=PairWithWindow"));
    assert!(content.contains("pattern2="));
    assert!(content.contains("window=300"));
    assert!(content.contains("action=write - MATCHED"));
    assert!(content.contains("action2=write - TIMED OUT"));
    assert!(content.contains("desc2=redsec_PAIR_EXPLOIT_SUCCESS_second_desc"));

    // timeout variant: single event, pattern2 derived from pair_second_type
    let mut timeout_chain = make_chain(
        vec![make_exp_event("nmap", "port_scan", "10.0.0.1", "low")],
        "Pair Chain",
        "high",
    );
    timeout_chain.pair_type = Some("pair_with_window".to_string());
    timeout_chain.pair_on_match = Some("MATCHED".to_string());
    timeout_chain.pair_on_timeout = Some("TIMED OUT".to_string());
    timeout_chain.pair_window_seconds = Some(300);
    timeout_chain.pair_second_type = Some("exploit_success".to_string());
    let path2 = d.path("pair2.conf");
    SecExporter.export_chain(&timeout_chain, &path2).unwrap();
    let content2 = std::fs::read_to_string(&path2).unwrap();
    assert!(content2.contains(r"pattern2=\S+ \S+ exploit_success"));
}

#[test]
fn context_export() {
    let mut chain = make_chain(
        vec![
            make_exp_event("nmap", "port_scan", "10.0.0.1", "low"),
            make_exp_event("nuclei", "vuln_found", "10.0.0.1", "high"),
        ],
        "Context Chain",
        "high",
    );
    chain.pair_type = Some("context".to_string());
    chain.pair_on_match = Some("SAME".to_string());
    chain.pair_on_timeout = Some("DIFF".to_string());
    chain.pair_window_seconds = Some(300);
    chain.pair_second_type = Some("vuln_found".to_string());
    let d = TmpDir::new("secctx");
    let path = d.path("ctx.conf");
    SecExporter.export_chain(&chain, &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("type=PairWithWindow"));
    assert!(!content.contains("desc=redsec_CTX_PORT_SCAN_first_desc"));
    assert!(content.contains("redsec_CTX_PORT_SCAN_trigger_desc"));
    assert!(content.contains("action=write - SAME"));
    assert!(content.contains("action2=write - DIFF"));
}

#[test]
fn synthetic_chain_export() {
    let mut chain = make_chain(
        vec![make_exp_event("nmap", "port_scan", "10.0.0.1", "low")],
        "Mass Scan Detected",
        "high",
    );
    chain.is_synthetic = true;
    let d = TmpDir::new("secsynth");
    let path = d.path("synth.conf");
    SecExporter.export_chain(&chain, &path).unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("# SYNTHETIC EVENT CHAIN"));
    assert!(content.contains("type=SingleWithThreshold"));
}
