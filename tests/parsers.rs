//! Parser tests (ported from tests/test_parsers.py) plus per-parser checks.

mod common;

use common::TmpDir;
use redsec::parsers;

const MINIMAL_NMAP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1700000000" version="7.94" xmloutputversion="1.05">
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache" version="2.4"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>
"#;

const MINIMAL_NUCLEI_JSONL: &str = r#"{"template-id": "test-xss", "info": {"name": "Reflected XSS", "severity": "high", "tags": ["xss", "web"], "classification": {"cve-id": null, "cwe-id": ["cwe-79"]}}, "type": "http", "host": "192.168.1.1", "matched-at": "http://192.168.1.1/search?q=test", "timestamp": "2024-01-15T10:00:00Z", "matcher-status": true}"#;

#[test]
fn nmap_parse_open_port_returns_event() {
    let d = TmpDir::new("nmap");
    let f = d.path("scan.xml");
    std::fs::write(&f, MINIMAL_NMAP_XML).unwrap();
    let events = parsers::nmap::parse(&f).unwrap();
    assert_eq!(events.len(), 1);
}

#[test]
fn nmap_event_fields() {
    let d = TmpDir::new("nmap");
    let f = d.path("scan.xml");
    std::fs::write(&f, MINIMAL_NMAP_XML).unwrap();
    let events = parsers::nmap::parse(&f).unwrap();
    let event = &events[0];
    assert_eq!(event.tool, "nmap");
    assert_eq!(event.event_type, "port_scan");
    assert_eq!(event.target, "192.168.1.1");
    assert_eq!(event.port, Some(80));
    assert_eq!(event.protocol.as_deref(), Some("tcp"));
    assert_eq!(event.mitre_technique.as_deref(), Some("T1046"));
    assert_eq!(event.mitre_tactic.as_deref(), Some("Discovery"));
    assert!(event.description.contains("192.168.1.1"));
    assert!(event.description.contains("80"));
    assert_eq!(event.timestamp.to_rfc3339(), "2023-11-14T22:13:20+00:00");
    assert_eq!(event.raw["service"], "http");
    assert_eq!(event.raw["version"], "Apache 2.4");
}

#[test]
fn nmap_filtered_port_skipped() {
    let d = TmpDir::new("nmap");
    let f = d.path("scan.xml");
    std::fs::write(&f, MINIMAL_NMAP_XML).unwrap();
    let events = parsers::nmap::parse(&f).unwrap();
    assert!(!events.iter().any(|e| e.port == Some(443)));
}

#[test]
fn nmap_errors() {
    assert!(parsers::nmap::parse("/nonexistent/path/scan.xml").is_err());

    let d = TmpDir::new("nmap");
    let bad = d.path("bad.xml");
    std::fs::write(&bad, "not xml at all <<<").unwrap();
    assert!(parsers::nmap::parse(&bad).is_err());

    let wrong = d.path("wrong.xml");
    std::fs::write(&wrong, "<root><host/></root>").unwrap();
    let err = parsers::nmap::parse(&wrong).unwrap_err();
    assert!(err.contains("nmaprun"), "err: {err}");
}

#[test]
fn nmap_empty_scan_returns_no_events() {
    let d = TmpDir::new("nmap");
    let f = d.path("empty.xml");
    std::fs::write(
        &f,
        "<?xml version=\"1.0\"?>\n<nmaprun scanner=\"nmap\" start=\"1700000000\"></nmaprun>",
    )
    .unwrap();
    assert!(parsers::nmap::parse(&f).unwrap().is_empty());
}

#[test]
fn nuclei_parse_finding_returns_event() {
    let d = TmpDir::new("nuclei");
    let f = d.path("findings.jsonl");
    std::fs::write(&f, format!("{MINIMAL_NUCLEI_JSONL}\n")).unwrap();
    let events = parsers::nuclei::parse(&f).unwrap();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.tool, "nuclei");
    assert_eq!(event.event_type, "vuln_found");
    assert_eq!(event.severity, "high");
    assert_eq!(event.target, "192.168.1.1");
    assert_eq!(event.mitre_technique.as_deref(), Some("T1190"));
    assert_eq!(event.mitre_tactic.as_deref(), Some("Initial Access"));
    assert!(event.tags.contains(&"nuclei".to_string()));
    assert!(event.tags.contains(&"high".to_string()));
    assert!(event.tags.contains(&"xss".to_string()));
    assert_eq!(event.timestamp.to_rfc3339(), "2024-01-15T10:00:00+00:00");
    assert_eq!(event.raw["template_id"], "test-xss");
}

#[test]
fn nuclei_malformed_and_comment_lines_skipped() {
    let d = TmpDir::new("nuclei");
    let f = d.path("mixed.jsonl");
    let content = format!("not json at all\n{MINIMAL_NUCLEI_JSONL}\n{{broken\n# comment\n");
    std::fs::write(&f, content).unwrap();
    let events = parsers::nuclei::parse(&f).unwrap();
    assert_eq!(events.len(), 1);
}

#[test]
fn nuclei_missing_and_empty() {
    assert!(parsers::nuclei::parse("/nonexistent/findings.jsonl").is_err());
    let d = TmpDir::new("nuclei");
    let f = d.path("empty.jsonl");
    std::fs::write(&f, "").unwrap();
    assert!(parsers::nuclei::parse(&f).unwrap().is_empty());
}

#[test]
fn subfinder_basic() {
    let d = TmpDir::new("subfinder");
    let f = d.path("subs.jsonl");
    std::fs::write(
        &f,
        "{not json}\n{\"host\":\"www.example.com\",\"input\":\"example.com\",\"source\":[\"crtsh\"],\"ip\":\"1.2.3.4\"}\n{\"input\":\"x\"}\n",
    )
    .unwrap();
    let events = parsers::subfinder::parse(&f).unwrap();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.tool, "subfinder");
    assert_eq!(e.event_type, "subdomain_found");
    assert_eq!(e.target, "example.com");
    assert!(e.description.contains("Subdomain discovered: www.example.com"));
    assert!(e.description.contains("(root: example.com)"));
    assert!(e.description.contains("via crtsh"));
    assert_eq!(e.mitre_technique.as_deref(), Some("T1595"));
    assert_eq!(e.mitre_tactic.as_deref(), Some("Reconnaissance"));
}

#[test]
fn ffuf_basic() {
    let d = TmpDir::new("ffuf");
    let f = d.path("ffuf.json");
    std::fs::write(
        &f,
        r#"{"results":[
          {"url":"http://scanme.example.com:8080/admin","status":200,"length":1234,"words":56},
          {"url":"http://x.example.com/secret","status":403,"length":12,"words":2},
          {"input":{"FUZZ":"backup"},"status":301,"length":0,"words":0,"url":""},
          {"status":500}
        ]}"#,
    )
    .unwrap();
    let events = parsers::ffuf::parse(&f).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].severity, "low");
    assert_eq!(events[0].target, "scanme.example.com");
    assert_eq!(events[0].port, Some(8080));
    assert_eq!(events[0].protocol.as_deref(), Some("http"));
    assert_eq!(events[1].severity, "medium");
    assert_eq!(events[2].target, "backup");
    assert_eq!(events[2].severity, "info");
    assert_eq!(events[0].mitre_technique.as_deref(), Some("T1083"));

    // malformed JSON raises
    let bad = d.path("bad.json");
    std::fs::write(&bad, "not json {").unwrap();
    assert!(parsers::ffuf::parse(&bad).is_err());
    let nores = d.path("nores.json");
    std::fs::write(&nores, "{}").unwrap();
    assert!(parsers::ffuf::parse(&nores).is_err());
}

#[test]
fn feroxbuster_basic() {
    let d = TmpDir::new("ferox");
    let f = d.path("ferox.jsonl");
    std::fs::write(
        &f,
        "{\"type\":\"response\",\"url\":\"http://target.example.com:8000/api\",\"status\":200,\"content_length\":512,\"word_count\":20,\"method\":\"GET\"}\n\
         {\"type\":\"statistics\",\"url\":\"x\"}\n\
         {\"type\":\"response\",\"url\":\"https://target.example.com/login\",\"status\":401,\"size\":100,\"words\":5,\"method\":\"POST\"}\n",
    )
    .unwrap();
    let events = parsers::feroxbuster::parse(&f).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].severity, "low");
    assert_eq!(events[0].port, Some(8000));
    assert_eq!(events[1].severity, "medium");
    assert!(events[1].description.contains("POST https://target.example.com/login"));
}

#[test]
fn sqlmap_basic() {
    let d = TmpDir::new("sqlmap");
    let f = d.path("results.json");
    std::fs::write(
        &f,
        r#"[{"url":"http://app.example.com/item?id=1","dbms":"MySQL","techniques":["boolean-based blind","time-based blind"],"place":"GET","parameter":"id"},{"url":"https://app.example.com/x","dbms":"unknown"},{"no":"url"}]"#,
    )
    .unwrap();
    let events = parsers::sqlmap::parse(&f).unwrap();
    assert_eq!(events.len(), 2);
    let e = &events[0];
    assert_eq!(e.event_type, "sqli_found");
    assert_eq!(e.severity, "high");
    assert_eq!(e.target, "app.example.com");
    assert_eq!(e.mitre_technique.as_deref(), Some("T1190"));
    assert!(e.description.contains("DBMS: MySQL"));
    assert!(e.description.contains("parameter: id (GET)"));
    assert!(e.description.contains("techniques: boolean-based blind, time-based blind"));
    let e2 = &events[1];
    assert_eq!(e2.port, None);
    assert!(!e2.description.contains("DBMS"));

    let bad = d.path("bad.json");
    std::fs::write(&bad, "{}").unwrap();
    assert!(parsers::sqlmap::parse(&bad).is_err());
}

#[test]
fn hydra_success_and_failure() {
    let d = TmpDir::new("hydra");
    let f = d.path("hydra.txt");
    std::fs::write(
        &f,
        "# comment\n[STATUS] 64 tasks, 0 valid passwords found on 10.0.0.9\n[22][ssh] host: 192.168.1.10   login: admin   password: s3cret\n",
    )
    .unwrap();
    let events = parsers::hydra::parse(&f).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, "login_failed");
    assert_eq!(events[0].severity, "low");
    assert_eq!(events[0].target, "10.0.0.9");
    assert_eq!(events[1].event_type, "login_success");
    assert_eq!(events[1].severity, "critical");
    assert_eq!(events[1].target, "192.168.1.10");
    assert_eq!(events[1].port, Some(22));
    assert_eq!(events[1].protocol.as_deref(), Some("ssh"));
    assert_eq!(events[1].raw["password"], "s3cret");
    assert_eq!(events[1].mitre_technique.as_deref(), Some("T1110"));

    // failure before success still counts as two events, but success after a
    // found_success suppresses later STATUS lines
    let f2 = d.path("hydra2.txt");
    std::fs::write(
        &f2,
        "[22][ssh] host: 1.2.3.4 login: a password: b\n[STATUS] 10 tasks, 0 valid passwords found\n",
    )
    .unwrap();
    let events = parsers::hydra::parse(&f2).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "login_success");
}

#[test]
fn metasploit_basic() {
    let d = TmpDir::new("msf");
    let f = d.path("msf.json");
    std::fs::write(
        &f,
        r#"{"modules":[
          {"name":"exploit/multi/http/x","target":"http://192.168.1.5:8080/app","session_opened":true,"session_id":"42","payload":"linux/x64/shell_reverse_tcp"},
          {"module":"auxiliary/scanner/http/y","rhost":"192.168.1.6:445","session_opened":false},
          {"target":"192.168.1.7","name":"z"}
        ]}"#,
    )
    .unwrap();
    let events = parsers::metasploit::parse(&f).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event_type, "exploit_success");
    assert_eq!(events[0].severity, "critical");
    assert_eq!(events[0].target, "192.168.1.5");
    assert_eq!(events[0].port, Some(8080));
    assert!(events[0].description.contains("(session 42)"));
    assert!(events[0].description.contains("payload: linux/x64/shell_reverse_tcp"));
    assert!(events[0].tags.contains(&"session".to_string()));
    assert_eq!(events[1].event_type, "vuln_found");
    assert_eq!(events[1].severity, "high");
    assert_eq!(events[1].port, Some(445));
    assert_eq!(events[2].target, "192.168.1.7");

    let bad = d.path("bad.json");
    std::fs::write(&bad, "nope").unwrap();
    assert!(parsers::metasploit::parse(&bad).is_err());
    let nomod = d.path("nomod.json");
    std::fs::write(&nomod, "{}").unwrap();
    assert!(parsers::metasploit::parse(&nomod).is_err());
}

#[test]
fn impacket_basic_and_target_inference() {
    let d = TmpDir::new("impacket");
    let f = d.path("192.168.1.50_hashes.txt");
    std::fs::write(
        &f,
        "[*] Target system bootKey: 0xdeadbeef\n\
         Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n\
         DOMAIN\\jdoe:1001:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n\
         WORKSTATION$:1002:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n",
    )
    .unwrap();
    let events = parsers::impacket::parse(&f).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, "credential_dumped");
    assert_eq!(events[0].severity, "critical");
    assert_eq!(events[0].target, "192.168.1.50");
    assert_eq!(events[0].raw["username"], "Administrator");
    assert_eq!(events[1].raw["username"], "jdoe");
    assert_eq!(events[1].raw["rid"], "1001");
    assert_eq!(events[0].mitre_technique.as_deref(), Some("T1003"));
    assert!(events[0]
        .description
        .contains("NTLM hash dumped for account 'Administrator' (RID 500) on 192.168.1.50"));
}
