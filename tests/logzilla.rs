//! LogZilla exporter tests (ported from tests/test_logzilla_exporter.py).

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use redsec::exporters::logzilla::{LogzillaExporter, PostOutcome};
use redsec::models::chain::AttackChain;
use redsec::models::event::RedSecEvent;
use redsec::util::{abspath, epoch_f64, now_utc};

fn make_event(target: &str) -> RedSecEvent {
    let mut e = RedSecEvent::new(
        "nmap",
        "port_scan",
        "low",
        target,
        &format!("nmap port_scan on {target}"),
    );
    e.mitre_technique = Some("T1046".to_string());
    e.mitre_tactic = Some("Discovery".to_string());
    e
}

fn make_nuclei_event() -> RedSecEvent {
    let mut e = RedSecEvent::new("nuclei", "vuln_found", "low", "10.0.0.1", "nuclei vuln_found on 10.0.0.1");
    e.mitre_technique = Some("T1046".to_string());
    e.mitre_tactic = Some("Discovery".to_string());
    e
}

#[derive(Clone)]
enum MockAction {
    Resp(u16, String),
    RespUnreadable(u16),
    NetErr(String),
    Timeout(String),
}

#[allow(clippy::type_complexity)]
struct Mock {
    calls: Rc<RefCell<Vec<(String, Vec<(String, String)>, String)>>>,
    actions: Rc<RefCell<VecDeque<MockAction>>>,
}

impl Mock {
    fn new(actions: Vec<MockAction>) -> Self {
        Mock {
            calls: Rc::new(RefCell::new(Vec::new())),
            actions: Rc::new(RefCell::new(actions.into_iter().collect())),
        }
    }

    fn post(
        &self,
    ) -> impl Fn(&str, &[(String, String)], &str, f64) -> PostOutcome + '_ {
        let calls = self.calls.clone();
        let actions = self.actions.clone();
        move |url, headers, body, _timeout| {
            calls
                .borrow_mut()
                .push((url.to_string(), headers.to_vec(), body.to_string()));
            match actions.borrow_mut().pop_front() {
                Some(MockAction::Resp(code, text)) => PostOutcome::Response {
                    status: code,
                    body: Ok(text),
                },
                Some(MockAction::RespUnreadable(code)) => PostOutcome::Response {
                    status: code,
                    body: Err(()),
                },
                Some(MockAction::NetErr(msg)) => PostOutcome::ConnectionError(msg),
                Some(MockAction::Timeout(msg)) => PostOutcome::Timeout(msg),
                None => PostOutcome::ConnectionError("no more mock actions".to_string()),
            }
        }
    }

    fn call_count(&self) -> usize {
        self.calls.borrow().len()
    }
}

// ── format_event ─────────────────────────────────────────────────────────────

#[test]
fn format_event_basic_fields() {
    let event = make_event("192.168.1.5");
    let rec = LogzillaExporter.format_event(&event, None, false);
    assert_eq!(rec["host"], "192.168.1.5");
    assert_eq!(rec["program"], "redsec");
    assert_eq!(rec["message"], "nmap port_scan on 192.168.1.5");
    assert_eq!(rec["ts"].as_f64().unwrap(), epoch_f64(&event.timestamp));
    for old in ["msg", "app-name", "severity", "structured-data"] {
        assert!(rec.get(old).is_none());
    }
}

#[test]
fn format_event_extra_fields() {
    let mut event = make_event("10.0.0.1");
    event.detection_risk = Some(0.42);
    let rec = LogzillaExporter.format_event(&event, None, false);
    let ef = &rec["extra_fields"];
    assert_eq!(ef["mitre_technique"], "T1046");
    assert_eq!(ef["mitre_tactic"], "Discovery");
    assert_eq!(ef["detection_score"], "0.42");
    assert!(ef.get("chain_id").is_none());

    let rec2 = LogzillaExporter.format_event(&event, Some("chain-123"), false);
    assert_eq!(rec2["extra_fields"]["chain_id"], "chain-123");
    for (_, v) in rec2["extra_fields"].as_object().unwrap() {
        assert!(v.is_string());
    }
}

#[test]
fn format_event_none_values_render_as_none_string() {
    let event = RedSecEvent::new("nmap", "port_scan", "low", "10.0.0.1", "d");
    let rec = LogzillaExporter.format_event(&event, None, false);
    assert_eq!(rec["extra_fields"]["mitre_technique"], "None");
    assert_eq!(rec["extra_fields"]["mitre_tactic"], "None");
    assert_eq!(rec["extra_fields"]["detection_score"], "None");
    assert_eq!(rec["priority"], 14);
}

#[test]
fn format_event_use_current_time() {
    let mut event = make_event("10.0.0.1");
    event.timestamp = now_utc() - chrono::Duration::days(30);
    let rec = LogzillaExporter.format_event(&event, None, false);
    assert_eq!(rec["ts"].as_f64().unwrap(), epoch_f64(&event.timestamp));

    let before = epoch_f64(&now_utc());
    let rec = LogzillaExporter.format_event(&event, None, true);
    let after = epoch_f64(&now_utc());
    let ts = rec["ts"].as_f64().unwrap();
    assert_ne!(ts, epoch_f64(&event.timestamp));
    assert!(before <= ts && ts <= after);
}

#[test]
fn priority_mapping() {
    let cases = [
        (0.0, 14),
        (0.1, 14),
        (0.29, 14),
        (0.3, 12),
        (0.5, 12),
        (0.69, 12),
        (0.7, 10),
        (0.9, 10),
        (1.0, 10),
    ];
    for (score, expected) in cases {
        let mut event = make_event("10.0.0.1");
        event.detection_risk = Some(score);
        let rec = LogzillaExporter.format_event(&event, None, false);
        assert_eq!(rec["priority"], expected, "score {score}");
    }
}

#[test]
fn user_tags_dict() {
    let mut event = make_event("10.0.0.1");
    event.tags = vec!["scan".to_string(), "external".to_string()];
    let rec = LogzillaExporter.format_event(&event, None, false);
    assert_eq!(rec["user_tags"]["tag_0"], "scan");
    assert_eq!(rec["user_tags"]["tag_1"], "external");

    let event = make_event("10.0.0.1");
    let rec = LogzillaExporter.format_event(&event, None, false);
    assert_eq!(rec["user_tags"].as_object().unwrap().len(), 0);
}

// ── export_to_file ───────────────────────────────────────────────────────────

#[test]
fn export_to_file_basic() {
    let d = common::TmpDir::new("lzfile");
    let events = vec![make_event("10.0.0.1"), make_nuclei_event()];
    let path = d.path("out.jsonl");
    let res = LogzillaExporter
        .export_to_file(&events, &path, None)
        .unwrap();
    assert_eq!(res, abspath(&path));
    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.split("\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 2);
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["events"][0]["host"], "10.0.0.1");
    assert!(first["events"].is_array());
}

#[test]
fn export_to_file_chain_id_tagging() {
    let d = common::TmpDir::new("lzfile2");
    let e1 = make_event("10.0.0.1");
    let e2 = make_nuclei_event();
    let mut chain = AttackChain::new("Test Chain");
    chain.add_event(&e1);
    let path = d.path("out.jsonl");
    LogzillaExporter
        .export_to_file(&[e1, e2], &path, Some(&[chain.clone()]))
        .unwrap();
    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<serde_json::Value> = content
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["events"][0]["extra_fields"]["chain_id"], chain.id);
    assert!(lines[1]["events"][0]["extra_fields"].get("chain_id").is_none());
}

// ── push_to_logzilla ─────────────────────────────────────────────────────────

#[test]
fn push_validation_errors() {
    let events = vec![make_event("10.0.0.1")];
    let mock = Mock::new(vec![]);
    let post = mock.post();
    let err = LogzillaExporter
        .push_to_logzilla_with(&events, "", "secret-token", None, 100, 3, 0.0, 10.0, false, &post)
        .unwrap_err();
    assert!(err.contains("url"));
    assert_eq!(mock.call_count(), 0);

    let err = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "", None, 100, 3, 0.0, 10.0, false, &post)
        .unwrap_err();
    assert!(err.contains("token"));
    assert_eq!(mock.call_count(), 0);
}

#[test]
fn successful_bulk_push() {
    let events = vec![make_event("10.0.0.1"), make_nuclei_event()];
    let mock = Mock::new(vec![MockAction::Resp(202, "{\"detail\": \"ok\"}".to_string())]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 3, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.sent, 2);
    assert_eq!(res.failed, 0);
    assert!(res.errors.is_empty());
    assert_eq!(res.status_code, Some(202));
    assert_eq!(mock.call_count(), 1);
    {
        let calls = mock.calls.borrow();
        assert_eq!(calls[0].0, "https://logzilla.example.com/incoming");
        let body: serde_json::Value = serde_json::from_str(&calls[0].2).unwrap();
        assert_eq!(body.as_object().unwrap().keys().collect::<Vec<_>>(), vec!["events"]);
        assert_eq!(body["events"].as_array().unwrap().len(), 2);
        let auth = calls[0].1.iter().find(|(k, _)| k == "Authorization").unwrap();
        assert_eq!(auth.1, "token secret-token");
    }
}

#[test]
fn bulk_push_use_current_time() {
    let mut event = make_event("10.0.0.1");
    event.timestamp = now_utc() - chrono::Duration::days(30);
    let mock = Mock::new(vec![MockAction::Resp(202, String::new())]);
    let post = mock.post();
    LogzillaExporter
        .push_to_logzilla_with(&[event.clone()], "https://logzilla.example.com", "secret-token", None, 100, 3, 0.0, 10.0, false, &post)
        .unwrap();
    let body: serde_json::Value = serde_json::from_str(&mock.calls.borrow()[0].2).unwrap();
    assert_eq!(body["events"][0]["ts"].as_f64().unwrap(), epoch_f64(&event.timestamp));

    let mock = Mock::new(vec![MockAction::Resp(202, String::new())]);
    let post = mock.post();
    let before = epoch_f64(&now_utc());
    LogzillaExporter
        .push_to_logzilla_with(&[event.clone()], "https://logzilla.example.com", "secret-token", None, 100, 3, 0.0, 10.0, true, &post)
        .unwrap();
    let after = epoch_f64(&now_utc());
    let body: serde_json::Value = serde_json::from_str(&mock.calls.borrow()[0].2).unwrap();
    let ts = body["events"][0]["ts"].as_f64().unwrap();
    assert_ne!(ts, epoch_f64(&event.timestamp));
    assert!(before <= ts && ts <= after);
}

#[test]
fn network_error_falls_back_to_sequential() {
    let events = vec![make_event("10.0.0.1"), make_nuclei_event()];
    let mock = Mock::new(vec![
        MockAction::NetErr("connection refused".to_string()),
        MockAction::NetErr("connection refused".to_string()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.sent, 0);
    assert_eq!(res.failed, 2);
    assert_eq!(res.errors.len(), 2);
    assert!(res.errors[0].contains("Network error (host unreachable)"));
}

#[test]
fn token_never_in_errors() {
    let events = vec![make_event("10.0.0.1")];
    let token = "super-secret-token-value";
    let msg = format!("failed to reach host with token {token}");
    let mock = Mock::new(vec![
        MockAction::NetErr(msg.clone()),
        MockAction::NetErr(msg),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", token, None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    for err in &res.errors {
        assert!(!err.contains(token));
        assert!(err.contains("***REDACTED***"));
    }
}

#[test]
fn bulk_failure_falls_back_and_individual_success_counts() {
    let events = vec![make_event("10.0.0.1"), make_nuclei_event()];
    let mock = Mock::new(vec![
        MockAction::Resp(500, String::new()),
        MockAction::Resp(500, String::new()),
        MockAction::Resp(202, String::new()),
        MockAction::Resp(202, String::new()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 2, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.sent, 2);
    assert_eq!(res.failed, 0);
    assert_eq!(mock.call_count(), 4);
}

#[test]
fn client_error_does_not_retry() {
    let events = vec![make_event("10.0.0.1")];
    let mock = Mock::new(vec![
        MockAction::Resp(400, "bad".to_string()),
        MockAction::Resp(400, "bad".to_string()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 3, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.failed, 1);
    assert_eq!(mock.call_count(), 2);
}

#[test]
fn client_error_detail_includes_body_and_truncates() {
    let events = vec![make_event("10.0.0.1")];
    let mock = Mock::new(vec![
        MockAction::Resp(422, "field 'target' is invalid".to_string()),
        MockAction::Resp(422, "field 'target' is invalid".to_string()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.failed, 1);
    assert!(res.errors[0].contains("field 'target' is invalid"));
    assert!(res.errors[0].contains("HTTP 422"));

    let long_body = "x".repeat(1000);
    let mock = Mock::new(vec![
        MockAction::Resp(400, long_body),
        MockAction::Resp(400, "x".repeat(1000)),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    let prefix_len = "LogZilla rejected the request (HTTP 400): ".len();
    assert!(res.errors[0].len() <= 500 + prefix_len);
}

#[test]
fn client_error_detail_redacts_token() {
    let events = vec![make_event("10.0.0.1")];
    let token = "super-secret-token-value";
    let mock = Mock::new(vec![
        MockAction::Resp(400, format!("invalid token {token} supplied")),
        MockAction::Resp(400, format!("invalid token {token} supplied")),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", token, None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert!(!res.errors[0].contains(token));
}

#[test]
fn unreadable_body_placeholder_and_auth_error() {
    let events = vec![make_event("10.0.0.1")];
    let mock = Mock::new(vec![
        MockAction::RespUnreadable(400),
        MockAction::RespUnreadable(400),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.failed, 1);
    assert!(res.errors[0].contains("<unreadable response body>"));

    let mock = Mock::new(vec![
        MockAction::Resp(401, "invalid credentials".to_string()),
        MockAction::Resp(401, "invalid credentials".to_string()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert!(res
        .errors[0]
        .contains("Authentication failed (HTTP 401): invalid credentials"));
}

#[test]
fn timeout_outcome_message() {
    let events = vec![make_event("10.0.0.1")];
    let mock = Mock::new(vec![
        MockAction::Timeout("timed out".to_string()),
        MockAction::Timeout("timed out".to_string()),
    ]);
    let post = mock.post();
    let res = LogzillaExporter
        .push_to_logzilla_with(&events, "https://logzilla.example.com", "secret-token", None, 100, 1, 0.0, 10.0, false, &post)
        .unwrap();
    assert_eq!(res.failed, 1);
    assert!(res.errors[0].contains("Network error (timeout):"));
    assert_eq!(res.status_code, None);
}
