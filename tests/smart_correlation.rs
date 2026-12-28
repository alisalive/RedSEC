//! Smart correlation tests (ported from tests/test_smart_correlation.py).

mod common;

use common::ts;
use redsec::models::event::RedSecEvent;
use redsec::smart_correlation::{AlertReducer, AssignmentMap, TemplateAssignment, TemplateDetector};
use serde_json::json;

fn make_event(description: &str, target: &str, severity: &str, tool: &str, event_type: &str) -> RedSecEvent {
    let mut e = RedSecEvent::new(tool, event_type, severity, target, description);
    e.timestamp = ts(2024, 1, 1, 0, 0, 0);
    e
}

fn asg(tid: &str, label: &str) -> TemplateAssignment {
    TemplateAssignment {
        template_id: tid.to_string(),
        template_label: label.to_string(),
        confidence: 0.9,
    }
}

// ── TemplateDetector ─────────────────────────────────────────────────────────

#[test]
fn groups_by_tool_and_event_type() {
    let detector = TemplateDetector::new("anthropic");
    let events = vec![
        make_event("a", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("b", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("c", "192.168.1.1", "info", "nmap", "port_scan"),
    ];
    let groups = detector.group_events(&events);
    assert_eq!(groups.len(), 2);
    let nuclei = groups
        .iter()
        .find(|((t, et), _)| t == "nuclei" && et == "vuln_found")
        .unwrap();
    assert_eq!(nuclei.1.len(), 2);
    let nmap = groups
        .iter()
        .find(|((t, et), _)| t == "nmap" && et == "port_scan")
        .unwrap();
    assert_eq!(nmap.1.len(), 1);
}

#[test]
fn empty_event_list() {
    let detector = TemplateDetector::new("anthropic");
    assert!(detector.detect(&[]).is_empty());
}

#[test]
fn single_event_batch_is_singleton_without_llm_call() {
    let detector = TemplateDetector::new("anthropic");
    let events = vec![make_event("only finding", "192.168.1.1", "info", "nuclei", "vuln_found")];
    let assignments = detector.detect(&events);
    assert_eq!(assignments.len(), 1);
    let a = assignments.get(&events[0].id).unwrap();
    assert_eq!(a.confidence, 1.0);
    assert!(a.template_id.starts_with("singleton_"));
}

#[test]
fn llm_error_falls_back_to_singletons() {
    let detector = TemplateDetector::new("anthropic");
    let events: Vec<RedSecEvent> = (0..5)
        .map(|i| make_event(&format!("finding {i}"), "192.168.1.1", "info", "nuclei", "vuln_found"))
        .collect();
    let mut calls = 0;
    let assignments = detector.detect_with(&events, &mut |_tool, _et, _batch| {
        calls += 1;
        Err("simulated API failure".to_string())
    });
    assert_eq!(calls, 1);
    assert_eq!(assignments.len(), 5);
    for e in &events {
        let a = assignments.get(&e.id).unwrap();
        assert_eq!(a.confidence, 1.0);
        assert!(a.template_id.starts_with("singleton_"));
    }
}

#[test]
fn one_bad_batch_does_not_affect_other_batches() {
    let detector = TemplateDetector::new("anthropic");
    let events = vec![
        make_event("a", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("b", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("c", "192.168.1.1", "info", "nmap", "port_scan"),
        make_event("d", "192.168.1.1", "info", "nmap", "port_scan"),
    ];
    let assignments = detector.detect_with(&events, &mut |tool, et, batch| {
        if tool == "nuclei" {
            return Err("simulated failure for nuclei batch".to_string());
        }
        let mut map = AssignmentMap::new();
        for e in batch {
            map.insert(e.id.clone(), asg(&format!("{tool}_{et}_c0"), "clustered ok"));
        }
        Ok(map)
    });
    assert_eq!(assignments.len(), 4);
    assert!(assignments.get(&events[0].id).unwrap().template_id.starts_with("singleton_"));
    assert!(assignments.get(&events[1].id).unwrap().template_id.starts_with("singleton_"));
    assert_eq!(
        assignments.get(&events[2].id).unwrap().template_id,
        assignments.get(&events[3].id).unwrap().template_id
    );
    assert_eq!(assignments.get(&events[2].id).unwrap().template_label, "clustered ok");
}

#[test]
fn clusters_to_assignments_success_and_unreferenced_fallback() {
    let detector = TemplateDetector::new("anthropic");
    let events = [
        make_event("Open port 22/tcp", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("Open port 80/tcp", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("Directory /admin found", "192.168.1.1", "info", "nuclei", "vuln_found"),
    ];
    let batch: Vec<&RedSecEvent> = events.iter().collect();
    let clusters = vec![
        json!({"label": "Open port findings", "confidence": 0.9, "member_indices": [0, 1]}),
        json!({"label": "Directory discovery", "confidence": 0.8, "member_indices": [2]}),
    ];
    let assignments = detector
        .clusters_to_assignments("nuclei", "vuln_found", &batch, &clusters)
        .unwrap();
    assert_eq!(
        assignments.get(&events[0].id).unwrap().template_id,
        assignments.get(&events[1].id).unwrap().template_id
    );
    assert_ne!(
        assignments.get(&events[2].id).unwrap().template_id,
        assignments.get(&events[0].id).unwrap().template_id
    );
    assert_eq!(
        assignments.get(&events[0].id).unwrap().template_label,
        "Open port findings"
    );
    assert_eq!(
        assignments.get(&events[2].id).unwrap().template_label,
        "Directory discovery"
    );

    // unreferenced index falls back to singleton
    let events2 = [
        make_event("a", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("b", "192.168.1.1", "info", "nuclei", "vuln_found"),
        make_event("c", "192.168.1.1", "info", "nuclei", "vuln_found"),
    ];
    let batch2: Vec<&RedSecEvent> = events2.iter().collect();
    let clusters2 = vec![json!({"label": "cluster a", "confidence": 0.7, "member_indices": [0, 1]})];
    let a2 = detector
        .clusters_to_assignments("nuclei", "vuln_found", &batch2, &clusters2)
        .unwrap();
    assert_eq!(a2.len(), 3);
    assert!(a2.get(&events2[2].id).unwrap().template_id.starts_with("singleton_"));
}

#[test]
fn large_batch_chunked_dissimilar_labels_stay_separate() {
    let detector = TemplateDetector::new("anthropic");
    let events: Vec<RedSecEvent> = (0..65)
        .map(|i| make_event(&format!("finding {i}"), "192.168.1.1", "info", "nuclei", "vuln_found"))
        .collect();
    let labels = [
        "Missing X-Frame-Options Security Header",
        "Exposed AWS S3 Bucket Listing",
        "Default Nginx Welcome Page Exposed",
    ];
    let batch_sizes: std::cell::RefCell<Vec<usize>> = std::cell::RefCell::new(Vec::new());
    let call_count = std::cell::Cell::new(0usize);

    let assignments = detector.detect_with(&events, &mut |tool, et, batch| {
        batch_sizes.borrow_mut().push(batch.len());
        let idx = call_count.get();
        call_count.set(idx + 1);
        let members: Vec<usize> = (0..batch.len()).collect();
        let clusters = vec![json!({"label": labels[idx], "confidence": 0.9, "member_indices": members})];
        detector.clusters_to_assignments(tool, et, batch, &clusters)
    });

    assert_eq!(assignments.len(), 65);
    let sizes = batch_sizes.borrow();
    assert!(sizes.iter().all(|s| *s <= 25));
    assert!(sizes.len() > 1);
    let mut tids: Vec<String> = assignments.values().map(|a| a.template_id.clone()).collect();
    tids.sort();
    tids.dedup();
    assert_eq!(tids.len(), sizes.len());
}

#[test]
fn near_duplicate_labels_across_chunks_merge() {
    let detector = TemplateDetector::new("anthropic");
    let events: Vec<RedSecEvent> = (0..40)
        .map(|i| make_event(&format!("finding {i}"), "192.168.1.1", "info", "nuclei", "vuln_found"))
        .collect();
    let near_duplicate_labels = ["Weak SSL/TLS Cipher Suite", "Weak SSL/TLS Cipher Suite Enabled"];

    let assignments = detector.detect_with(&events, &mut |tool, et, batch| {
        let chunk_idx = if et.ends_with("_chunk0") { 0 } else { 1 };
        let members: Vec<usize> = (0..batch.len()).collect();
        let clusters = vec![json!({"label": near_duplicate_labels[chunk_idx], "confidence": 0.9, "member_indices": members})];
        detector.clusters_to_assignments(tool, et, batch, &clusters)
    });

    assert_eq!(assignments.len(), 40);
    let tids: std::collections::HashSet<String> =
        assignments.values().map(|a| a.template_id.clone()).collect();
    let labels: std::collections::HashSet<String> =
        assignments.values().map(|a| a.template_label.clone()).collect();
    assert_eq!(tids.len(), 1);
    assert_eq!(labels.len(), 1);
    assert!(labels.contains("Weak SSL/TLS Cipher Suite")); // first-seen label wins
}

#[test]
fn small_batch_not_chunked() {
    let detector = TemplateDetector::new("anthropic");
    let events: Vec<RedSecEvent> = (0..10)
        .map(|i| make_event(&format!("finding {i}"), "192.168.1.1", "info", "nuclei", "vuln_found"))
        .collect();
    let calls: std::cell::RefCell<Vec<(String, String, usize)>> = std::cell::RefCell::new(Vec::new());
    let assignments = detector.detect_with(&events, &mut |tool, et, batch| {
        calls.borrow_mut().push((tool.to_string(), et.to_string(), batch.len()));
        let members: Vec<usize> = (0..batch.len()).collect();
        let clusters = vec![json!({"label": "c", "confidence": 0.9, "member_indices": members})];
        detector.clusters_to_assignments(tool, et, batch, &clusters)
    });
    assert_eq!(assignments.len(), 10);
    let calls = calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, "vuln_found");
}

// ── AlertReducer ─────────────────────────────────────────────────────────────

#[test]
fn reducer_empty_events() {
    let reducer = AlertReducer;
    let (reduced, metrics) = reducer.reduce(&[], &AssignmentMap::new());
    assert!(reduced.is_empty());
    assert_eq!(metrics.raw_count, 0);
    assert_eq!(metrics.reduced_count, 0);
    assert_eq!(metrics.reduction_pct, 0.0);
    assert!(metrics.template_coverage.is_empty());
    assert!(metrics.most_widespread_template.is_none());
}

#[test]
fn reducer_collapses_same_template_and_target() {
    let events = vec![
        make_event("Open port 22/tcp", "10.0.0.1", "low", "nuclei", "vuln_found"),
        make_event("Open port 80/tcp", "10.0.0.1", "high", "nuclei", "vuln_found"),
        make_event("Open port 443/tcp", "10.0.0.1", "medium", "nuclei", "vuln_found"),
    ];
    let mut assignments = AssignmentMap::new();
    for e in &events {
        assignments.insert(e.id.clone(), asg("tmpl_open_port", "Open port findings"));
    }
    let (reduced, metrics) = AlertReducer.reduce(&events, &assignments);
    assert_eq!(reduced.len(), 1);
    let rep = &reduced[0];
    assert_eq!(rep.severity, "high");
    assert!(rep.tags.contains(&"template:tmpl_open_port".to_string()));
    assert_eq!(rep.raw["template_label"], "Open port findings");
    assert_eq!(rep.raw["occurrence_count"], 3);
    assert_eq!(metrics.raw_count, 3);
    assert_eq!(metrics.reduced_count, 1);
    assert!((metrics.reduction_pct - 66.67).abs() < 0.01);
}

#[test]
fn reducer_different_targets_and_templates_stay_separate() {
    let events = vec![
        make_event("Open port 22/tcp", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("Open port 22/tcp", "10.0.0.2", "info", "nuclei", "vuln_found"),
    ];
    let mut assignments = AssignmentMap::new();
    for e in &events {
        assignments.insert(e.id.clone(), asg("tmpl_open_port", "Open port findings"));
    }
    let (reduced, metrics) = AlertReducer.reduce(&events, &assignments);
    assert_eq!(reduced.len(), 2);
    assert_eq!(metrics.reduction_pct, 0.0);

    let events = vec![
        make_event("Open port 22/tcp", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("Directory /admin found", "10.0.0.1", "info", "nuclei", "vuln_found"),
    ];
    let mut assignments = AssignmentMap::new();
    assignments.insert(events[0].id.clone(), asg("tmpl_port", "Open port findings"));
    assignments.insert(events[1].id.clone(), asg("tmpl_dir", "Directory discovery"));
    let (reduced, _) = AlertReducer.reduce(&events, &assignments);
    assert_eq!(reduced.len(), 2);
}

#[test]
fn reducer_events_without_assignment_are_singletons() {
    let events = vec![
        make_event("finding a", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("finding b", "10.0.0.1", "info", "nuclei", "vuln_found"),
    ];
    let (reduced, metrics) = AlertReducer.reduce(&events, &AssignmentMap::new());
    assert_eq!(reduced.len(), 2);
    assert_eq!(metrics.reduction_pct, 0.0);
}

#[test]
fn reducer_original_events_not_mutated() {
    let event = make_event("Open port 22/tcp", "10.0.0.1", "info", "nuclei", "vuln_found");
    let original_tags = event.tags.clone();
    let original_raw = event.raw.clone();
    let mut assignments = AssignmentMap::new();
    assignments.insert(event.id.clone(), asg("tmpl_a", "label"));
    let (reduced, _) = AlertReducer.reduce(std::slice::from_ref(&event), &assignments);
    assert_eq!(event.tags, original_tags);
    assert_eq!(event.raw, original_raw);
    assert_ne!(reduced[0].tags, event.tags);
    assert_ne!(reduced[0].raw, event.raw);
}

#[test]
fn reducer_mixed_groups_math_and_coverage() {
    let events = vec![
        make_event("port a", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("port b", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("port c", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("dir a", "10.0.0.2", "info", "nuclei", "vuln_found"),
        make_event("dir b", "10.0.0.2", "info", "nuclei", "vuln_found"),
    ];
    let mut assignments = AssignmentMap::new();
    for e in &events[0..3] {
        assignments.insert(e.id.clone(), asg("t_port", "ports"));
    }
    for e in &events[3..5] {
        assignments.insert(e.id.clone(), asg("t_dir", "dirs"));
    }
    let (reduced, metrics) = AlertReducer.reduce(&events, &assignments);
    assert_eq!(metrics.raw_count, 5);
    assert_eq!(metrics.reduced_count, 2);
    assert!((metrics.reduction_pct - 60.0).abs() < 0.01);
    assert_eq!(reduced.len(), 2);
}

#[test]
fn reducer_template_coverage_counts_distinct_hosts() {
    let events = vec![
        make_event("port a", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("port b", "10.0.0.2", "info", "nuclei", "vuln_found"),
        make_event("port c", "10.0.0.3", "info", "nuclei", "vuln_found"),
        make_event("dir a", "10.0.0.1", "info", "nuclei", "vuln_found"),
    ];
    let mut assignments = AssignmentMap::new();
    for e in &events[0..3] {
        assignments.insert(e.id.clone(), asg("t_port", "ports"));
    }
    assignments.insert(events[3].id.clone(), asg("t_dir", "dirs"));
    let (_reduced, metrics) = AlertReducer.reduce(&events, &assignments);
    assert_eq!(metrics.raw_count, 4);
    assert_eq!(metrics.reduced_count, 4);
    assert_eq!(metrics.reduction_pct, 0.0);
    assert_eq!(
        metrics.template_coverage,
        vec![("ports".to_string(), 3), ("dirs".to_string(), 1)]
    );
    assert_eq!(metrics.most_widespread_template.as_deref(), Some("ports"));
}

#[test]
fn reducer_coverage_excludes_singletons() {
    let events = vec![
        make_event("a", "10.0.0.1", "info", "nuclei", "vuln_found"),
        make_event("b", "10.0.0.1", "info", "nuclei", "vuln_found"),
    ];
    let (_reduced, metrics) = AlertReducer.reduce(&events, &AssignmentMap::new());
    assert!(metrics.template_coverage.is_empty());
    assert!(metrics.most_widespread_template.is_none());
}
