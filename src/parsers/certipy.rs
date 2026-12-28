//! Certipy output parser (AD CS enumeration and certificate requests).
//!
//! Text mode recognises the `certipy find` tree:
//! `Template Name                       : ESC1-Template`
//! `ESC1                                : True`
//! and `certipy req` lines such as:
//! `[*] Got certificate with UPN 'user@corp.local'`
//!
//! JSON mode (`certipy find -json`) walks the object graph for templates with
//! an `ESC<n>: true` flag.

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn template_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*Template Name\s*:\s*(\S.*?)\s*$").unwrap())
}

fn esc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(ESC\d+)\s*:\s*(True|False)\s*$").unwrap())
}

fn domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:Domain Name|Domain)\s*:\s*(\S.*?)\s*$").unwrap())
}

fn upn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"Got certificate with (?:UPN|identity) '([^']+)'").unwrap()
    })
}

fn build_esc_event(
    template: &str,
    esc: &str,
    domain: &str,
    abs_path: &str,
    ts: chrono::DateTime<chrono::Utc>,
) -> RedSecEvent {
    let target = if domain.is_empty() {
        "adcs".to_string()
    } else {
        domain.to_ascii_lowercase()
    };
    let description = format!(
        "AD CS certificate template '{}' is vulnerable to {} ({})",
        template, esc, target
    );
    let raw = json!({
        "template": template,
        "vulnerability": esc,
        "domain": domain,
        "source_file": abs_path,
    });
    let mut event = RedSecEvent::new("certipy", "certificate_found", "high", &target, &description);
    event.timestamp = ts;
    event.raw = raw;
    event.tags = vec![
        "adcs".to_string(),
        "certipy".to_string(),
        esc.to_ascii_lowercase(),
    ];
    event
}

fn walk_json(
    v: &Value,
    template: &mut Option<String>,
    domain: &str,
    abs_path: &str,
    ts: chrono::DateTime<chrono::Utc>,
    events: &mut Vec<RedSecEvent>,
    _unparsed_counter: &mut ParseStats,
) {
    match v {
        Value::Object(map) => {
            for key in ["Template Name", "TemplateName", "template_name"] {
                if let Some(Value::String(s)) = map.get(key) {
                    *template = Some(s.clone());
                    break;
                }
            }
            if let Some(Value::String(d)) = map
                .get("Domain Name")
                .or_else(|| map.get("domain"))
                .or_else(|| map.get("Domain"))
            {
                if !d.is_empty() && domain.is_empty() {
                    // domain passed by value; handled by caller default
                    let _ = d;
                }
            }
            for (k, val) in map {
                if let Some(rest) = k.strip_prefix("ESC") {
                    if rest.chars().all(|c| c.is_ascii_digit()) && !rest.is_empty() {
                        match val {
                            Value::Bool(true) => {
                                let tpl = template.clone().unwrap_or_else(|| "unknown".to_string());
                                events.push(build_esc_event(
                                    &tpl,
                                    k,
                                    domain,
                                    abs_path,
                                    ts,
                                ));
                            }
                            Value::Bool(false) => {}
                            Value::String(s) if s.eq_ignore_ascii_case("true") => {
                                let tpl = template.clone().unwrap_or_else(|| "unknown".to_string());
                                events.push(build_esc_event(&tpl, k, domain, abs_path, ts));
                            }
                            _ => {}
                        }
                    }
                }
            }
            for (_k, val) in map {
                match val {
                    Value::Object(_) | Value::Array(_) => {
                        walk_json(val, template, domain, abs_path, ts, events, _unparsed_counter)
                    }
                    _ => {}
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                walk_json(item, template, domain, abs_path, ts, events, _unparsed_counter);
            }
        }
        _ => {}
    }
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();
    let mut stats = ParseStats::new("certipy-text");
    let mut events: Vec<RedSecEvent> = Vec::new();

    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            stats.format = "certipy-json".to_string();
            let mut template: Option<String> = None;
            walk_json(
                &value,
                &mut template,
                "",
                &abs_path,
                ts,
                &mut events,
                &mut stats,
            );
            stats.lines_total = events.len();
            return Ok(ParseOutcome { events, stats });
        }
    }

    let mut current_template = String::new();
    let mut domain = String::new();

    for line in text.lines() {
        let raw_line = line.trim_end();
        if raw_line.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;

        if let Some(cap) = template_re().captures(raw_line) {
            current_template = cap[1].trim().to_string();
            continue;
        }
        if let Some(cap) = domain_re().captures(raw_line) {
            domain = cap[1].trim().to_string();
            continue;
        }
        if let Some(cap) = esc_re().captures(raw_line) {
            if &cap[2] == "True" {
                let tpl = if current_template.is_empty() {
                    "unknown".to_string()
                } else {
                    current_template.clone()
                };
                events.push(build_esc_event(&tpl, &cap[1], &domain, &abs_path, ts));
            }
            continue;
        }
        if let Some(cap) = upn_re().captures(raw_line) {
            let upn = cap[1].to_string();
            let (user, upn_domain) = match upn.rsplit_once('@') {
                Some((u, d)) => (u.to_string(), d.to_string()),
                None => (upn.clone(), String::new()),
            };
            let target = if !domain.is_empty() {
                domain.to_ascii_lowercase()
            } else if !upn_domain.is_empty() {
                upn_domain.to_ascii_lowercase()
            } else {
                "adcs".to_string()
            };
            let description = format!("Certificate issued for {upn} via certipy (AD CS)");
            let raw = json!({ "upn": upn, "source_file": abs_path });
            let mut event = RedSecEvent::new("certipy", "login_success", "high", &target, &description);
            event.timestamp = ts;
            event.raw = raw;
            event.user = Some(user);
            event.tags = vec![
                "adcs".to_string(),
                "certipy".to_string(),
                "certificate".to_string(),
            ];
            events.push(event);
            continue;
        }

        let t = raw_line.trim();
        if t.starts_with("[*]")
            || t.starts_with("[+]")
            || t.starts_with("[-]")
            || t.starts_with("[!]")
            || t.contains(':')
            || t.starts_with("Certificate ")
            || t.starts_with("  ")
        {
            stats.lines_ignored += 1;
            continue;
        }
        stats.record_unparsed(t);
    }

    Ok(ParseOutcome { events, stats })
}
