//! Kerbrute output parser (username enumeration and password spraying).

use chrono::{NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+>\s+(?P<rest>.*)$").unwrap()
    })
}

fn split_upn(s: &str) -> (String, String) {
    match s.rsplit_once('@') {
        Some((u, d)) => (u.to_string(), d.to_ascii_lowercase()),
        None => (s.to_string(), String::new()),
    }
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("kerbrute-text");
    let mut events: Vec<RedSecEvent> = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        stats.lines_total += 1;

        let Some(cap) = line_re().captures(trimmed) else {
            // ASCII banner, "[*] ..." progress lines without timestamps.
            stats.lines_ignored += 1;
            continue;
        };
        let ts = NaiveDateTime::parse_from_str(&cap["ts"], "%Y/%m/%d %H:%M:%S")
            .ok()
            .and_then(|n| Utc.from_local_datetime(&n).single())
            .unwrap_or_else(now_utc);
        let rest = cap["rest"].trim();

        if let Some(rest) = rest.strip_prefix("[+] VALID USERNAME:") {
            let account = rest.trim().to_string();
            let (user, domain) = split_upn(&account);
            let target = if domain.is_empty() {
                "unknown".to_string()
            } else {
                domain
            };
            let description = format!("Valid Kerberos username enumerated: {account}");
            let raw = json!({ "account": account, "source_file": abs_path });
            let mut event = RedSecEvent::new("kerbrute", "account_found", "medium", &target, &description);
            event.timestamp = ts;
            event.raw = raw;
            event.user = Some(user);
            event.tags = vec![
                "kerbrute".to_string(),
                "user-enumeration".to_string(),
                "ad".to_string(),
            ];
            events.push(event);
            continue;
        }

        if let Some(rest) = rest.strip_prefix("[+] VALID LOGIN:") {
            let login = rest.trim();
            // user@domain:password — never store the password.
            let (account, _pass) = match login.split_once(':') {
                Some((a, p)) => (a.to_string(), p.to_string()),
                None => (login.to_string(), String::new()),
            };
            let (user, domain) = split_upn(&account);
            let target = if domain.is_empty() {
                "unknown".to_string()
            } else {
                domain
            };
            let description = format!("Valid Kerberos login via password spray: {account}");
            let raw = json!({ "account": account, "source_file": abs_path });
            let mut event = RedSecEvent::new("kerbrute", "login_success", "critical", &target, &description);
            event.timestamp = ts;
            event.raw = raw;
            event.user = Some(user);
            event.tags = vec![
                "kerbrute".to_string(),
                "password-spray".to_string(),
                "credential-access".to_string(),
            ];
            events.push(event);
            continue;
        }

        if rest.starts_with("[-]") || rest.starts_with("Done!") || rest.starts_with("Using KDC") {
            stats.lines_ignored += 1;
            continue;
        }
        stats.lines_ignored += 1;
    }

    Ok(ParseOutcome { events, stats })
}
