//! Rubeus output parser (Kerberoast / AS-REP roast hashes and ticket operations).

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*\[\*\]\s+(?P<key>[A-Za-z][A-Za-z ]*?)\s*:\s*(?P<val>.*)$").unwrap())
}

fn tgs_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$krb5tgs\$\d+\$\*(?P<user>[^$*]+)\$(?P<domain>[^$*]+)\$").unwrap())
}

fn asrep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$krb5asrep\$\d+\$(?P<user>[^@:]+)@(?P<domain>[^:]+):").unwrap())
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();
    let mut stats = ParseStats::new("rubeus-text");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut pending_user = String::new();
    let mut pending_domain = String::new();

    for line in text.lines() {
        let raw_line = line.trim_end();
        if raw_line.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;

        let trimmed = raw_line.trim();

        // Direct hash lines (with or without leading "[*] Hash :").
        if trimmed.contains("$krb5tgs$") {
            let (user, domain) = tgs_re()
                .captures(trimmed)
                .map(|c| (c["user"].to_string(), c["domain"].to_string()))
                .unwrap_or_else(|| (pending_user.clone(), pending_domain.clone()));
            let hash_start = trimmed.find("$krb5tgs$").unwrap_or(0);
            let hash = trimmed[hash_start..].trim().to_string();
            let user = if user.is_empty() { "unknown".to_string() } else { user };
            let target = if domain.is_empty() {
                "unknown".to_string()
            } else {
                domain.to_ascii_lowercase()
            };
            let description = format!("Kerberoastable account {user} ({target}) — TGS hash captured");
            let raw = json!({
                "username": user, "domain": domain, "hash": hash, "source_file": abs_path,
            });
            let mut event = RedSecEvent::new("rubeus", "kerberoast", "high", &target, &description);
            event.timestamp = ts;
            event.raw = raw;
            event.user = Some(user);
            event.tags = vec![
                "kerberoast".to_string(),
                "credential-access".to_string(),
                "rubeus".to_string(),
            ];
            events.push(event);
            pending_user.clear();
            continue;
        }

        if trimmed.contains("$krb5asrep$") {
            let (user, domain) = asrep_re()
                .captures(trimmed)
                .map(|c| (c["user"].to_string(), c["domain"].to_string()))
                .unwrap_or_else(|| (pending_user.clone(), pending_domain.clone()));
            let hash_start = trimmed.find("$krb5asrep$").unwrap_or(0);
            let hash = trimmed[hash_start..].trim().to_string();
            let user = if user.is_empty() { "unknown".to_string() } else { user };
            let target = if domain.is_empty() {
                "unknown".to_string()
            } else {
                domain.to_ascii_lowercase()
            };
            let description = format!("AS-REP roastable account {user} ({target}) — hash captured");
            let raw = json!({
                "username": user, "domain": domain, "hash": hash, "source_file": abs_path,
            });
            let mut event = RedSecEvent::new("rubeus", "asrep_roast", "high", &target, &description);
            event.timestamp = ts;
            event.raw = raw;
            event.user = Some(user);
            event.tags = vec![
                "asrep-roast".to_string(),
                "credential-access".to_string(),
                "rubeus".to_string(),
            ];
            events.push(event);
            pending_user.clear();
            continue;
        }

        if let Some(cap) = field_re().captures(trimmed) {
            let key = cap["key"].trim().to_ascii_lowercase();
            let val = cap["val"].trim().to_string();
            match key.as_str() {
                "samaccountname" | "user" | "username" => pending_user = val,
                "domain" | "target domain" => pending_domain = val,
                _ => {}
            }
            stats.lines_ignored += 1;
            continue;
        }

        // ASCII banner / action banners.
        if trimmed.starts_with("[*]") || trimmed.starts_with("Action:") || trimmed.starts_with('[') {
            stats.lines_ignored += 1;
            continue;
        }
        if trimmed.starts_with("$krb5") {
            stats.record_unparsed(trimmed);
            continue;
        }
        // Banner art, blank-ish decoration lines.
        stats.lines_ignored += 1;
    }

    Ok(ParseOutcome { events, stats })
}
