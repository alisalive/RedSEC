//! Impacket text output parser for RedSEC (secretsdump NTLM hash lines).

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, fs_basename, now_utc, splitext_stem};

const MITRE_TECHNIQUE: &str = "T1003";
const MITRE_TACTIC: &str = "Credential Access";

const SKIP_PREFIXES: [&str; 6] = ["$", "[*]", "[+]", "[-]", "#", "Impacket"];

fn hash_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:[\w.-]+\\)?([^$:]+):(\d+):([a-fA-F0-9]{32}):([a-fA-F0-9]{32}):::",
        )
        .unwrap()
    })
}

fn target_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[_-]?(hashes?|dump|secrets?|output)$").unwrap())
}

fn infer_target(file_path: &str) -> String {
    let base = fs_basename(file_path);
    let stem = splitext_stem(base);
    let clean = target_suffix_re().replace(stem, "").into_owned();
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean
    }
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let timestamp = now_utc();
    let target = infer_target(file_path);
    let mut stats = ParseStats::new("impacket-secretsdump-text");
    let mut events: Vec<RedSecEvent> = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if SKIP_PREFIXES.iter().any(|p| line.starts_with(p)) {
            stats.lines_ignored += 1;
            continue;
        }
        stats.lines_total += 1;
        if let Some(cap) = hash_re().captures(line) {
            let username = cap[1].to_string();
            let rid = cap[2].to_string();
            let lm_hash = cap[3].to_string();
            let nt_hash = cap[4].to_string();

            let description =
                format!("NTLM hash dumped for account '{username}' (RID {rid}) on {target}");
            let raw = json!({
                "username": username,
                "rid": rid,
                "lm_hash": lm_hash,
                "nt_hash": nt_hash,
                "target": target,
                "source_file": abs_path,
            });

            let mut event = RedSecEvent::new("impacket", "credential_dumped", "critical", &target, &description);
            event.timestamp = timestamp;
            event.raw = raw;
            event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
            event.mitre_tactic = Some(MITRE_TACTIC.to_string());
            event.tags = vec![
                "credential-dump".to_string(),
                "ntlm".to_string(),
                "post-exploitation".to_string(),
            ];
            events.push(event);
        } else {
            stats.record_unparsed(line);
        }
    }

    Ok(ParseOutcome { events, stats })
}
