//! Hydra text output parser for RedSEC.

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

const MITRE_TECHNIQUE: &str = "T1110";
const MITRE_TACTIC: &str = "Credential Access";

fn success_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\[(?P<port>\d+)\]\[(?P<service>[^\]]+)\]\s+host:\s+(?P<host>\S+)\s+login:\s+(?P<login>\S+)\s+password:\s+(?P<password>\S+)",
        )
        .unwrap()
    })
}

fn failed_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\[STATUS\].*?(\d+)\s+valid\s+password").unwrap())
}

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+\.[\w]+)").unwrap())
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let mut stats = ParseStats::new("hydra-text");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut found_success = false;
    let timestamp = now_utc();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            stats.lines_ignored += 1;
            continue;
        }
        stats.lines_total += 1;

        if let Some(cap) = success_re().captures(line) {
            let port: i64 = cap["port"]
                .parse()
                .map_err(|_| "invalid port in hydra line".to_string())?;
            let service = cap["service"].to_string();
            let host = cap["host"].to_string();
            let login = cap["login"].to_string();
            let password = cap["password"].to_string();

            let description =
                format!("Valid credential found on {host}:{port} [{service}] — login: {login}");
            let raw = json!({
                "host": host,
                "port": port,
                "service": service,
                "login": login,
                "password": password,
                "source_file": abs_path,
            });

            let mut event = RedSecEvent::new("hydra", "login_success", "critical", &host, &description);
            event.timestamp = timestamp;
            event.port = Some(port);
            event.protocol = Some(service.clone());
            event.raw = raw;
            event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
            event.mitre_tactic = Some(MITRE_TACTIC.to_string());
            event.tags = vec![
                "brute-force".to_string(),
                "credential-access".to_string(),
                service,
            ];
            events.push(event);
            found_success = true;
            continue;
        }

        if let Some(cap) = failed_re().captures(line) {
            let valid = cap[1].parse::<i64>().unwrap_or(-1);
            if valid == 0 && !found_success {
                let host = host_re()
                    .captures(line)
                    .map(|c| c[1].to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let description =
                    format!("Brute-force attempt recorded (no valid credentials found) on {host}");
                let raw = json!({
                    "status_line": line,
                    "source_file": abs_path,
                });
                let mut event = RedSecEvent::new("hydra", "login_failed", "low", &host, &description);
                event.timestamp = timestamp;
                event.raw = raw;
                event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
                event.mitre_tactic = Some(MITRE_TACTIC.to_string());
                event.tags = vec!["brute-force".to_string(), "credential-access".to_string()];
                events.push(event);
                continue;
            }
        }

        // Progress / banner lines (e.g. "Hydra v9.5 (c) 2022 by van Hauser/THC").
        if line.starts_with("Hydra ")
            || line.starts_with("[DATA]")
            || line.starts_with("[INFORMATION]")
            || line.starts_with("[WARNING]")
            || line.starts_with("[ERROR]")
            || line.starts_with("[STATUS]")
        {
            stats.lines_ignored += 1;
            continue;
        }
        stats.record_unparsed(line);
    }

    Ok(ParseOutcome { events, stats })
}
