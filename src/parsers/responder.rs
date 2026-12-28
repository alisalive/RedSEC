//! Responder log parser (LLMNR / NBT-NS / mDNS poisoning and NTLMv1/v2 capture).
//!
//! Recognised lines:
//! `[*] [LLMNR] Poisoned answer sent to 10.0.0.5 for name fileshare`
//! `[SMB] NTLMv2-SSP Client   : 10.0.0.5`
//! `[SMB] NTLMv2-SSP Username : CORP\jdoe`
//! `[SMB] NTLMv2-SSP Hash     : jdoe::CORP:1122...:AABB...:0101...`

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\[(?P<proto>[A-Za-z0-9\-]+)\]\s+(?P<kind>NTLMv[12]-(?:SSP|HTTP)[^:]*?)\s+(?P<field>Client|Username|Hash)\s*:\s*(?P<val>.+)$").unwrap()
    })
}

fn poison_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\[\*\]\s+\[(?P<proto>[A-Za-z0-9\-]+)\]\s+(?:Poisoned answer sent to\s+(?P<ip>\S+)\s+for name\s+(?P<name>\S+)|Listening for events|Exiting\.\.\.)").unwrap()
    })
}

struct Pending {
    client: Option<String>,
    username: Option<String>,
    proto: String,
    kind: String,
}

impl Pending {
    fn new() -> Self {
        Pending {
            client: None,
            username: None,
            proto: "smb".to_string(),
            kind: "NTLMv2-SSP".to_string(),
        }
    }
    fn is_empty(&self) -> bool {
        self.client.is_none() && self.username.is_none()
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
    let mut stats = ParseStats::new("responder-log");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut pending = Pending::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines_total += 1;

        if let Some(cap) = field_re().captures(line) {
            let kind = cap["kind"].to_string();
            let field = &cap["field"];
            let val = cap["val"].trim().to_string();
            pending.proto = cap["proto"].to_ascii_lowercase();
            pending.kind = kind;
            match field {
                "Client" => {
                    pending.client = Some(val);
                    continue;
                }
                "Username" => {
                    pending.username = Some(val);
                    continue;
                }
                "Hash" => {
                    // Complete record — emit the capture event.
                    let client = pending
                        .client
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string());
                    let username = pending
                        .username
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string());
                    let description = format!(
                        "{} hash captured from {} (client {}) via {}",
                        pending.kind,
                        username,
                        client,
                        pending.proto.to_uppercase()
                    );
                    let raw = json!({
                        "protocol": pending.proto,
                        "kind": pending.kind,
                        "client": client,
                        "username": username,
                        "hash": val,
                        "source_file": abs_path,
                    });
                    let mut event = RedSecEvent::new(
                        "responder",
                        "hash_captured",
                        "high",
                        &client,
                        &description,
                    );
                    event.timestamp = ts;
                    event.protocol = Some(pending.proto.clone());
                    event.raw = raw;
                    event.user = Some(username);
                    event.tags = vec![
                        "ntlm-capture".to_string(),
                        "responder".to_string(),
                        "ad".to_string(),
                    ];
                    events.push(event);
                    pending = Pending::new();
                    continue;
                }
                _ => {}
            }
        }

        if poison_re().is_match(line) {
            stats.lines_ignored += 1;
            continue;
        }

        if line.starts_with("[*]") || line.starts_with("[+]") || line.starts_with("[-]") {
            stats.lines_ignored += 1;
            continue;
        }
        stats.record_unparsed(line);
    }

    // Incomplete records (Client/Username without Hash) are surfaced as
    // unparsed so truncated logs are visible.
    if !pending.is_empty() && pending.client.is_some() {
        stats.record_unparsed("incomplete NTLM capture record (missing Hash line)");
    }

    Ok(ParseOutcome { events, stats })
}
