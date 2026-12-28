//! CrackMapExec / NetExec text output parser.
//!
//! Recognised line shape:
//! `SMB 10.0.0.1 445 DC01 [*] Windows 10 ... (name:DC01) (domain:CORP.LOCAL) ...`
//! `SMB 10.0.0.1 445 DC01 [+] CORP.LOCAL\user:pass (Pwn3d!)`
//! `SMB 10.0.0.1 445 DC01 [-] CORP.LOCAL\user:pass STATUS_LOGON_FAILURE`

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*(?P<proto>[A-Za-z0-9_]+)\s+(?P<ip>\S+)\s+(?P<port>\d+)\s+(?P<host>\S+)\s+\[(?P<tag>[*+\-!])\]\s*(?P<rest>.*)$").unwrap()
    })
}

fn cred_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // DOMAIN\user:pass (optional trailing status / "(Pwn3d!)")
        Regex::new(r"^(?P<cred>\S+?\\[^\s:]+:[^\s]+)\s*(?P<tail>.*)$").unwrap()
    })
}

fn domain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\(domain:([^)]+)\)").unwrap())
}

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\(name:([^)]+)\)").unwrap())
}

/// Split a `DOMAIN\user:pass` credential into (domain, user) without keeping
/// the password.
fn split_credential(cred: &str) -> (String, String) {
    let (domain, rest) = match cred.split_once('\\') {
        Some((d, r)) => (d.to_string(), r.to_string()),
        None => (String::new(), cred.to_string()),
    };
    let user = rest.split(':').next().unwrap_or("").to_string();
    (domain, user)
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    parse_with_tool(file_path, "crackmapexec")
}

/// Parse with an explicit tool label ("crackmapexec" or "netexec").
pub fn parse_with_tool(file_path: &str, tool: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();
    let mut stats = ParseStats::new(if tool == "netexec" {
        "netexec-text"
    } else {
        "crackmapexec-text"
    });
    let mut events: Vec<RedSecEvent> = Vec::new();

    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;
        let Some(cap) = line_re().captures(line) else {
            // Banner / progress lines.
            let t = line.trim();
            if t.starts_with('[') || t.contains("CME") || t.contains("NetExec") {
                stats.lines_ignored += 1;
            } else {
                stats.record_unparsed(t);
            }
            continue;
        };
        let proto = cap["proto"].to_ascii_lowercase();
        let ip = cap["ip"].to_string();
        let port: i64 = cap["port"].parse().unwrap_or(0);
        let host = cap["host"].to_string();
        let tag = &cap["tag"];
        let rest = cap["rest"].trim();

        match tag {
            "*" => {
                let domain = domain_re()
                    .captures(rest)
                    .map(|c| c[1].to_string())
                    .unwrap_or_default();
                let hostname = name_re()
                    .captures(rest)
                    .map(|c| c[1].to_string())
                    .unwrap_or_else(|| host.clone());
                let mut description = format!(
                    "{} host {} reachable at {}:{}",
                    proto.to_uppercase(),
                    hostname,
                    ip,
                    port
                );
                if !domain.is_empty() {
                    description.push_str(&format!(" — domain {domain}"));
                }
                let raw = json!({
                    "protocol": proto, "ip": ip, "port": port, "hostname": hostname,
                    "domain": domain, "banner": rest, "source_file": abs_path,
                });
                let mut event = RedSecEvent::new(tool, "host_found", "info", &ip, &description);
                event.timestamp = ts;
                event.port = Some(port);
                event.protocol = Some(proto.clone());
                event.raw = raw;
                event.tags = vec![
                    "smb".to_string(),
                    "enumeration".to_string(),
                    proto.clone(),
                ];
                events.push(event);
            }
            "+" | "!" => {
                let (cred, tail) = match cred_re().captures(rest) {
                    Some(c) => (c["cred"].to_string(), c["tail"].to_string()),
                    None => (rest.to_string(), String::new()),
                };
                let (domain, user) = split_credential(&cred);
                let pwned = rest.contains("Pwn3d!") || tag == "!";
                let mut description = format!(
                    "Valid credentials for {}\\{} on {}:{} ({})",
                    domain, user, ip, port, proto
                );
                if pwned {
                    description.push_str(" — admin access (Pwn3d!)");
                }
                let raw = json!({
                    "protocol": proto, "ip": ip, "port": port, "hostname": host,
                    "domain": domain, "username": user, "pwned": pwned,
                    "status": tail.trim(), "source_file": abs_path,
                });
                let mut event = RedSecEvent::new(
                    tool,
                    "login_success",
                    if pwned { "critical" } else { "high" },
                    &ip,
                    &description,
                );
                event.timestamp = ts;
                event.port = Some(port);
                event.protocol = Some(proto.clone());
                event.raw = raw;
                event.user = Some(if domain.is_empty() {
                    user
                } else {
                    format!("{domain}\\{user}")
                });
                let mut tags = vec![
                    "credential-access".to_string(),
                    "valid-account".to_string(),
                    proto.clone(),
                ];
                if pwned {
                    tags.push("admin-access".to_string());
                }
                event.tags = tags;
                events.push(event);
            }
            "-" => {
                let (cred, tail) = match cred_re().captures(rest) {
                    Some(c) => (c["cred"].to_string(), c["tail"].to_string()),
                    None => (rest.to_string(), String::new()),
                };
                let (domain, user) = split_credential(&cred);
                let status = tail.trim();
                let description = format!(
                    "Login failed for {}\\{} on {}:{} ({}){}",
                    domain,
                    user,
                    ip,
                    port,
                    proto,
                    if status.is_empty() {
                        String::new()
                    } else {
                        format!(" — {status}")
                    }
                );
                let raw = json!({
                    "protocol": proto, "ip": ip, "port": port, "hostname": host,
                    "domain": domain, "username": user, "status": status,
                    "source_file": abs_path,
                });
                let mut event =
                    RedSecEvent::new(tool, "login_failed", "low", &ip, &description);
                event.timestamp = ts;
                event.port = Some(port);
                event.protocol = Some(proto.clone());
                event.raw = raw;
                event.user = Some(if domain.is_empty() {
                    user
                } else {
                    format!("{domain}\\{user}")
                });
                event.tags = vec![
                    "brute-force".to_string(),
                    "credential-access".to_string(),
                    proto.clone(),
                ];
                events.push(event);
            }
            _ => stats.lines_ignored += 1,
        }
    }

    Ok(ParseOutcome { events, stats })
}
