//! Evil-WinRM console log parser.
//!
//! Recognised lines:
//! `Info: Establishing connection to remote endpoint`
//! `*Evil-WinRM* PS C:\Users\admin> whoami`
//! and URL banners containing `http://host:5985/wsman`.

use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_lossy, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

fn prompt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\*Evil-WinRM\*\s+PS\s+[^>]*>\s*(?P<cmd>.*)$").unwrap())
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https?://(?P<host>[^/:\s]+)(?::(?P<port>\d+))?").unwrap())
}

struct State {
    session_emitted: bool,
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_lossy(file_path)?;
    let abs_path = abspath(file_path);
    let ts = now_utc();
    let mut stats = ParseStats::new("evilwinrm-log");
    let mut events: Vec<RedSecEvent> = Vec::new();
    let mut state = State { session_emitted: false };
    let mut target = String::from("unknown");
    let mut port: i64 = 5985;

    fn emit_session(
        events: &mut Vec<RedSecEvent>,
        target: &str,
        port: i64,
        abs_path: &str,
        ts: chrono::DateTime<chrono::Utc>,
    ) {
        let description = format!("Evil-WinRM session established on {target}:{port} (WinRM)");
        let raw = json!({ "target": target, "port": port, "source_file": abs_path });
        let mut event = RedSecEvent::new("evilwinrm", "lateral_movement", "high", target, &description);
        event.timestamp = ts;
        event.port = Some(port);
        event.protocol = Some("winrm".to_string());
        event.raw = raw;
        event.tags = vec![
            "winrm".to_string(),
            "lateral-movement".to_string(),
            "evilwinrm".to_string(),
        ];
        events.push(event);
    }

    for line in text.lines() {
        let raw_line = line.trim_end();
        if raw_line.trim().is_empty() {
            continue;
        }
        stats.lines_total += 1;
        let trimmed = raw_line.trim();

        if let Some(cap) = url_re().captures(trimmed) {
            target = cap["host"].to_ascii_lowercase();
            if let Some(p) = cap.name("port").and_then(|m| m.as_str().parse::<i64>().ok()) {
                port = p;
            }
        }

        if trimmed.starts_with("Info: Establishing connection") {
            emit_session(&mut events, &target, port, &abs_path, ts);
            state.session_emitted = true;
            continue;
        }

        if let Some(cap) = prompt_re().captures(trimmed) {
            if !state.session_emitted {
                emit_session(&mut events, &target, port, &abs_path, ts);
                state.session_emitted = true;
            }
            let cmd = cap["cmd"].trim();
            if !cmd.is_empty() {
                let description = format!("Remote command via Evil-WinRM on {target}: {cmd}");
                let raw = json!({ "command": cmd, "target": target, "port": port, "source_file": abs_path });
                let mut event =
                    RedSecEvent::new("evilwinrm", "command_exec", "medium", &target, &description);
                event.timestamp = ts;
                event.port = Some(port);
                event.protocol = Some("winrm".to_string());
                event.raw = raw;
                event.tags = vec!["winrm".to_string(), "execution".to_string()];
                events.push(event);
            }
            continue;
        }

        if trimmed.starts_with("Evil-WinRM")
            || trimmed.starts_with("Info:")
            || trimmed.starts_with("Warning:")
            || trimmed.starts_with("Error:")
        {
            stats.lines_ignored += 1;
            continue;
        }
        // Command output lines are expected noise in a console transcript.
        stats.lines_ignored += 1;
    }

    Ok(ParseOutcome { events, stats })
}
