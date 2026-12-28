//! ArcSight Common Event Format (CEF) exporter.
//!
//! Format: `CEF:0|RedSEC|RedSEC|<ver>|<event_type>|<description>|<sev>|<ext>`

use crate::exporters::{chain_name_for, write_text};
use crate::models::chain::AttackChain;
use crate::models::event::RedSecEvent;
use crate::VERSION;

/// CEF severity (0-10) for RedSEC severities.
pub fn cef_severity(sev: &str) -> i64 {
    match sev.to_ascii_lowercase().as_str() {
        "info" => 1,
        "low" => 3,
        "medium" => 5,
        "high" => 8,
        "critical" => 10,
        _ => 1,
    }
}

/// Escape a CEF header field: backslash and pipe.
pub fn escape_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

/// Escape a CEF extension value: backslash, equals, newline.
pub fn escape_ext(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Render one CEF line.
pub fn event_line(event: &RedSecEvent, chains: &[AttackChain]) -> String {
    let header = format!(
        "CEF:0|RedSEC|RedSEC|{}|{}|{}|{}|",
        VERSION,
        escape_header(&event.event_type),
        escape_header(&event.description),
        cef_severity(&event.severity)
    );
    let mut ext: Vec<String> = Vec::new();
    ext.push(format!("rt={}", event.timestamp.timestamp_millis()));
    ext.push(format!("dhost={}", escape_ext(&event.target)));
    if let Some(port) = event.port {
        ext.push(format!("dpt={port}"));
    }
    if let Some(ip) = &event.source_ip {
        ext.push(format!("src={}", escape_ext(ip)));
    }
    if let Some(proto) = &event.protocol {
        ext.push(format!("app={}", escape_ext(proto)));
    }
    if let Some(user) = &event.user {
        ext.push(format!("suser={}", escape_ext(user)));
    }
    if let Some(tid) = &event.mitre_technique {
        ext.push(format!("cs1Label=MitreTechnique cs1={}", escape_ext(tid)));
    }
    if let Some(tactic) = &event.mitre_tactic {
        ext.push(format!("cs2Label=Tactic cs2={}", escape_ext(tactic)));
    }
    ext.push(format!("cs3Label=Tool cs3={}", escape_ext(&event.tool)));
    if let Some(risk) = event.detection_risk {
        ext.push(format!("cs4Label=DetectionRisk cs4={risk:.4}"));
    }
    ext.push(format!(
        "cs5Label=Chain cs5={}",
        escape_ext(chain_name_for(chains, event))
    ));
    ext.push(format!("cs6Label=EventType cs6={}", escape_ext(&event.event_type)));
    ext.push(format!("msg={}", escape_ext(&event.description)));
    format!("{header}{}", ext.join(" "))
}

/// Render all events as CEF lines.
pub fn render(events: &[RedSecEvent], chains: &[AttackChain]) -> String {
    let mut out = String::new();
    for event in events {
        out.push_str(&event_line(event, chains));
        out.push('\n');
    }
    out
}

/// Write CEF lines to a file.
pub fn export(events: &[RedSecEvent], chains: &[AttackChain], output_path: &str) -> Result<String, String> {
    write_text(output_path, &render(events, chains))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cef_escapes_pipes_and_equals() {
        let mut e = RedSecEvent::new("nuclei", "vuln_found", "high", "10.0.0.1", "a|b=c\\d\ne");
        e.port = Some(443);
        e.mitre_technique = Some("T1190".into());
        e.mitre_tactic = Some("Initial Access".into());
        let line = event_line(&e, &[]);
        assert!(line.starts_with("CEF:0|RedSEC|RedSEC|2.0.0|vuln_found|a\\|b=c\\\\d e|8|"));
        assert!(line.contains("dpt=443"));
        assert!(line.contains("cs1=T1190"));
        assert!(line.contains("msg=a|b\\=c\\\\d\\ne"));
        assert!(!line.contains('\n'));
    }
}
