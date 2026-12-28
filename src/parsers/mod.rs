//! Tool-output parsers: each normalizes one tool's output into RedSecEvents.
//!
//! Every parser exposes `parse(path)` (events only) and `parse_with_stats(path)`
//! which additionally reports how many input lines could not be interpreted —
//! silent parse loss is the main failure mode when a tool changes its output
//! format, so the CLI surfaces these counters as warnings.

pub mod bloodhound;
pub mod certipy;
pub mod cobaltstrike;
pub mod crackmapexec;
pub mod evilwinrm;
pub mod feroxbuster;
pub mod ffuf;
pub mod gobuster;
pub mod hydra;
pub mod impacket;
pub mod kerbrute;
pub mod masscan;
pub mod metasploit;
pub mod naabu;
pub mod nikto;
pub mod nmap;
pub mod nuclei;
pub mod responder;
pub mod rubeus;
pub mod sliver;
pub mod sqlmap;
pub mod subfinder;

use std::path::Path;

use crate::models::event::RedSecEvent;

/// Diagnostics collected while parsing one file.
#[derive(Clone, Debug, Default)]
pub struct ParseStats {
    /// Parser / format name, e.g. "nuclei-jsonl".
    pub format: String,
    /// Format version if the input advertises one.
    pub format_version: Option<String>,
    /// Non-empty lines / records seen.
    pub lines_total: usize,
    /// Lines intentionally ignored (comments, progress banners, metadata).
    pub lines_ignored: usize,
    /// Lines / records that looked like data but could not be interpreted.
    pub unparsed: usize,
    /// First few unparsed lines (truncated) for the warning message.
    pub unparsed_samples: Vec<String>,
}

impl ParseStats {
    pub fn new(format: &str) -> Self {
        ParseStats {
            format: format.to_string(),
            ..Default::default()
        }
    }

    /// Record an unparsed line; keeps up to 5 truncated samples.
    pub fn record_unparsed(&mut self, line: &str) {
        self.unparsed += 1;
        if self.unparsed_samples.len() < 5 {
            let trimmed = line.trim();
            let mut sample: String = trimmed.chars().take(160).collect();
            if trimmed.chars().count() > 160 {
                sample.push('…');
            }
            self.unparsed_samples.push(sample);
        }
    }

    pub fn unparsed_summary(&self) -> String {
        if self.unparsed == 0 {
            return String::new();
        }
        let sample = self
            .unparsed_samples
            .first()
            .map(|s| format!(" — e.g. {s:?}"))
            .unwrap_or_default();
        format!("{} unparsed line(s){sample}", self.unparsed)
    }
}

/// Parser result: normalized events plus diagnostics.
#[derive(Clone, Debug)]
pub struct ParseOutcome {
    pub events: Vec<RedSecEvent>,
    pub stats: ParseStats,
}

impl ParseOutcome {
    pub fn into_events(self) -> Vec<RedSecEvent> {
        self.events
    }
}

/// Check that a file exists and is a regular file.
pub fn validate_file(file_path: &str) -> Result<(), String> {
    if !Path::new(file_path).is_file() {
        return Err(format!("Parser input not found: {file_path}"));
    }
    Ok(())
}

/// Read a text file strictly as UTF-8, with Python-style universal-newline
/// normalization (\r\n and lone \r -> \n).
pub fn read_text_strict(file_path: &str) -> Result<String, String> {
    let bytes = std::fs::read(file_path).map_err(|e| format!("{e}"))?;
    let text = String::from_utf8(bytes).map_err(|_| format!("'utf-8' codec can't decode {file_path}"))?;
    Ok(crate::util::normalize_newlines(text))
}

/// Read a text file with lossy UTF-8 decoding (Python errors="replace").
pub fn read_text_lossy(file_path: &str) -> Result<String, String> {
    let bytes = std::fs::read(file_path).map_err(|e| format!("{e}"))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(crate::util::normalize_newlines(text))
}

/// Strip a leading `http://` / `https://` scheme.
pub(crate) fn strip_scheme(s: &str) -> &str {
    if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        r
    } else {
        s
    }
}

/// Extract a hostname from a URL-ish string (`https://host:port/path`).
pub(crate) fn host_from_url(s: &str) -> String {
    let rest = strip_scheme(s.trim());
    let hostport = rest.split('/').next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    if hostport.starts_with('[') {
        if let Some(end) = hostport.find(']') {
            return hostport[1..end].to_string();
        }
    }
    hostport.split(':').next().unwrap_or("").to_lowercase()
}
