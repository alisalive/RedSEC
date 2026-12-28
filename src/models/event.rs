//! Normalized event schema for RedSEC.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use uuid::Uuid;

pub const TOOL_NAMES: [&str; 24] = [
    // original set
    "nmap",
    "subfinder",
    "ffuf",
    "feroxbuster",
    "nuclei",
    "sqlmap",
    "hydra",
    "metasploit",
    "impacket",
    "redsec",
    // added in v2: AD / internal / C2 tooling
    "crackmapexec",
    "netexec",
    "responder",
    "bloodhound",
    "certipy",
    "rubeus",
    "evilwinrm",
    "kerbrute",
    "gobuster",
    "nikto",
    "masscan",
    "naabu",
    "cobaltstrike",
    "sliver",
];

pub const EVENT_TYPES: [&str; 22] = [
    // original set
    "port_scan",
    "subdomain_found",
    "dir_found",
    "vuln_found",
    "sqli_found",
    "login_success",
    "login_failed",
    "exploit_success",
    "lateral_movement",
    "credential_dumped",
    // added in v2
    "host_found",
    "account_found",
    "share_found",
    "hash_captured",
    "kerberoast",
    "asrep_roast",
    "dcsync",
    "certificate_found",
    "session_found",
    "c2_checkin",
    "command_exec",
    "persistence",
];

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// Severity rank used for comparisons and chain promotion.
pub fn severity_rank(s: &str) -> i32 {
    match s {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

pub fn is_valid_event_type(s: &str) -> bool {
    EVENT_TYPES.contains(&s)
}

pub fn is_valid_tool(s: &str) -> bool {
    TOOL_NAMES.contains(&s)
}

pub fn new_uuid() -> String {
    Uuid::new_v4().to_string()
}

fn empty_raw() -> Value {
    Value::Object(Map::new())
}

/// Serialize/deserialize a UTC datetime using Python's `datetime.isoformat()`
/// representation (`+00:00` suffix, microseconds only when non-zero).
pub mod py_datetime {
    use super::*;
    use crate::util::{iso_py, parse_iso};

    pub fn serialize<S: Serializer>(dt: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&iso_py(dt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        let s = String::deserialize(d)?;
        parse_iso(&s).ok_or_else(|| serde::de::Error::custom(format!("invalid datetime: {s}")))
    }
}

/// Normalized event produced by any RedSEC parser.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RedSecEvent {
    #[serde(default)]
    pub id: String,
    pub tool: String,
    pub event_type: String,
    pub severity: String,
    #[serde(with = "py_datetime")]
    pub timestamp: DateTime<Utc>,
    pub target: String,
    #[serde(default)]
    pub port: Option<i64>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub description: String,
    #[serde(default = "empty_raw")]
    pub raw: Value,
    #[serde(default)]
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub mitre_tactic: Option<String>,
    #[serde(default)]
    pub detection_risk: Option<f64>,
    #[serde(default)]
    pub tags: Vec<String>,
    // ── v2 fields (omitted from JSON when unset so legacy output is unchanged) ──
    /// All ATT&CK tactics for the technique (multi-tactic aware).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_tactics: Vec<String>,
    /// ATT&CK technique display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique_name: Option<String>,
    /// Account / user involved in the activity, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Source IP of the activity (attacker / relay host), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    /// Expected telemetry source a defender needs to observe this event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_source: Option<String>,
    /// Open breakdown of the detection-risk score (base / tool / port deltas).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_factors: Vec<String>,
}

impl PartialEq for RedSecEvent {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.tool == other.tool
            && self.event_type == other.event_type
            && self.severity == other.severity
            && self.timestamp == other.timestamp
            && self.target == other.target
            && self.port == other.port
            && self.protocol == other.protocol
            && self.description == other.description
            && self.raw == other.raw
            && self.mitre_technique == other.mitre_technique
            && self.mitre_tactic == other.mitre_tactic
            && self.detection_risk == other.detection_risk
            && self.tags == other.tags
            && self.mitre_tactics == other.mitre_tactics
            && self.mitre_technique_name == other.mitre_technique_name
            && self.user == other.user
            && self.source_ip == other.source_ip
            && self.log_source == other.log_source
            && self.risk_factors == other.risk_factors
    }
}

impl RedSecEvent {
    /// Create a new event with an auto-generated UUID and current UTC timestamp.
    pub fn new(tool: &str, event_type: &str, severity: &str, target: &str, description: &str) -> Self {
        Self {
            id: new_uuid(),
            tool: tool.to_string(),
            event_type: event_type.to_string(),
            severity: severity.to_string(),
            timestamp: crate::util::now_utc(),
            target: target.to_string(),
            port: None,
            protocol: None,
            description: description.to_string(),
            raw: empty_raw(),
            mitre_technique: None,
            mitre_tactic: None,
            detection_risk: None,
            tags: Vec::new(),
            mitre_tactics: Vec::new(),
            mitre_technique_name: None,
            user: None,
            source_ip: None,
            log_source: None,
            risk_factors: Vec::new(),
        }
    }

    /// SEC-compatible log line: `TIMESTAMP TOOL EVENT_TYPE TARGET DESCRIPTION`.
    ///
    /// Every field is flattened to a single line so hostile tool output cannot
    /// inject extra lines into SEC log files.
    pub fn to_sec_line(&self) -> String {
        fn one_line(s: &str) -> String {
            s.replace('\n', " ").replace('\r', "")
        }
        let ts = crate::util::iso_sec_z(&self.timestamp);
        let description_safe = one_line(&self.description);
        format!(
            "{ts} {} {} {} {description_safe}",
            one_line(&self.tool),
            one_line(&self.event_type),
            one_line(&self.target)
        )
    }

    /// Technique ids as a list (0 or 1 entries) for array-shaped exporters.
    pub fn mitre_techniques_list(&self) -> Vec<String> {
        self.mitre_technique
            .iter()
            .filter(|t| !t.is_empty())
            .cloned()
            .collect()
    }

    /// Stable content fingerprint (tool, type, target, port, description,
    /// technique) used for cross-run dedupe/state. Independent of id/timestamp.
    pub fn fingerprint(&self) -> String {
        let material = format!(
            "{}|{}|{}|{}|{}|{}",
            self.tool,
            self.event_type,
            self.target,
            self.port.map(|p| p.to_string()).unwrap_or_default(),
            self.description,
            self.mitre_technique.clone().unwrap_or_default()
        );
        crate::util::fnv1a64_hex(material.as_bytes())
    }
}
