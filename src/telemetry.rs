//! Telemetry hints: which log source a defender needs to observe an event,
//! plus mappings used by the ECS / Sigma exporters.

/// Human-readable telemetry a SOC needs in order to see this event type.
pub fn suggested_log_source(event_type: &str) -> &'static str {
    match event_type {
        "port_scan" => "Firewall / Zeek conn.log / IDS (T1046 scan signatures)",
        "subdomain_found" => "Passive DNS / certificate transparency logs",
        "dir_found" => "Web server access log (+ WAF) — HTTP 404 burst",
        "vuln_found" | "sqli_found" | "exploit_success" => "Web server access log + WAF + EDR",
        "login_failed" => "Windows Security 4625 / Linux auth.log / sshd",
        "login_success" => "Windows Security 4624 / Linux auth.log",
        "lateral_movement" => "Windows Security 4624 (logon type 3/10) / Sysmon 3 / 5140",
        "credential_dumped" => "Sysmon 10 (LSASS access) / Windows 4662 / 4663 / EDR",
        "host_found" => "DNS / mDNS / NBNS / Zeek conn.log / ARP",
        "account_found" => "Directory service logs (LDAP 1644) / Kerberos 4768",
        "share_found" => "Windows Security 5140 / 5145 (SMB share access)",
        "hash_captured" => "IDS (LLMNR/NBT-NS/mDNS poisoning) / DNS server log / Zeek",
        "kerberoast" => "Windows Security 4769 (Kerberos TGS) with RC4 encryption",
        "asrep_roast" => "Windows Security 4768 (AS-REQ, preauth not required)",
        "dcsync" => "Windows Security 4662 (DS-Replication) / Directory Service Access",
        "certificate_found" => "AD CS logs 4886/4887/4899 / certsrv logs",
        "session_found" => "Windows Security 4624 / LDAP queries / Sysmon 3",
        "c2_checkin" => "Proxy / DNS / firewall logs / Zeek http.log, ssl.log",
        "command_exec" => "Sysmon 1 / Windows 4688 / auditd execve",
        "persistence" => "Sysmon 13/11 / Windows 4698 / auditd / cron logs",
        _ => "Generic SIEM telemetry",
    }
}

/// Elastic Common Schema `event.category` value for an event type.
pub fn ecs_category(event_type: &str) -> &'static str {
    match event_type {
        "login_failed" | "login_success" => "authentication",
        "kerberoast" | "asrep_roast" | "dcsync" | "account_found" | "certificate_found"
        | "credential_dumped" => "iam",
        "port_scan" | "host_found" | "hash_captured" | "c2_checkin" | "lateral_movement"
        | "session_found" | "share_found" | "subdomain_found" => "network",
        "dir_found" | "vuln_found" | "sqli_found" => "web",
        "exploit_success" => "intrusion_detection",
        "command_exec" => "process",
        "persistence" => "configuration",
        _ => "host",
    }
}

/// Sigma logsource mapping for an event type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigmaLogsource {
    pub product: Option<&'static str>,
    pub category: Option<&'static str>,
    pub service: Option<&'static str>,
}

/// Suggested Sigma `logsource` for an event type.
pub fn sigma_logsource(event_type: &str) -> SigmaLogsource {
    const WIN_SEC: SigmaLogsource = SigmaLogsource {
        product: Some("windows"),
        category: None,
        service: Some("security"),
    };
    match event_type {
        "login_failed" | "login_success" | "kerberoast" | "asrep_roast" | "dcsync"
        | "certificate_found" | "credential_dumped" | "share_found" | "session_found"
        | "persistence" => WIN_SEC,
        "account_found" => WIN_SEC,
        "port_scan" | "c2_checkin" | "lateral_movement" | "host_found" | "hash_captured" => {
            SigmaLogsource {
                product: None,
                category: Some("network_connection"),
                service: None,
            }
        }
        "dir_found" | "vuln_found" | "sqli_found" | "exploit_success" => SigmaLogsource {
            product: None,
            category: Some("webserver"),
            service: None,
        },
        "command_exec" => SigmaLogsource {
            product: None,
            category: Some("process_creation"),
            service: None,
        },
        "subdomain_found" => SigmaLogsource {
            product: None,
            category: Some("dns"),
            service: None,
        },
        _ => SigmaLogsource {
            product: None,
            category: Some("network_connection"),
            service: None,
        },
    }
}
