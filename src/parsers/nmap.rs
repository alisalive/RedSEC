//! Nmap XML output parser for RedSEC.

use chrono::{DateTime, TimeZone, Utc};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde_json::json;

use crate::models::event::RedSecEvent;
use crate::parsers::{read_text_strict, validate_file, ParseOutcome, ParseStats};
use crate::util::{abspath, now_utc};

const MITRE_TECHNIQUE: &str = "T1046";
const MITRE_TACTIC: &str = "Discovery";

/// Maximum XML element nesting depth accepted (guards against stack exhaustion).
const MAX_XML_DEPTH: usize = 256;

#[derive(Debug, Clone)]
struct XmlNode {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn make_node(e: &quick_xml::events::BytesStart) -> Result<XmlNode, String> {
    let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let mut attrs = Vec::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|err| err.to_string())?;
        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let value = attr
            .unescape_value()
            .map_err(|err| err.to_string())?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(XmlNode {
        name,
        attrs,
        children: Vec::new(),
    })
}

fn push_node(stack: &mut [XmlNode], root: &mut Option<XmlNode>, node: XmlNode) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else if root.is_none() {
        *root = Some(node);
    }
}

fn parse_xml(text: &str) -> Result<XmlNode, String> {
    let mut reader = Reader::from_str(text);
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err("XML nesting too deep".to_string());
                }
                let node = make_node(&e)?;
                stack.push(node);
            }
            Ok(Event::Empty(e)) => {
                let node = make_node(&e)?;
                push_node(&mut stack, &mut root, node);
            }
            Ok(Event::End(_)) => {
                let node = stack.pop().ok_or_else(|| "unexpected end tag".to_string())?;
                push_node(&mut stack, &mut root, node);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    root.ok_or_else(|| "empty XML document".to_string())
}

fn parse_scan_time(root: &XmlNode) -> DateTime<Utc> {
    if let Some(start_attr) = root.attr("start") {
        if !start_attr.is_empty() && start_attr.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(secs) = start_attr.parse::<i64>() {
                if let Some(dt) = Utc.timestamp_opt(secs, 0).single() {
                    return dt;
                }
            }
        }
    }
    now_utc()
}

fn extract_target(host: &XmlNode) -> Option<String> {
    // Address preference order: ipv4, ipv6, mac.
    for addr_type in ["ipv4", "ipv6", "mac"] {
        for addr_el in host.children.iter().filter(|c| c.name == "address") {
            if addr_el.attr("addrtype") == Some(addr_type) {
                // Python returns addr_el.get("addr") directly (could be None).
                return addr_el.attr("addr").map(|s| s.to_string());
            }
        }
    }
    // Fall back to first hostname.
    let first_hostname = host
        .children
        .iter()
        .filter(|c| c.name == "hostnames")
        .flat_map(|h| h.children.iter())
        .find(|c| c.name == "hostname");
    if let Some(hostname_el) = first_hostname {
        return hostname_el.attr("name").map(|s| s.to_string());
    }
    None
}

/// Extract service name and version string from a `<port>` element.
fn extract_service(port_el: &XmlNode) -> (Option<String>, Option<String>) {
    let Some(service_el) = port_el.children.iter().find(|c| c.name == "service") else {
        return (None, None);
    };
    let name = service_el
        .attr("name")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let parts: Vec<&str> = ["product", "version", "extrainfo"]
        .iter()
        .filter_map(|k| service_el.attr(k))
        .filter(|s| !s.is_empty())
        .collect();
    let version = if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    };
    (name, version)
}

fn build_description(
    target: &str,
    port: i64,
    protocol: &str,
    service: Option<&str>,
    version: Option<&str>,
) -> String {
    let mut base = format!("Open {} port {port} on {target}", protocol.to_uppercase());
    if let Some(service) = service {
        base.push_str(&format!(" ({service}"));
        if let Some(version) = version {
            base.push_str(&format!(" {version}"));
        }
        base.push(')');
    }
    base
}

fn port_to_event(
    port_el: &XmlNode,
    target: &str,
    scan_ts: DateTime<Utc>,
    source_file: &str,
    tool: &str,
) -> Result<Option<RedSecEvent>, String> {
    let state_el = port_el.children.iter().find(|c| c.name == "state");
    let is_open = state_el
        .and_then(|s| s.attr("state"))
        .map(|s| s == "open")
        .unwrap_or(false);
    if !is_open {
        return Ok(None);
    }

    let portid_str = port_el.attr("portid").unwrap_or("0");
    let port_num: i64 = portid_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid portid '{portid_str}'"))?;
    let protocol = port_el.attr("protocol").unwrap_or("tcp").to_lowercase();

    let (service_name, service_version) = extract_service(port_el);
    let description = build_description(
        target,
        port_num,
        &protocol,
        service_name.as_deref(),
        service_version.as_deref(),
    );

    let raw = json!({
        "portid": port_num,
        "protocol": protocol,
        "state": "open",
        "service": service_name,
        "version": service_version,
        "source_file": abspath(source_file),
    });

    let mut event = RedSecEvent::new(tool, "port_scan", "info", target, &description);
    event.timestamp = scan_ts;
    event.port = Some(port_num);
    event.protocol = Some(protocol);
    event.raw = raw;
    event.mitre_technique = Some(MITRE_TECHNIQUE.to_string());
    event.mitre_tactic = Some(MITRE_TACTIC.to_string());
    event.tags = vec!["port-scan".to_string(), "recon".to_string()];
    Ok(Some(event))
}

pub fn parse(file_path: &str) -> Result<Vec<RedSecEvent>, String> {
    Ok(parse_with_stats(file_path)?.events)
}

pub fn parse_with_stats(file_path: &str) -> Result<ParseOutcome, String> {
    validate_file(file_path)?;
    let text = read_text_strict(file_path)?;
    let root = parse_xml(&text).map_err(|_| format!("Malformed XML in nmap output: {file_path}"))?;
    if root.name != "nmaprun" {
        return Err(format!(
            "Not a valid nmap XML file (root tag '{}', expected 'nmaprun'): {file_path}",
            root.name
        ));
    }

    let scanner = root.attr("scanner").unwrap_or("nmap");
    let is_masscan = scanner.eq_ignore_ascii_case("masscan");
    let tool = if is_masscan { "masscan" } else { "nmap" };
    let mut stats = ParseStats::new(if is_masscan { "masscan-xml" } else { "nmap-xml" });
    stats.format_version = root.attr("version").map(|s| s.to_string());

    let scan_timestamp = parse_scan_time(&root);
    let mut events: Vec<RedSecEvent> = Vec::new();

    for host in root.children.iter().filter(|c| c.name == "host") {
        stats.lines_total += 1;
        let Some(target) = extract_target(host) else {
            stats.record_unparsed(&format!("host element without address ({tool})"));
            continue;
        };
        for ports in host.children.iter().filter(|c| c.name == "ports") {
            for port_el in ports.children.iter().filter(|c| c.name == "port") {
                match port_to_event(port_el, &target, scan_timestamp, file_path, tool) {
                    Ok(Some(event)) => events.push(event),
                    Ok(None) => {}
                    Err(err) => stats.record_unparsed(&err),
                }
            }
        }
    }

    Ok(ParseOutcome { events, stats })
}
