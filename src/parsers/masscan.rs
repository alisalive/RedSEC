//! Masscan XML output parser — delegates to the nmap XML parser, which
//! detects `<nmaprun scanner="masscan">` and labels events with tool "masscan".

pub use crate::parsers::nmap::{parse, parse_with_stats};
