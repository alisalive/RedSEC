//! RedSEC — red team log aggregation, correlation and SEC export tool.
//!
//! Memory-safe Rust rewrite of the original Python tool. Parses tool output
//! files, enriches events with MITRE ATT&CK data, scores detection risk,
//! correlates events into attack chains and exports SEC rules / HTML / JSON.

#![forbid(unsafe_code)]

pub mod correlation;
pub mod exporters;
pub mod mitre;
pub mod models;
pub mod parsers;
pub mod redact;
pub mod scoring;
pub mod smart_correlation;
pub mod state;
pub mod tail;
pub mod telemetry;
pub mod util;

pub const VERSION: &str = "2.0.0";
pub const JSON_SCHEMA_VERSION: u32 = 2;
pub const AUTHOR: &str = "alisalive";
pub const SEC_REFERENCE: &str = "https://github.com/simple-evcorr/sec";
