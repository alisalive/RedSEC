//! Correlation engine for RedSEC (v2).
//!
//! Loads YAML rule files and matches sequences of RedSecEvent instances into
//! AttackChain objects based on event_type ordering, time windows, optional
//! per-host grouping (`group_by`), per-condition occurrence thresholds
//! (`count`) and field predicates (`where`).
//!
//! v1 rules (plain event-type conditions, no group_by) keep their exact legacy
//! semantics; every v2 feature is opt-in per rule.

use chrono::Duration;
use regex::Regex;
use serde_yaml::Value as Y;
use std::path::Path;

use crate::mitre::mapper::MitreMapper;
use crate::models::chain::AttackChain;
use crate::models::event::{is_valid_event_type, severity_rank, RedSecEvent};

/// Built-in default rules (embedded at compile time).
pub const DEFAULT_RULES_YAML: &str = include_str!("rules/default.yaml");

const FILTER_FIELDS: [&str; 11] = [
    "target",
    "tool",
    "event_type",
    "port",
    "severity",
    "protocol",
    "description",
    "tags",
    "user",
    "source_ip",
    "mitre_technique",
];

const FILTER_OPS: [&str; 8] = ["eq", "ne", "in", "contains", "regex", "gte", "lte", "exists"];

fn severity_map(s: &str) -> Option<&'static str> {
    match s {
        "info" => Some("info"),
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "critical" => Some("critical"),
        _ => None,
    }
}

// ── Rule data structures ───────────────────────────────────────────────────────

/// A field predicate attached to a rule or condition.
#[derive(Clone, Debug)]
pub struct FieldFilter {
    pub field: String,
    pub op: String,
    pub value: String,
    pub values: Vec<String>,
    regex: Option<Regex>,
}

/// One step of a sequence rule: event type + occurrence count + predicates.
#[derive(Clone, Debug)]
pub struct Condition {
    pub event_type: String,
    pub count: i64,
    pub where_filters: Vec<FieldFilter>,
}

#[derive(Clone, Debug)]
pub struct SequenceRule {
    pub name: String,
    pub description: String,
    /// Event types in order (legacy view; mirrors `condition_specs`).
    pub conditions: Vec<String>,
    pub condition_specs: Vec<Condition>,
    pub window_seconds: i64,
    pub chain_name: String,
    pub severity: String,
    /// Optional grouping field (e.g. "target") — one chain per distinct value.
    pub group_by: Option<String>,
    pub where_filters: Vec<FieldFilter>,
    /// "from_start" (legacy: deadline = anchor + window) or "between"
    /// (rolling: each step must occur within window of the previous match).
    pub window_mode: String,
    /// Drop later chains whose event set is identical to an earlier chain.
    pub dedupe: bool,
}

#[derive(Clone, Debug)]
pub struct PairRule {
    pub name: String,
    pub description: String,
    pub first: String,
    pub second: String,
    pub window_seconds: i64,
    pub chain_name: String,
    pub severity: String,
    pub on_match: String,
    pub on_timeout: String,
    pub group_by: Option<String>,
    pub where_filters: Vec<FieldFilter>,
}

#[derive(Clone, Debug)]
pub struct ContextRule {
    pub name: String,
    pub description: String,
    pub trigger: String,
    pub context_field: String,
    pub match_type: String,
    pub window_seconds: i64,
    pub chain_name: String,
    pub severity: String,
    pub on_match: String,
    pub on_miss: String,
    pub where_filters: Vec<FieldFilter>,
}

#[derive(Clone, Debug)]
pub struct SyntheticRule {
    pub name: String,
    pub description: String,
    pub trigger: String,
    pub threshold: i64,
    pub window_seconds: i64,
    pub synthetic_event_type: String,
    pub synthetic_severity: String,
    pub chain_name: String,
    pub severity: String,
    pub message: String,
    pub group_by: Option<String>,
    pub where_filters: Vec<FieldFilter>,
}

#[derive(Clone, Debug)]
pub enum Rule {
    Sequence(SequenceRule),
    Pair(PairRule),
    Context(ContextRule),
    Synthetic(SyntheticRule),
}

// ── YAML helpers ───────────────────────────────────────────────────────────────

fn ymap_get<'a>(m: &'a serde_yaml::Mapping, key: &str) -> Option<&'a Y> {
    for (k, v) in m.iter() {
        if let Y::String(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

fn yaml_string(v: &Y) -> String {
    match v {
        Y::String(s) => s.clone(),
        Y::Number(n) => n.to_string(),
        Y::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Y::Null => "None".to_string(),
        other => format!("{other:?}"),
    }
}

fn yaml_int(v: &Y) -> Option<i64> {
    match v {
        Y::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Y::String(s) => s.trim().parse::<i64>().ok(),
        Y::Bool(b) => Some(if *b { 1 } else { 0 }),
        _ => None,
    }
}

fn yaml_bool(v: &Y) -> Option<bool> {
    match v {
        Y::Bool(b) => Some(*b),
        Y::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => Some(true),
            "false" | "no" | "0" => Some(false),
            _ => None,
        },
        Y::Number(n) => n.as_i64().map(|i| i != 0),
        _ => None,
    }
}

fn require<'a>(
    m: &'a serde_yaml::Mapping,
    field: &str,
    source: &str,
    kind: &str,
) -> Result<&'a Y, String> {
    ymap_get(m, field).ok_or_else(|| {
        format!("{kind} in {source} is missing required field '{field}'")
    })
}

fn parse_severity(v: &Y, name: &str, source: &str) -> Result<String, String> {
    let s = yaml_string(v).to_lowercase();
    severity_map(&s)
        .map(|x| x.to_string())
        .ok_or_else(|| format!("Rule '{name}' in {source}: unknown severity '{s}'."))
}

fn valid_event_type_or_err(
    v: &Y,
    name: &str,
    field: &str,
    source: &str,
) -> Result<String, String> {
    let s = yaml_string(v);
    if is_valid_event_type(&s) {
        Ok(s)
    } else {
        Err(format!(
            "Rule '{name}' in {source}: unknown event_type '{s}' for field '{field}'."
        ))
    }
}

/// Parse a `where:` predicate list.
fn parse_where(
    value: Option<&Y>,
    name: &str,
    source: &str,
) -> Result<Vec<FieldFilter>, String> {
    let Some(v) = value else {
        return Ok(Vec::new());
    };
    let Y::Sequence(items) = v else {
        return Err(format!(
            "Rule '{name}' in {source}: 'where' must be a list of predicates."
        ));
    };
    let mut out = Vec::new();
    for item in items {
        let Y::Mapping(map) = item else {
            return Err(format!(
                "Rule '{name}' in {source}: each 'where' entry must be a mapping."
            ));
        };
        let field = ymap_get(map, "field")
            .map(yaml_string)
            .ok_or_else(|| format!("Rule '{name}' in {source}: where entry missing 'field'."))?;
        if !FILTER_FIELDS.contains(&field.as_str()) {
            return Err(format!(
                "Rule '{name}' in {source}: unsupported where field '{field}'."
            ));
        }
        let op = ymap_get(map, "op")
            .map(yaml_string)
            .unwrap_or_else(|| "eq".to_string())
            .to_ascii_lowercase();
        if !FILTER_OPS.contains(&op.as_str()) {
            return Err(format!(
                "Rule '{name}' in {source}: unsupported where op '{op}'."
            ));
        }
        let value_v = ymap_get(map, "value")
            .ok_or_else(|| format!("Rule '{name}' in {source}: where entry missing 'value'."))?;
        let (single, values): (String, Vec<String>) = match value_v {
            Y::Sequence(seq) => {
                let values: Vec<String> = seq.iter().map(yaml_string).collect();
                let single = values.first().cloned().unwrap_or_default();
                (single, values)
            }
            other => {
                let single = yaml_string(other);
                (single.clone(), vec![single])
            }
        };
        if op == "in" && values.is_empty() {
            return Err(format!(
                "Rule '{name}' in {source}: 'in' filter needs at least one value."
            ));
        }
        if (op == "gte" || op == "lte")
            && !matches!(field.as_str(), "port" | "severity")
        {
            return Err(format!(
                "Rule '{name}' in {source}: op '{op}' only supports numeric/severity fields."
            ));
        }
        if op == "gte" || op == "lte" {
            if field == "port" && single.parse::<f64>().is_err() {
                return Err(format!(
                    "Rule '{name}' in {source}: where value '{single}' is not numeric."
                ));
            }
            if field == "severity" && severity_map(&single.to_lowercase()).is_none() {
                return Err(format!(
                    "Rule '{name}' in {source}: unknown severity '{single}' in where filter."
                ));
            }
        }
        let regex = if op == "regex" {
            Some(Regex::new(&single).map_err(|e| {
                format!("Rule '{name}' in {source}: invalid regex '{single}': {e}")
            })?)
        } else {
            None
        };
        out.push(FieldFilter {
            field,
            op,
            value: single,
            values,
            regex,
        });
    }
    Ok(out)
}

fn parse_group_by(
    map: &serde_yaml::Mapping,
    name: &str,
    source: &str,
) -> Result<Option<String>, String> {
    match ymap_get(map, "group_by") {
        None | Some(Y::Null) => Ok(None),
        Some(v) => {
            let field = yaml_string(v);
            if field.is_empty() || field == "none" {
                return Ok(None);
            }
            if !FILTER_FIELDS.contains(&field.as_str()) {
                return Err(format!(
                    "Rule '{name}' in {source}: unsupported group_by field '{field}'."
                ));
            }
            Ok(Some(field))
        }
    }
}

// ── Engine ─────────────────────────────────────────────────────────────────────

pub struct CorrelationEngine {
    pub rules: Vec<Rule>,
    mapper: MitreMapper,
}

impl CorrelationEngine {
    /// Create an engine and load rules from a directory.
    pub fn new(rules_dir: &str) -> Result<Self, String> {
        let mut engine = CorrelationEngine {
            rules: Vec::new(),
            mapper: MitreMapper,
        };
        engine.load_rules(rules_dir)?;
        Ok(engine)
    }

    /// Create an engine loaded with the built-in default rules.
    pub fn with_default_rules() -> Self {
        let mut engine = CorrelationEngine {
            rules: Vec::new(),
            mapper: MitreMapper,
        };
        if let Err(exc) = engine.load_yaml_str(DEFAULT_RULES_YAML, "<default rules>") {
            eprintln!("[CorrelationEngine] Warning: skipping default rules: {exc}");
        }
        engine
    }

    /// Load all `*.yaml` rule files from a directory. Bad files are skipped with
    /// a printed warning so one bad file does not block the others.
    pub fn load_rules(&mut self, rules_dir: &str) -> Result<(), String> {
        let dir = Path::new(rules_dir);
        if !dir.is_dir() {
            return Err(format!("Rules directory not found: {rules_dir}"));
        }

        self.rules.clear();
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map_err(|e| format!("{e}"))?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();

        for fname in names {
            if !fname.ends_with(".yaml") && !fname.ends_with(".yml") {
                continue;
            }
            let file_path = dir.join(&fname);
            if let Err(exc) = self.load_yaml_file(&file_path) {
                println!("[CorrelationEngine] Warning: skipping {fname}: {exc}");
            }
        }
        Ok(())
    }

    fn load_yaml_file(&mut self, file_path: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(file_path).map_err(|e| format!("{e}"))?;
        self.load_yaml_str(&text, &file_path.to_string_lossy())
    }

    fn load_yaml_str(&mut self, text: &str, source: &str) -> Result<(), String> {
        let data: Y = serde_yaml::from_str(text).map_err(|e| format!("{e}"))?;
        let Y::Mapping(map) = &data else {
            return Err(format!("Missing top-level 'rules' key in {source}"));
        };
        let Some(rules_val) = ymap_get(map, "rules") else {
            return Err(format!("Missing top-level 'rules' key in {source}"));
        };
        let Y::Sequence(entries) = rules_val else {
            return Err(format!("Missing top-level 'rules' key in {source}"));
        };

        let mut parsed: Vec<Rule> = Vec::new();
        for entry in entries {
            parsed.push(self.parse_rule_entry(entry, source)?);
        }
        self.rules.extend(parsed);
        Ok(())
    }

    fn parse_rule_entry(&self, entry: &Y, source: &str) -> Result<Rule, String> {
        let Y::Mapping(map) = entry else {
            return Err(format!("Invalid rule entry in {source}"));
        };
        let rule_type = ymap_get(map, "type")
            .map(yaml_string)
            .unwrap_or_else(|| "sequence".to_string());
        match rule_type.as_str() {
            "pair_with_window" => self.parse_pair_rule(map, source).map(Rule::Pair),
            "context" => self.parse_context_rule(map, source).map(Rule::Context),
            "synthetic" => self.parse_synthetic_rule(map, source).map(Rule::Synthetic),
            _ => self.parse_sequence_rule(map, source).map(Rule::Sequence),
        }
    }

    fn parse_sequence_rule(
        &self,
        map: &serde_yaml::Mapping,
        source: &str,
    ) -> Result<SequenceRule, String> {
        let name_v = require(map, "name", source, "Rule")?;
        let name = yaml_string(name_v);
        let conditions_v = require(map, "conditions", source, "Rule")?;
        require(map, "window_seconds", source, "Rule")?;
        let chain_name_v = require(map, "chain_name", source, "Rule")?;
        let severity_v = require(map, "severity", source, "Rule")?;

        let Y::Sequence(seq) = conditions_v else {
            return Err(format!("Rule '{name}' in {source}: conditions must be a list."));
        };
        if seq.len() < 2 {
            return Err(format!(
                "Rule '{name}' in {source} must have at least 2 conditions."
            ));
        }

        let mut condition_specs: Vec<Condition> = Vec::new();
        let mut conditions: Vec<String> = Vec::new();
        for item in seq {
            let cond = self.parse_condition(item, &name, source)?;
            conditions.push(cond.event_type.clone());
            condition_specs.push(cond);
        }

        let severity = parse_severity(severity_v, &name, source)?;
        let window_seconds = yaml_int(require(map, "window_seconds", source, "Rule")?)
            .ok_or_else(|| format!("Rule '{name}' in {source}: invalid window_seconds."))?;
        if window_seconds <= 0 {
            return Err(format!(
                "Rule '{name}' in {source}: window_seconds must be > 0."
            ));
        }
        let description = ymap_get(map, "description")
            .map(yaml_string)
            .unwrap_or_default();
        let group_by = parse_group_by(map, &name, source)?;
        let where_filters = parse_where(ymap_get(map, "where"), &name, source)?;
        let window_mode = ymap_get(map, "window_mode")
            .map(yaml_string)
            .unwrap_or_else(|| "from_start".to_string());
        if !matches!(window_mode.as_str(), "from_start" | "between") {
            return Err(format!(
                "Rule '{name}' in {source}: window_mode must be 'from_start' or 'between'."
            ));
        }
        let dedupe = ymap_get(map, "dedupe").and_then(yaml_bool).unwrap_or(false);

        Ok(SequenceRule {
            name,
            description,
            conditions,
            condition_specs,
            window_seconds,
            chain_name: yaml_string(chain_name_v),
            severity,
            group_by,
            where_filters,
            window_mode,
            dedupe,
        })
    }

    fn parse_condition(&self, item: &Y, name: &str, source: &str) -> Result<Condition, String> {
        match item {
            Y::String(_) | Y::Number(_) | Y::Bool(_) => {
                let et = yaml_string(item);
                if !is_valid_event_type(&et) {
                    return Err(format!(
                        "Rule '{name}' in {source}: unknown event_type '{et}'."
                    ));
                }
                Ok(Condition {
                    event_type: et,
                    count: 1,
                    where_filters: Vec::new(),
                })
            }
            Y::Mapping(map) => {
                let type_v = ymap_get(map, "type")
                    .or_else(|| ymap_get(map, "event_type"))
                    .ok_or_else(|| {
                        format!("Rule '{name}' in {source}: condition object missing 'type'.")
                    })?;
                let et = yaml_string(type_v);
                if !is_valid_event_type(&et) {
                    return Err(format!(
                        "Rule '{name}' in {source}: unknown event_type '{et}'."
                    ));
                }
                let count = match ymap_get(map, "count") {
                    Some(v) => yaml_int(v)
                        .ok_or_else(|| format!("Rule '{name}' in {source}: invalid condition count."))?,
                    None => 1,
                };
                if count < 1 {
                    return Err(format!(
                        "Rule '{name}' in {source}: condition count must be >= 1."
                    ));
                }
                let where_filters = parse_where(ymap_get(map, "where"), name, source)?;
                Ok(Condition {
                    event_type: et,
                    count,
                    where_filters,
                })
            }
            _ => Err(format!(
                "Rule '{name}' in {source}: invalid condition entry."
            )),
        }
    }

    fn parse_pair_rule(
        &self,
        map: &serde_yaml::Mapping,
        source: &str,
    ) -> Result<PairRule, String> {
        let name = yaml_string(require(map, "name", source, "PairWithWindow rule")?);
        let first_v = require(map, "first", source, "PairWithWindow rule")?;
        let second_v = require(map, "second", source, "PairWithWindow rule")?;
        let window_v = require(map, "window_seconds", source, "PairWithWindow rule")?;
        let chain_name_v = require(map, "chain_name", source, "PairWithWindow rule")?;
        let severity_v = require(map, "severity", source, "PairWithWindow rule")?;
        let on_match_v = require(map, "on_match", source, "PairWithWindow rule")?;
        let on_timeout_v = require(map, "on_timeout", source, "PairWithWindow rule")?;

        let first = valid_event_type_or_err(first_v, &name, "first", source)?;
        let second = valid_event_type_or_err(second_v, &name, "second", source)?;
        let severity = parse_severity(severity_v, &name, source)?;
        let window_seconds = yaml_int(window_v)
            .ok_or_else(|| format!("Rule '{name}' in {source}: invalid window_seconds."))?;
        let description = ymap_get(map, "description")
            .map(yaml_string)
            .unwrap_or_default();
        let group_by = parse_group_by(map, &name, source)?;
        let where_filters = parse_where(ymap_get(map, "where"), &name, source)?;

        Ok(PairRule {
            name,
            description,
            first,
            second,
            window_seconds,
            chain_name: yaml_string(chain_name_v),
            severity,
            on_match: yaml_string(on_match_v),
            on_timeout: yaml_string(on_timeout_v),
            group_by,
            where_filters,
        })
    }

    fn parse_context_rule(
        &self,
        map: &serde_yaml::Mapping,
        source: &str,
    ) -> Result<ContextRule, String> {
        let name = yaml_string(require(map, "name", source, "Context rule")?);
        let trigger_v = require(map, "trigger", source, "Context rule")?;
        let context_field_v = require(map, "context_field", source, "Context rule")?;
        let match_v = require(map, "match", source, "Context rule")?;
        let window_v = require(map, "window_seconds", source, "Context rule")?;
        let chain_name_v = require(map, "chain_name", source, "Context rule")?;
        let severity_v = require(map, "severity", source, "Context rule")?;
        let on_match_v = require(map, "on_match", source, "Context rule")?;
        let on_miss_v = require(map, "on_miss", source, "Context rule")?;

        let context_field = yaml_string(context_field_v);
        if !["target", "tool", "port"].contains(&context_field.as_str()) {
            return Err(format!(
                "Rule '{name}' in {source}: invalid context_field '{context_field}'."
            ));
        }

        let trigger = valid_event_type_or_err(trigger_v, &name, "trigger", source)?;
        let match_type = valid_event_type_or_err(match_v, &name, "match", source)?;
        let severity = parse_severity(severity_v, &name, source)?;
        let window_seconds = yaml_int(window_v)
            .ok_or_else(|| format!("Rule '{name}' in {source}: invalid window_seconds."))?;
        let description = ymap_get(map, "description")
            .map(yaml_string)
            .unwrap_or_default();
        let where_filters = parse_where(ymap_get(map, "where"), &name, source)?;

        Ok(ContextRule {
            name,
            description,
            trigger,
            context_field,
            match_type,
            window_seconds,
            chain_name: yaml_string(chain_name_v),
            severity,
            on_match: yaml_string(on_match_v),
            on_miss: yaml_string(on_miss_v),
            where_filters,
        })
    }

    fn parse_synthetic_rule(
        &self,
        map: &serde_yaml::Mapping,
        source: &str,
    ) -> Result<SyntheticRule, String> {
        let name = yaml_string(require(map, "name", source, "Synthetic rule")?);
        let trigger_v = require(map, "trigger", source, "Synthetic rule")?;
        let threshold_v = require(map, "threshold", source, "Synthetic rule")?;
        let window_v = require(map, "window_seconds", source, "Synthetic rule")?;
        let synth_type_v = require(map, "synthetic_event_type", source, "Synthetic rule")?;
        let synth_sev_v = require(map, "synthetic_severity", source, "Synthetic rule")?;
        let chain_name_v = require(map, "chain_name", source, "Synthetic rule")?;
        let severity_v = require(map, "severity", source, "Synthetic rule")?;
        let message_v = require(map, "message", source, "Synthetic rule")?;

        let threshold = yaml_int(threshold_v)
            .ok_or_else(|| format!("Rule '{name}' in {source}: invalid threshold."))?;
        if threshold < 2 {
            return Err(format!(
                "Rule '{name}' in {source}: threshold must be >= 2, got {threshold}."
            ));
        }

        let trigger = valid_event_type_or_err(trigger_v, &name, "trigger", source)?;
        let synthetic_event_type =
            valid_event_type_or_err(synth_type_v, &name, "synthetic_event_type", source)?;
        let severity = parse_severity(severity_v, &name, source)?;
        let synthetic_severity = parse_severity(synth_sev_v, &name, source)?;
        let window_seconds = yaml_int(window_v)
            .ok_or_else(|| format!("Rule '{name}' in {source}: invalid window_seconds."))?;
        let description = ymap_get(map, "description")
            .map(yaml_string)
            .unwrap_or_default();
        let group_by = parse_group_by(map, &name, source)?;
        let where_filters = parse_where(ymap_get(map, "where"), &name, source)?;

        Ok(SyntheticRule {
            name,
            description,
            trigger,
            threshold,
            window_seconds,
            synthetic_event_type,
            synthetic_severity,
            chain_name: yaml_string(chain_name_v),
            severity,
            message: yaml_string(message_v),
            group_by,
            where_filters,
        })
    }

    // ── Correlation ────────────────────────────────────────────────────────────

    pub fn correlate(&self, events: &[RedSecEvent]) -> Vec<AttackChain> {
        if events.is_empty() {
            return Vec::new();
        }
        let mut sorted: Vec<&RedSecEvent> = events.iter().collect();
        sorted.sort_by_key(|e| e.timestamp);

        // (rule_requests_dedupe, chain)
        let mut tagged: Vec<(bool, AttackChain)> = Vec::new();
        for rule in &self.rules {
            let (dedupe, produced) = match rule {
                Rule::Sequence(r) => (r.dedupe, self.match_sequence_rule(r, &sorted)),
                Rule::Pair(r) => (false, self.match_pair_rule(r, &sorted)),
                Rule::Context(r) => (false, self.match_context_rule(r, &sorted)),
                Rule::Synthetic(r) => (false, self.match_synthetic_rule(r, &sorted)),
            };
            for chain in produced {
                tagged.push((dedupe, chain));
            }
        }

        // Rules marked `dedupe: true` drop chains whose event set is fully
        // covered by another chain produced in this run (kills sub-chains
        // such as "Recon Chain" when a larger "Full Attack Chain" exists).
        let fp_sets: Vec<std::collections::HashSet<String>> = tagged
            .iter()
            .map(|(_, c)| c.events.iter().map(|e| e.fingerprint()).collect())
            .collect();
        let mut out: Vec<AttackChain> = Vec::new();
        for (i, (dedupe, chain)) in tagged.iter().enumerate() {
            if *dedupe && chain.events.len() >= 2 {
                let mine = &fp_sets[i];
                if mine.is_empty() {
                    out.push(chain.clone());
                    continue;
                }
                let covered = fp_sets.iter().enumerate().any(|(j, other)| {
                    j != i
                        && mine.is_subset(other)
                        && (other.len() > mine.len() || j < i)
                });
                if covered {
                    continue;
                }
            }
            out.push(chain.clone());
        }
        out
    }

    fn match_sequence_rule(
        &self,
        rule: &SequenceRule,
        sorted: &[&RedSecEvent],
    ) -> Vec<AttackChain> {
        let mut chains: Vec<AttackChain> = Vec::new();
        for (group_key, group) in group_events(sorted, &rule.group_by) {
            self.match_sequence_group(rule, group_key, &group, &mut chains);
        }
        chains
    }

    fn match_sequence_group(
        &self,
        rule: &SequenceRule,
        group_key: Option<String>,
        events: &[&RedSecEvent],
        chains: &mut Vec<AttackChain>,
    ) {
        let window = Duration::seconds(rule.window_seconds);
        let n = events.len();
        let conds = &rule.condition_specs;
        let mut anchor_idx = 0usize;

        while anchor_idx < n {
            while anchor_idx < n
                && !condition_matches(&conds[0], events[anchor_idx], &rule.where_filters)
            {
                anchor_idx += 1;
            }
            if anchor_idx >= n {
                break;
            }

            let anchor = events[anchor_idx];
            let mut deadline = anchor.timestamp + window;

            let mut matched: Vec<&RedSecEvent> = vec![anchor];
            let mut cond_idx = 0usize;
            let mut need = conds[0].count - 1;
            if need == 0 {
                cond_idx = 1;
                if cond_idx < conds.len() {
                    need = conds[cond_idx].count;
                }
            }
            let mut scan = anchor_idx + 1;
            let mut last_matched_idx = anchor_idx;

            while cond_idx < conds.len() && scan < n {
                let candidate = events[scan];
                if candidate.timestamp > deadline {
                    break;
                }
                if condition_matches(&conds[cond_idx], candidate, &rule.where_filters) {
                    matched.push(candidate);
                    last_matched_idx = scan;
                    need -= 1;
                    if need == 0 {
                        cond_idx += 1;
                        if cond_idx < conds.len() {
                            need = conds[cond_idx].count;
                            if rule.window_mode == "between" {
                                deadline = candidate.timestamp + window;
                            }
                        }
                    }
                }
                scan += 1;
            }

            if cond_idx == conds.len() {
                chains.push(self.build_chain(rule, &matched, group_key.clone()));
                anchor_idx = last_matched_idx + 1;
            } else {
                anchor_idx += 1;
            }
        }
    }

    fn build_chain(
        &self,
        rule: &SequenceRule,
        events: &[&RedSecEvent],
        group_key: Option<String>,
    ) -> AttackChain {
        let mut chain = AttackChain::new(&rule.chain_name);
        chain.start_time = events[0].timestamp;
        chain.end_time = events[events.len() - 1].timestamp;
        chain.severity = rule.severity.clone();
        chain.group_key = group_key;
        chain.rule_name = Some(rule.name.clone());
        for event in events {
            chain.add_event(event);
        }
        self.mapper.enrich_chain(&mut chain);
        chain
    }

    fn match_pair_rule(&self, rule: &PairRule, sorted: &[&RedSecEvent]) -> Vec<AttackChain> {
        let mut chains: Vec<AttackChain> = Vec::new();
        for (group_key, group) in group_events(sorted, &rule.group_by) {
            self.match_pair_group(rule, group_key, &group, &mut chains);
        }
        chains
    }

    fn match_pair_group(
        &self,
        rule: &PairRule,
        group_key: Option<String>,
        events: &[&RedSecEvent],
        chains: &mut Vec<AttackChain>,
    ) {
        let window = Duration::seconds(rule.window_seconds);
        let n = events.len();
        let mut anchor_idx = 0usize;

        while anchor_idx < n {
            while anchor_idx < n
                && !(events[anchor_idx].event_type == rule.first
                    && matches_filters(events[anchor_idx], &rule.where_filters))
            {
                anchor_idx += 1;
            }
            if anchor_idx >= n {
                break;
            }

            let first_event = events[anchor_idx];
            let deadline = first_event.timestamp + window;

            let mut second_event: Option<&RedSecEvent> = None;
            for candidate in events.iter().skip(anchor_idx + 1) {
                let candidate = *candidate;
                if candidate.timestamp > deadline {
                    break;
                }
                if candidate.event_type == rule.second
                    && matches_filters(candidate, &rule.where_filters)
                {
                    second_event = Some(candidate);
                    break;
                }
            }

            chains.push(self.build_pair_chain(rule, first_event, second_event, group_key.clone()));
            anchor_idx += 1;
        }
    }

    fn build_pair_chain(
        &self,
        rule: &PairRule,
        first_event: &RedSecEvent,
        second_event: Option<&RedSecEvent>,
        group_key: Option<String>,
    ) -> AttackChain {
        let severity = if second_event.is_some() {
            "critical".to_string()
        } else {
            // Timeout chain = no second event occurred; never promote a lone
            // first event to the rule's attack severity.
            first_event.severity.clone()
        };
        let end_time = match second_event {
            Some(se) => se.timestamp,
            None => first_event.timestamp,
        };

        let mut chain = AttackChain::new(&rule.chain_name);
        chain.start_time = first_event.timestamp;
        chain.end_time = end_time;
        chain.severity = severity;
        chain.pair_type = Some("pair_with_window".to_string());
        chain.pair_on_match = Some(rule.on_match.clone());
        chain.pair_on_timeout = Some(rule.on_timeout.clone());
        chain.pair_window_seconds = Some(rule.window_seconds);
        chain.pair_second_type = Some(rule.second.clone());
        chain.group_key = group_key;
        chain.rule_name = Some(rule.name.clone());

        chain.add_event(first_event);
        if let Some(se) = second_event {
            chain.add_event(se);
        }

        self.mapper.enrich_chain(&mut chain);
        chain
    }

    fn match_context_rule(&self, rule: &ContextRule, sorted: &[&RedSecEvent]) -> Vec<AttackChain> {
        let mut chains: Vec<AttackChain> = Vec::new();
        let window = Duration::seconds(rule.window_seconds);
        let n = sorted.len();
        let mut anchor_idx = 0usize;

        while anchor_idx < n {
            while anchor_idx < n
                && !(sorted[anchor_idx].event_type == rule.trigger
                    && matches_filters(sorted[anchor_idx], &rule.where_filters))
            {
                anchor_idx += 1;
            }
            if anchor_idx >= n {
                break;
            }

            let trigger_event = sorted[anchor_idx];
            let deadline = trigger_event.timestamp + window;
            let trigger_ctx = get_context_value(trigger_event, &rule.context_field);

            let mut match_event: Option<&RedSecEvent> = None;
            for candidate in sorted.iter().skip(anchor_idx + 1) {
                let candidate = *candidate;
                if candidate.timestamp > deadline {
                    break;
                }
                if candidate.event_type == rule.match_type
                    && matches_filters(candidate, &rule.where_filters)
                {
                    match_event = Some(candidate);
                    break;
                }
            }

            if let Some(me) = match_event {
                let match_ctx = get_context_value(me, &rule.context_field);
                let same_context = trigger_ctx == match_ctx;
                chains.push(self.build_context_chain(rule, trigger_event, me, same_context));
            }

            anchor_idx += 1;
        }

        chains
    }

    fn build_context_chain(
        &self,
        rule: &ContextRule,
        trigger_event: &RedSecEvent,
        match_event: &RedSecEvent,
        _same_context: bool,
    ) -> AttackChain {
        let mut chain = AttackChain::new(&rule.chain_name);
        chain.start_time = trigger_event.timestamp;
        chain.end_time = match_event.timestamp;
        chain.severity = rule.severity.clone();
        chain.pair_type = Some("context".to_string());
        chain.pair_on_match = Some(rule.on_match.clone());
        // on_miss reuses the pair_on_timeout slot
        chain.pair_on_timeout = Some(rule.on_miss.clone());
        chain.pair_window_seconds = Some(rule.window_seconds);
        chain.pair_second_type = Some(rule.match_type.clone());
        chain.rule_name = Some(rule.name.clone());

        chain.add_event(trigger_event);
        chain.add_event(match_event);
        self.mapper.enrich_chain(&mut chain);
        chain
    }

    fn match_synthetic_rule(
        &self,
        rule: &SyntheticRule,
        sorted: &[&RedSecEvent],
    ) -> Vec<AttackChain> {
        let mut chains: Vec<AttackChain> = Vec::new();
        for (group_key, group) in group_events(sorted, &rule.group_by) {
            self.match_synthetic_group(rule, group_key, &group, &mut chains);
        }
        chains
    }

    fn match_synthetic_group(
        &self,
        rule: &SyntheticRule,
        group_key: Option<String>,
        events: &[&RedSecEvent],
        chains: &mut Vec<AttackChain>,
    ) {
        let window = Duration::seconds(rule.window_seconds);
        let trigger_events: Vec<&RedSecEvent> = events
            .iter()
            .filter(|e| e.event_type == rule.trigger && matches_filters(e, &rule.where_filters))
            .copied()
            .collect();
        let n = trigger_events.len();
        let mut anchor_idx = 0usize;

        while anchor_idx < n {
            let anchor = trigger_events[anchor_idx];
            let deadline = anchor.timestamp + window;

            let mut window_events: Vec<&RedSecEvent> = vec![anchor];
            for ev in trigger_events.iter().skip(anchor_idx + 1) {
                if ev.timestamp > deadline {
                    break;
                }
                window_events.push(*ev);
            }

            if window_events.len() as i64 >= rule.threshold {
                chains.push(self.build_synthetic_chain(
                    rule,
                    &window_events,
                    group_key.clone(),
                ));
                anchor_idx += window_events.len();
            } else {
                anchor_idx += 1;
            }
        }
    }

    fn build_synthetic_chain(
        &self,
        rule: &SyntheticRule,
        trigger_events: &[&RedSecEvent],
        group_key: Option<String>,
    ) -> AttackChain {
        // Most frequently observed target; ties keep the first-seen target
        // (Counter.most_common insertion-order behaviour).
        let mut counts: Vec<(String, usize)> = Vec::new();
        for e in trigger_events {
            if let Some(entry) = counts.iter_mut().find(|(t, _)| *t == e.target) {
                entry.1 += 1;
            } else {
                counts.push((e.target.clone(), 1));
            }
        }
        let mut best = &counts[0];
        for c in &counts[1..] {
            if c.1 > best.1 {
                best = c;
            }
        }
        let most_common_target = best.0.clone();

        let mut synthetic_event = RedSecEvent::new(
            "redsec",
            &rule.synthetic_event_type,
            &rule.synthetic_severity,
            &most_common_target,
            &rule.message,
        );
        synthetic_event.timestamp = trigger_events[trigger_events.len() - 1].timestamp;

        let mut chain = AttackChain::new(&rule.chain_name);
        chain.start_time = trigger_events[0].timestamp;
        chain.end_time = synthetic_event.timestamp;
        chain.severity = rule.severity.clone();
        chain.is_synthetic = true;
        chain.group_key = group_key;
        chain.rule_name = Some(rule.name.clone());
        for event in trigger_events {
            chain.add_event(event);
        }
        chain.add_event(&synthetic_event);
        self.mapper.enrich_chain(&mut chain);
        chain
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────────

/// Partition events by `group_by` field (insertion order preserved). With no
/// group_by a single group with an empty key is returned.
fn group_events<'a>(
    sorted: &[&'a RedSecEvent],
    group_by: &Option<String>,
) -> Vec<(Option<String>, Vec<&'a RedSecEvent>)> {
    let Some(field) = group_by else {
        return vec![(None, sorted.to_vec())];
    };
    let mut groups: Vec<(Option<String>, Vec<&'a RedSecEvent>)> = Vec::new();
    for event in sorted {
        let key = field_value(event, field).unwrap_or_default();
        if let Some((_, list)) = groups
            .iter_mut()
            .find(|(k, _)| k.as_deref() == Some(key.as_str()))
        {
            list.push(event);
        } else {
            groups.push((Some(key), vec![event]));
        }
    }
    groups
}

fn condition_matches(
    cond: &Condition,
    event: &RedSecEvent,
    rule_where: &[FieldFilter],
) -> bool {
    event.event_type == cond.event_type
        && matches_filters(event, rule_where)
        && matches_filters(event, &cond.where_filters)
}

/// Evaluate all predicates against an event (AND semantics).
pub fn matches_filters(event: &RedSecEvent, filters: &[FieldFilter]) -> bool {
    filters.iter().all(|f| eval_filter(event, f))
}

fn eval_filter(event: &RedSecEvent, f: &FieldFilter) -> bool {
    let actual = field_value(event, &f.field);
    match f.op.as_str() {
        "exists" => match f.value.to_ascii_lowercase().as_str() {
            "false" | "no" | "0" => actual.is_none(),
            _ => actual.is_some(),
        },
        "eq" => actual.as_deref() == Some(f.value.as_str()),
        "ne" => actual.as_deref() != Some(f.value.as_str()),
        "in" => match &actual {
            Some(a) => f.values.iter().any(|v| v == a),
            None => false,
        },
        "contains" => match &actual {
            Some(a) => a.contains(&f.value),
            None => false,
        },
        "regex" => match (&actual, &f.regex) {
            (Some(a), Some(re)) => re.is_match(a),
            _ => false,
        },
        "gte" => match (f.field.as_str(), &actual) {
            ("severity", Some(a)) => severity_rank(a) >= severity_rank(&f.value.to_lowercase()),
            ("port", Some(a)) => {
                let av = a.parse::<f64>().unwrap_or(f64::NAN);
                let fv = f.value.parse::<f64>().unwrap_or(f64::NAN);
                av >= fv
            }
            _ => false,
        },
        "lte" => match (f.field.as_str(), &actual) {
            ("severity", Some(a)) => severity_rank(a) <= severity_rank(&f.value.to_lowercase()),
            ("port", Some(a)) => {
                let av = a.parse::<f64>().unwrap_or(f64::NAN);
                let fv = f.value.parse::<f64>().unwrap_or(f64::NAN);
                av <= fv
            }
            _ => false,
        },
        _ => false,
    }
}

/// Extract the string value of a filterable field from an event.
pub fn field_value(event: &RedSecEvent, field: &str) -> Option<String> {
    match field {
        "target" => Some(event.target.clone()),
        "tool" => Some(event.tool.clone()),
        "event_type" => Some(event.event_type.clone()),
        "port" => event.port.map(|p| p.to_string()),
        "severity" => Some(event.severity.clone()),
        "protocol" => event.protocol.clone(),
        "description" => Some(event.description.clone()),
        "tags" => {
            if event.tags.is_empty() {
                None
            } else {
                Some(event.tags.join(","))
            }
        }
        "user" => event.user.clone(),
        "source_ip" => event.source_ip.clone(),
        "mitre_technique" => event.mitre_technique.clone(),
        _ => None,
    }
}

/// Extract and normalise the value of a context field from an event.
pub fn get_context_value(event: &RedSecEvent, context_field: &str) -> Option<String> {
    match context_field {
        "target" => Some(event.target.clone()),
        "tool" => Some(event.tool.clone()),
        "port" => event.port.map(|p| p.to_string()),
        _ => None,
    }
}
