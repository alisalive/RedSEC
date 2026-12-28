//! Alert reduction for RedSEC smart correlation.
//!
//! Collapses groups of near-duplicate findings (same LLM-detected template,
//! same target) into a single representative RedSecEvent.

use serde_json::{Map, Value};

use crate::models::event::{severity_rank, RedSecEvent};
use crate::smart_correlation::detector::AssignmentMap;
use crate::util::py_round;

/// Summary of how much alert volume reduction was achieved.
#[derive(Clone, Debug)]
pub struct ReductionMetrics {
    pub raw_count: usize,
    pub reduced_count: usize,
    pub reduction_pct: f64,
    /// Template label -> number of distinct targets (insertion order).
    pub template_coverage: Vec<(String, usize)>,
    pub most_widespread_template: Option<String>,
}

pub struct AlertReducer;

impl AlertReducer {
    /// Collapse events into one representative per (template_id, target) group.
    pub fn reduce(
        &self,
        events: &[RedSecEvent],
        assignments: &AssignmentMap,
    ) -> (Vec<RedSecEvent>, ReductionMetrics) {
        let raw_count = events.len();
        if raw_count == 0 {
            return (
                Vec::new(),
                ReductionMetrics {
                    raw_count: 0,
                    reduced_count: 0,
                    reduction_pct: 0.0,
                    template_coverage: Vec::new(),
                    most_widespread_template: None,
                },
            );
        }

        // Group by (template_id, target), preserving first-seen order.
        let mut groups: Vec<((String, String), Vec<&RedSecEvent>)> = Vec::new();
        for event in events {
            let template_id = match assignments.get(&event.id) {
                Some(a) => a.template_id.clone(),
                None => format!("singleton_{}", event.id),
            };
            let key = (template_id, event.target.clone());
            if let Some((_, list)) = groups.iter_mut().find(|(k, _)| *k == key) {
                list.push(event);
            } else {
                groups.push((key, vec![event]));
            }
        }

        let reduced: Vec<RedSecEvent> = groups
            .iter()
            .map(|((template_id, _target), group)| self.collapse(template_id, group, assignments))
            .collect();

        let reduced_count = reduced.len();
        let reduction_pct = py_round((1.0 - reduced_count as f64 / raw_count as f64) * 100.0, 2);

        let (template_coverage, most_widespread_template) =
            self.template_coverage(events, assignments);

        let metrics = ReductionMetrics {
            raw_count,
            reduced_count,
            reduction_pct,
            template_coverage,
            most_widespread_template,
        };
        (reduced, metrics)
    }

    /// Cross-host spread per template (excludes singleton assignments).
    fn template_coverage(
        &self,
        events: &[RedSecEvent],
        assignments: &AssignmentMap,
    ) -> (Vec<(String, usize)>, Option<String>) {
        // label -> set of distinct targets (insertion order of labels).
        let mut targets_by_label: Vec<(String, Vec<String>)> = Vec::new();
        for event in events {
            let Some(assignment) = assignments.get(&event.id) else {
                continue;
            };
            if assignment.template_id.starts_with("singleton_") {
                continue;
            }
            if let Some((_, targets)) = targets_by_label
                .iter_mut()
                .find(|(l, _)| *l == assignment.template_label)
            {
                if !targets.contains(&event.target) {
                    targets.push(event.target.clone());
                }
            } else {
                targets_by_label.push((assignment.template_label.clone(), vec![event.target.clone()]));
            }
        }

        let template_coverage: Vec<(String, usize)> = targets_by_label
            .iter()
            .map(|(label, targets)| (label.clone(), targets.len()))
            .collect();

        let most_widespread_template = if template_coverage.is_empty() {
            None
        } else {
            let mut best = &template_coverage[0];
            for item in &template_coverage[1..] {
                if item.1 > best.1 {
                    best = item;
                }
            }
            Some(best.0.clone())
        };

        (template_coverage, most_widespread_template)
    }

    /// Collapse one (template_id, target) group into a single representative event.
    fn collapse(
        &self,
        template_id: &str,
        group: &[&RedSecEvent],
        assignments: &AssignmentMap,
    ) -> RedSecEvent {
        // Highest-severity event in the group is the base (first max wins).
        let mut best = group[0];
        let mut best_rank = severity_rank(&best.severity);
        for event in &group[1..] {
            let rank = severity_rank(&event.severity);
            if rank > best_rank {
                best = event;
                best_rank = rank;
            }
        }
        let mut representative = best.clone();

        let mut label = template_id.to_string();
        for event in group {
            if let Some(assignment) = assignments.get(&event.id) {
                label = assignment.template_label.clone();
                break;
            }
        }

        representative.tags.push(format!("template:{template_id}"));

        // Merge template metadata into raw (existing keys preserved).
        let mut raw_map = match &representative.raw {
            Value::Object(map) => map.clone(),
            _ => Map::new(),
        };
        raw_map.insert("template_label".to_string(), Value::String(label));
        raw_map.insert(
            "occurrence_count".to_string(),
            Value::Number((group.len() as u64).into()),
        );
        representative.raw = Value::Object(raw_map);

        representative
    }
}
