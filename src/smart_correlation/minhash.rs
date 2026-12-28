//! Offline near-duplicate clustering for alert reduction.
//!
//! v1's smart correlation required an LLM call and used `difflib` character
//! similarity to merge templates (O(n²) character comparisons). This module
//! adds:
//!   * MinHash + LSH-free greedy clustering on word shingles (linear in the
//!     number of events × clusters, deterministic, no network)
//!   * a difflib-based offline clusterer (`cluster_events_difflib`) for
//!     parity with the legacy template-merge threshold
//!
//! Both produce `AssignmentMap`s consumed by `AlertReducer`.

use std::collections::HashSet;

use crate::models::event::RedSecEvent;
use crate::smart_correlation::detector::{AssignmentMap, TemplateAssignment};
use crate::smart_correlation::difflib::sequence_matcher_ratio;
use crate::util::fnv1a64_hex;

const DEFAULT_MINHASHES: usize = 64;
const DEFAULT_SHINGLE_SIZE: usize = 3;
const DEFAULT_JACCARD_THRESHOLD: f64 = 0.65;
const DEFAULT_DIFFLIB_THRESHOLD: f64 = 0.85;

fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Lowercase alphanumeric tokens.
fn tokenize(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() {
            cur.extend(c.to_lowercase());
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Word k-shingles (exact strings) of a description.
pub fn shingles(text: &str, k: usize) -> HashSet<String> {
    let tokens = tokenize(text);
    let k = k.max(1);
    if tokens.is_empty() {
        return HashSet::new();
    }
    if tokens.len() <= k {
        return HashSet::from([tokens.join(" ")]);
    }
    let mut out = HashSet::new();
    for w in tokens.windows(k) {
        out.insert(w.join(" "));
    }
    out
}

/// MinHash signature of a description (min hashed shingle per permutation).
pub fn signature_with(text: &str, num_hashes: usize, shingle_size: usize) -> Vec<u64> {
    let sh = shingles(text, shingle_size);
    let mut sig = vec![u64::MAX; num_hashes];
    if sh.is_empty() {
        return sig;
    }
    let hashed: Vec<u64> = sh.iter().map(|s| fnv1a64(s.as_bytes())).collect();
    for (i, slot) in sig.iter_mut().enumerate() {
        let seed = mix64((i as u64).wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut best = u64::MAX;
        for &h in &hashed {
            let v = mix64(h ^ seed);
            if v < best {
                best = v;
            }
        }
        *slot = best;
    }
    sig
}

/// MinHash signature with default parameters.
pub fn signature(text: &str) -> Vec<u64> {
    signature_with(text, DEFAULT_MINHASHES, DEFAULT_SHINGLE_SIZE)
}

/// Estimated Jaccard similarity from two equal-length MinHash signatures.
pub fn estimated_jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let eq = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    eq as f64 / a.len() as f64
}

/// Greedy MinHash clustering per (tool, event_type). Returns assignments for
/// every event (singleton clusters get `singleton_<id>` ids, mirroring the
/// LLM detector's fallback so `AlertReducer` treats them identically).
pub fn cluster_events_minhash(events: &[RedSecEvent], threshold: f64) -> AssignmentMap {
    cluster_with_signatures(events, threshold, DEFAULT_MINHASHES, DEFAULT_SHINGLE_SIZE)
}

pub fn cluster_with_signatures(
    events: &[RedSecEvent],
    threshold: f64,
    num_hashes: usize,
    shingle_size: usize,
) -> AssignmentMap {
    struct Cluster {
        template_id: String,
        label: String,
        sig: Vec<u64>,
        size: usize,
    }
    // key -> clusters (insertion order)
    let mut by_group: Vec<((String, String), Vec<Cluster>)> = Vec::new();
    let mut assignments = AssignmentMap::new();

    for event in events {
        let key = (event.tool.clone(), event.event_type.clone());
        let sig = signature_with(&event.description, num_hashes, shingle_size);
        let group_idx = match by_group.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                by_group.push((key.clone(), Vec::new()));
                by_group.len() - 1
            }
        };
        let clusters = &mut by_group[group_idx].1;
        let mut best: Option<(usize, f64)> = None;
        for (ci, c) in clusters.iter().enumerate() {
            let sim = estimated_jaccard(&sig, &c.sig);
            if sim >= threshold && best.map(|(_, s)| sim > s).unwrap_or(true) {
                best = Some((ci, sim));
            }
        }
        match best {
            Some((ci, sim)) => {
                let c = &mut clusters[ci];
                c.size += 1;
                assignments.insert(
                    event.id.clone(),
                    TemplateAssignment {
                        template_id: c.template_id.clone(),
                        template_label: c.label.clone(),
                        confidence: (sim * 100.0).round() / 100.0,
                    },
                );
            }
            None => {
                let idx = clusters.len();
                let template_id = format!("{}_{}_mh{idx}", event.tool, event.event_type);
                let label: String = event.description.chars().take(120).collect();
                clusters.push(Cluster {
                    template_id: template_id.clone(),
                    label: label.clone(),
                    sig,
                    size: 1,
                });
                assignments.insert(
                    event.id.clone(),
                    TemplateAssignment {
                        template_id,
                        template_label: label,
                        confidence: 1.0,
                    },
                );
            }
        }
    }

    // Demote clusters that stayed size 1 to singletons (same convention as the
    // LLM detector: singletons are excluded from template coverage stats).
    let mut singleton_ids: HashSet<String> = HashSet::new();
    for (_, clusters) in &by_group {
        for c in clusters {
            if c.size == 1 {
                singleton_ids.insert(c.template_id.clone());
            }
        }
    }
    if !singleton_ids.is_empty() {
        let mut fixed = AssignmentMap::new();
        for (event_id, a) in assignments.iter() {
            if singleton_ids.contains(&a.template_id) {
                fixed.insert(
                    event_id.clone(),
                    TemplateAssignment {
                        template_id: format!("singleton_{event_id}"),
                        template_label: a.template_label.clone(),
                        confidence: 1.0,
                    },
                );
            } else {
                fixed.insert(event_id.clone(), a.clone());
            }
        }
        return fixed;
    }
    assignments
}

/// Greedy difflib-based offline clustering (legacy similarity metric, no LLM).
pub fn cluster_events_difflib(events: &[RedSecEvent], threshold: f64) -> AssignmentMap {
    struct Cluster {
        template_id: String,
        label: String,
        normalized: String,
        size: usize,
    }
    let mut by_group: Vec<((String, String), Vec<Cluster>)> = Vec::new();
    let mut assignments = AssignmentMap::new();

    for event in events {
        let key = (event.tool.clone(), event.event_type.clone());
        let normalized = event.description.to_lowercase();
        let group_idx = match by_group.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                by_group.push((key.clone(), Vec::new()));
                by_group.len() - 1
            }
        };
        let clusters = &mut by_group[group_idx].1;
        let mut best: Option<(usize, f64)> = None;
        for (ci, c) in clusters.iter().enumerate() {
            let sim = sequence_matcher_ratio(&normalized, &c.normalized);
            if sim >= threshold && best.map(|(_, s)| sim > s).unwrap_or(true) {
                best = Some((ci, sim));
            }
        }
        match best {
            Some((ci, sim)) => {
                let c = &mut clusters[ci];
                c.size += 1;
                assignments.insert(
                    event.id.clone(),
                    TemplateAssignment {
                        template_id: c.template_id.clone(),
                        template_label: c.label.clone(),
                        confidence: (sim * 100.0).round() / 100.0,
                    },
                );
            }
            None => {
                let idx = clusters.len();
                let template_id = format!("{}_{}_df{idx}", event.tool, event.event_type);
                let label: String = event.description.chars().take(120).collect();
                clusters.push(Cluster {
                    template_id: template_id.clone(),
                    label: label.clone(),
                    normalized,
                    size: 1,
                });
                assignments.insert(
                    event.id.clone(),
                    TemplateAssignment {
                        template_id,
                        template_label: label,
                        confidence: 1.0,
                    },
                );
            }
        }
    }

    let mut singleton_ids: HashSet<String> = HashSet::new();
    for (_, clusters) in &by_group {
        for c in clusters {
            if c.size == 1 {
                singleton_ids.insert(c.template_id.clone());
            }
        }
    }
    if !singleton_ids.is_empty() {
        let mut fixed = AssignmentMap::new();
        for (event_id, a) in assignments.iter() {
            if singleton_ids.contains(&a.template_id) {
                fixed.insert(
                    event_id.clone(),
                    TemplateAssignment {
                        template_id: format!("singleton_{event_id}"),
                        template_label: a.template_label.clone(),
                        confidence: 1.0,
                    },
                );
            } else {
                fixed.insert(event_id.clone(), a.clone());
            }
        }
        return fixed;
    }
    assignments
}

/// Default thresholds re-exported for the CLI.
pub const MINHASH_THRESHOLD: f64 = DEFAULT_JACCARD_THRESHOLD;
pub const DIFFLIB_OFFLINE_THRESHOLD: f64 = DEFAULT_DIFFLIB_THRESHOLD;

/// Deterministic fingerprint of a signature (used in tests/debug).
pub fn signature_fingerprint(sig: &[u64]) -> String {
    let bytes: Vec<u8> = sig.iter().flat_map(|v| v.to_le_bytes()).collect();
    fnv1a64_hex(&bytes)
}
