//! Streaming tail mode (`redsec scan --tail`).
//!
//! Polls the given tool-output files, parses them again on each tick (files
//! are append-only in normal tool usage), prints newly observed events as SEC
//! log lines and raises an `[ALERT]` line the first time a correlated chain
//! appears. Bounded by `--duration-seconds` (0 = until interrupted).

use std::collections::HashSet;
use std::io::Write;
use std::time::{Duration, Instant};

use crate::correlation::engine::CorrelationEngine;
use crate::mitre::mapper::MitreMapper;
use crate::models::event::RedSecEvent;
use crate::parsers::ParseOutcome;
use crate::scoring::detection::DetectionScorer;
use crate::state::chain_signature;

pub struct TailOptions {
    pub interval: Duration,
    /// None = run until interrupted.
    pub duration: Option<Duration>,
    pub out_log: Option<String>,
    pub redact: bool,
}

fn append_line(path: &mut Option<std::fs::File>, line: &str) {
    if let Some(f) = path {
        let _ = writeln!(f, "{line}");
        let _ = f.flush();
    }
}

/// Run the tail loop. Returns the process exit code.
pub fn run<F>(
    inputs: &[(String, String)],
    parse: &mut F,
    engine: &CorrelationEngine,
    opts: &TailOptions,
) -> i32
where
    F: FnMut(&str, &str) -> Result<ParseOutcome, String>,
{
    let mapper = MitreMapper;
    let scorer = DetectionScorer;
    let started = Instant::now();

    let mut out_log: Option<std::fs::File> = match &opts.out_log {
        Some(path) => {
            let abs = crate::util::abspath(path);
            if let Some(parent) = std::path::Path::new(&abs).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(abs)
                .ok()
        }
        None => None,
    };

    let mut emitted_events = 0usize;
    let mut emitted_chains: HashSet<String> = HashSet::new();
    let mut first_tick = true;

    loop {
        // Re-parse all inputs; collect events in input order.
        let mut all_events: Vec<RedSecEvent> = Vec::new();
        for (path, kind) in inputs {
            match parse(kind, path) {
                Ok(outcome) => all_events.extend(outcome.events),
                Err(exc) => {
                    if first_tick {
                        eprintln!("[tail] {kind}: {exc}");
                    }
                }
            }
        }
        first_tick = false;

        if all_events.len() < emitted_events {
            // File was truncated or a partially-written line made a parser
            // fail transiently: restart emission from the current content.
            emitted_events = all_events.len();
        }

        // Emit new events.
        let new_events: Vec<RedSecEvent> = all_events[emitted_events..].to_vec();
        emitted_events = all_events.len();
        for event in &new_events {
            let mut e = event.clone();
            mapper.enrich(&mut e);
            scorer.score(&mut e);
            if opts.redact {
                crate::redact::redact_event(&mut e);
            }
            let line = e.to_sec_line();
            println!("{line}");
            append_line(&mut out_log, &line);
        }

        // Correlate over the full observed timeline and alert on new chains.
        if all_events.len() >= 2 {
            let mut chains = engine.correlate(&all_events);
            for chain in &mut chains {
                if chain.events.len() < 2 && !chain.is_synthetic {
                    continue; // ignore pair-rule timeout placeholders
                }
                let sig = chain_signature(chain);
                if !emitted_chains.insert(sig) {
                    continue;
                }
                let mut targets: Vec<String> = Vec::new();
                for e in &chain.events {
                    if !targets.contains(&e.target) {
                        targets.push(e.target.clone());
                    }
                }
                let alert = format!(
                    "[ALERT] [{}] {} — {} event(s) on {}",
                    chain.severity.to_uppercase(),
                    chain.name,
                    chain.events.len(),
                    targets.join(", ")
                );
                println!("{alert}");
                append_line(&mut out_log, &alert);
            }
        }

        let _ = std::io::stdout().flush();

        match opts.duration {
            Some(total) if started.elapsed() >= total => break,
            _ => std::thread::sleep(opts.interval),
        }
    }

    0
}
