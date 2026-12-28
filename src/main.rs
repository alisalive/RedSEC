//! RedSEC command-line interface (v2).

#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::io::IsTerminal;
use std::path::Path;
use std::time::Duration;

use redsec::correlation::engine::CorrelationEngine;
use redsec::exporters::html::{HtmlExporter, ReportContext};
use redsec::exporters::logzilla::LogzillaExporter;
use redsec::exporters::sec::SecExporter;
use redsec::exporters::{cef, ecs, ocsf, sigma, splunk, webhook};
use redsec::mitre::mapper;
use redsec::mitre::mapper::MitreMapper;
use redsec::models::chain::AttackChain;
use redsec::models::event::{severity_rank, RedSecEvent};
use redsec::parsers::{self, ParseOutcome};
use redsec::redact;
use redsec::scoring::detection::DetectionScorer;
use redsec::smart_correlation::minhash;
use redsec::smart_correlation::reducer::ReductionMetrics;
use redsec::smart_correlation::{AlertReducer, TemplateDetector};
use redsec::state;
use redsec::tail;
use redsec::util::{abspath, fs_basename, iso_py, now_utc, py_round};
use redsec::{AUTHOR, JSON_SCHEMA_VERSION, SEC_REFERENCE, VERSION};

// ── Colour helpers (click-compatible: only colour real terminals) ─────────────

fn color_enabled() -> bool {
    if !std::io::stdout().is_terminal() {
        return false;
    }
    if let Ok(v) = std::env::var("NO_COLOR") {
        if !v.is_empty() {
            return false;
        }
    }
    if let Ok(t) = std::env::var("TERM") {
        if t == "dumb" {
            return false;
        }
    }
    true
}

fn style(text: &str, fg: &str, bold: bool) -> String {
    if !color_enabled() {
        return text.to_string();
    }
    let code = match fg {
        "green" => "32",
        "yellow" => "33",
        "red" => "31",
        "cyan" => "36",
        _ => "37",
    };
    let mut prefix = format!("\x1b[{code}m");
    if bold {
        prefix.push_str("\x1b[1m");
    }
    format!("{prefix}{text}\x1b[0m")
}

fn ok(msg: &str) {
    println!("{}", style(&format!("  [+] {msg}"), "green", false));
}

fn warn(msg: &str) {
    println!("{}", style(&format!("  [!] {msg}"), "yellow", false));
}

fn err(msg: &str) {
    eprintln!("{}", style(&format!("  [x] {msg}"), "red", false));
}

fn info(msg: &str) {
    println!("{}", style(&format!("  [*] {msg}"), "cyan", false));
}

// ── .env loading (minimal dotenv equivalent) ──────────────────────────────────

fn load_dotenv() {
    let Ok(content) = std::fs::read_to_string(".env") else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let mut value = value.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        if std::env::var(key).is_err() {
            std::env::set_var(key, value);
        }
    }
}

// ── CLI definition ────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "redsec",
    version = VERSION,
    about = "RedSEC — red team log aggregation, correlation and detection-engineering bridge"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Print RedSEC version, SEC reference, and embedded ATT&CK dataset info.
    Version,
    /// Send a single synthetic test event to LogZilla to validate connectivity.
    #[command(name = "logzilla-test")]
    LogzillaTest {
        /// Base URL of the LogZilla instance to test.
        #[arg(long)]
        url: String,
        /// LogZilla API token. Falls back to the LOGZILLA_TOKEN env var.
        #[arg(long)]
        token: Option<String>,
    },
    /// Parse tool output files, correlate events, and generate reports.
    Scan(ScanArgs),
}

#[derive(Args, Clone)]
struct ScanArgs {
    /// nmap XML output file (-oX).
    #[arg(long)]
    nmap: Option<String>,
    /// nuclei JSONL output file (-json).
    #[arg(long)]
    nuclei: Option<String>,
    /// subfinder JSON output file (-oJ).
    #[arg(long)]
    subfinder: Option<String>,
    /// ffuf JSON output file (-o/-of json).
    #[arg(long)]
    ffuf: Option<String>,
    /// feroxbuster JSONL output file (--output).
    #[arg(long)]
    feroxbuster: Option<String>,
    /// sqlmap results.json file (--output-dir).
    #[arg(long)]
    sqlmap: Option<String>,
    /// hydra plain-text output file (-o).
    #[arg(long)]
    hydra: Option<String>,
    /// Metasploit JSON export file.
    #[arg(long)]
    metasploit: Option<String>,
    /// Impacket secretsdump output file.
    #[arg(long)]
    impacket: Option<String>,
    /// CrackMapExec text output file.
    #[arg(long)]
    crackmapexec: Option<String>,
    /// NetExec text output file (same format as CrackMapExec).
    #[arg(long)]
    netexec: Option<String>,
    /// Responder log file.
    #[arg(long)]
    responder: Option<String>,
    /// BloodHound / SharpHound JSON file (users/computers/groups/sessions).
    #[arg(long)]
    bloodhound: Option<String>,
    /// Certipy text or JSON output file.
    #[arg(long)]
    certipy: Option<String>,
    /// Rubeus output file (Kerberoast / AS-REP roast).
    #[arg(long)]
    rubeus: Option<String>,
    /// Evil-WinRM console log file.
    #[arg(long)]
    evilwinrm: Option<String>,
    /// Kerbrute output file.
    #[arg(long)]
    kerbrute: Option<String>,
    /// Gobuster text output file.
    #[arg(long)]
    gobuster: Option<String>,
    /// Nikto text output file.
    #[arg(long)]
    nikto: Option<String>,
    /// Masscan XML output file (-oX).
    #[arg(long)]
    masscan: Option<String>,
    /// Naabu JSONL (or host:port) output file.
    #[arg(long)]
    naabu: Option<String>,
    /// Cobalt Strike beacon/teamserver text log.
    #[arg(long)]
    cobaltstrike: Option<String>,
    /// Sliver JSONL/text log.
    #[arg(long)]
    sliver: Option<String>,
    /// Custom correlation rules directory.
    #[arg(long)]
    rules_dir: Option<String>,
    /// Run LLM-based template detection and alert reduction before correlation.
    #[arg(long)]
    smart_correlate: bool,
    /// LLM provider used for --smart-correlate (local = OpenAI-compatible server).
    #[arg(
        long,
        value_parser = ["anthropic", "groq", "local", "ollama"],
        default_value = "anthropic"
    )]
    provider: String,
    /// Model name for the LLM provider (overrides defaults).
    #[arg(long)]
    llm_model: Option<String>,
    /// Base URL for the local OpenAI-compatible LLM endpoint.
    #[arg(long)]
    llm_base_url: Option<String>,
    /// JSON file to cache LLM responses (deterministic replay).
    #[arg(long)]
    llm_cache: Option<String>,
    /// Offline alert clustering (no LLM): auto | difflib | minhash.
    #[arg(long, value_parser = ["auto", "difflib", "minhash"])]
    cluster_alerts: Option<String>,
    /// Output HTML report path.
    #[arg(long, default_value = "redsec_report.html")]
    out_html: String,
    /// Output SEC .conf path.
    #[arg(long, default_value = "redsec_rules.conf")]
    out_sec: String,
    /// Output JSON path (optional).
    #[arg(long)]
    out_json: Option<String>,
    /// Write parsed events as SEC-compatible log lines to PATH.
    #[arg(long)]
    out_log: Option<String>,
    /// Write events in LogZilla HTTP Receiver JSON-lines format to PATH.
    #[arg(long)]
    out_logzilla_json: Option<String>,
    /// Write events as Elastic Common Schema (ECS) JSON-lines to PATH.
    #[arg(long)]
    out_ecs: Option<String>,
    /// Write events as OCSF Detection Finding JSON-lines to PATH.
    #[arg(long)]
    out_ocsf: Option<String>,
    /// Write events as ArcSight CEF lines to PATH.
    #[arg(long)]
    out_cef: Option<String>,
    /// Write Sigma detection + correlation rules (YAML) to PATH.
    #[arg(long)]
    out_sigma: Option<String>,
    /// Write Splunk HEC JSON-lines to PATH.
    #[arg(long)]
    out_splunk: Option<String>,
    /// Push events to a Splunk HEC endpoint URL.
    #[arg(long)]
    push_splunk: Option<String>,
    /// POST the events + chains JSON payload to a generic webhook URL.
    #[arg(long)]
    push_webhook: Option<String>,
    /// Optional Bearer token for --push-webhook. Falls back to REDSEC_WEBHOOK_TOKEN.
    #[arg(long)]
    webhook_token: Option<String>,
    /// Splunk HEC token. Falls back to the SPLUNK_HEC_TOKEN env var.
    #[arg(long)]
    splunk_token: Option<String>,
    /// Push events directly to a LogZilla HTTP Event Receiver at this base URL.
    #[arg(long)]
    push_logzilla: Option<String>,
    /// LogZilla API token. Falls back to the LOGZILLA_TOKEN env var.
    #[arg(long)]
    logzilla_token: Option<String>,
    /// Push events to LogZilla with the current time instead of their original timestamps.
    #[arg(long)]
    logzilla_fresh_timestamps: bool,
    /// Disable secret redaction in outputs (lab use only; never for shared artifacts).
    #[arg(long)]
    no_redact: bool,
    /// Exit with code 3 when the highest severity meets or exceeds LEVEL.
    #[arg(long, value_parser = ["info", "low", "medium", "high", "critical"])]
    fail_on: Option<String>,
    /// Engagement state file: load previous run, print diff, save merged state.
    #[arg(long)]
    state: Option<String>,
    /// Write the baseline diff (JSON) to PATH (requires --state).
    #[arg(long)]
    out_diff: Option<String>,
    /// Tail the input files instead of scanning once (streaming mode).
    #[arg(long)]
    tail: bool,
    /// Poll interval for --tail (milliseconds).
    #[arg(long, default_value_t = 500)]
    interval_ms: u64,
    /// Stop --tail after this many seconds (0 = run until interrupted).
    #[arg(long, default_value_t = 0)]
    duration_seconds: u64,
}

/// All input flags in a stable order: (flag, kind, value).
fn input_entries(args: &ScanArgs) -> Vec<(&'static str, &'static str, Option<&String>)> {
    vec![
        ("--nmap", "nmap", args.nmap.as_ref()),
        ("--nuclei", "nuclei", args.nuclei.as_ref()),
        ("--subfinder", "subfinder", args.subfinder.as_ref()),
        ("--ffuf", "ffuf", args.ffuf.as_ref()),
        ("--feroxbuster", "feroxbuster", args.feroxbuster.as_ref()),
        ("--sqlmap", "sqlmap", args.sqlmap.as_ref()),
        ("--hydra", "hydra", args.hydra.as_ref()),
        ("--metasploit", "metasploit", args.metasploit.as_ref()),
        ("--impacket", "impacket", args.impacket.as_ref()),
        ("--crackmapexec", "crackmapexec", args.crackmapexec.as_ref()),
        ("--netexec", "netexec", args.netexec.as_ref()),
        ("--responder", "responder", args.responder.as_ref()),
        ("--bloodhound", "bloodhound", args.bloodhound.as_ref()),
        ("--certipy", "certipy", args.certipy.as_ref()),
        ("--rubeus", "rubeus", args.rubeus.as_ref()),
        ("--evilwinrm", "evilwinrm", args.evilwinrm.as_ref()),
        ("--kerbrute", "kerbrute", args.kerbrute.as_ref()),
        ("--gobuster", "gobuster", args.gobuster.as_ref()),
        ("--nikto", "nikto", args.nikto.as_ref()),
        ("--masscan", "masscan", args.masscan.as_ref()),
        ("--naabu", "naabu", args.naabu.as_ref()),
        ("--cobaltstrike", "cobaltstrike", args.cobaltstrike.as_ref()),
        ("--sliver", "sliver", args.sliver.as_ref()),
    ]
}

/// Parse one input file by kind (with diagnostics).
fn parse_kind(kind: &str, path: &str) -> Result<ParseOutcome, String> {
    match kind {
        "nmap" => parsers::nmap::parse_with_stats(path),
        "nuclei" => parsers::nuclei::parse_with_stats(path),
        "subfinder" => parsers::subfinder::parse_with_stats(path),
        "ffuf" => parsers::ffuf::parse_with_stats(path),
        "feroxbuster" => parsers::feroxbuster::parse_with_stats(path),
        "sqlmap" => parsers::sqlmap::parse_with_stats(path),
        "hydra" => parsers::hydra::parse_with_stats(path),
        "metasploit" => parsers::metasploit::parse_with_stats(path),
        "impacket" => parsers::impacket::parse_with_stats(path),
        "crackmapexec" => parsers::crackmapexec::parse_with_stats(path),
        "netexec" => parsers::crackmapexec::parse_with_tool(path, "netexec"),
        "responder" => parsers::responder::parse_with_stats(path),
        "bloodhound" => parsers::bloodhound::parse_with_stats(path),
        "certipy" => parsers::certipy::parse_with_stats(path),
        "rubeus" => parsers::rubeus::parse_with_stats(path),
        "evilwinrm" => parsers::evilwinrm::parse_with_stats(path),
        "kerbrute" => parsers::kerbrute::parse_with_stats(path),
        "gobuster" => parsers::gobuster::parse_with_stats(path),
        "nikto" => parsers::nikto::parse_with_stats(path),
        "masscan" => parsers::masscan::parse_with_stats(path),
        "naabu" => parsers::naabu::parse_with_stats(path),
        "cobaltstrike" => parsers::cobaltstrike::parse_with_stats(path),
        "sliver" => parsers::sliver::parse_with_stats(path),
        _ => Err(format!("unknown parser kind: {kind}")),
    }
}

// ── Commands ──────────────────────────────────────────────────────────────────

fn cmd_version() {
    println!("{}", style(&format!("RedSEC v{VERSION}"), "cyan", true));
    println!("Author    : {AUTHOR}");
    println!("SEC tool  : {SEC_REFERENCE}");
    println!("SEC (Simple Event Correlator) by Risto Vaarandi");
    let (source, generated_at) = mapper::attack_provenance();
    println!(
        "ATT&CK    : Enterprise v{} ({} techniques, generated {generated_at})",
        mapper::attack_version(),
        mapper::technique_count()
    );
    println!("ATT&CK src: {source}");
    println!("JSON schema: v{JSON_SCHEMA_VERSION}");
}

fn cmd_logzilla_test(url: &str, token: Option<&str>) -> i32 {
    println!(
        "{}",
        style(
            &format!("\nRedSEC v{VERSION} — LogZilla connectivity test\n"),
            "cyan",
            true
        )
    );

    let resolved_token = match token {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => std::env::var("LOGZILLA_TOKEN").unwrap_or_default(),
    };
    if resolved_token.is_empty() {
        err("No LogZilla token provided. Use --token or set LOGZILLA_TOKEN.");
        return 1;
    }

    let mut test_event = RedSecEvent::new(
        "redsec",
        "port_scan",
        "info",
        "redsec-cli",
        "redsec_connectivity_check",
    );
    test_event.tags = vec!["redsec_connectivity_check".to_string()];

    info(&format!("Sending test event to {url}/incoming ..."));
    let exporter = LogzillaExporter;
    let result = match exporter.push_to_logzilla(
        &[test_event],
        url,
        &resolved_token,
        None,
        100,
        2,
        1.0,
        10.0,
        false,
    ) {
        Ok(r) => r,
        Err(exc) => {
            err(&format!("LogZilla connectivity test failed: {exc}"));
            return 1;
        }
    };

    if result.failed == 0 && result.sent == 1 {
        let status_str = match result.status_code {
            Some(s) if s != 0 => format!(" (HTTP {s})"),
            _ => String::new(),
        };
        ok(&format!(
            "LogZilla connectivity OK{status_str} — test event accepted."
        ));
        0
    } else {
        let detail = result
            .errors
            .first()
            .cloned()
            .unwrap_or_else(|| "Unknown error.".to_string());
        err(&format!("LogZilla connectivity test failed: {detail}"));
        1
    }
}

fn events_to_chain(events: &[RedSecEvent]) -> AttackChain {
    let mut chain = AttackChain::new("All Events");
    if let Some(min_t) = events.iter().map(|e| e.timestamp).min() {
        chain.start_time = min_t;
    }
    if let Some(max_t) = events.iter().map(|e| e.timestamp).max() {
        chain.end_time = max_t;
    }
    for e in events {
        chain.events.push(e.clone());
        if let Some(t) = &e.mitre_technique {
            if !t.is_empty() && !chain.mitre_techniques.contains(t) {
                chain.mitre_techniques.push(t.clone());
            }
        }
        for tactic in &e.mitre_tactics {
            if !chain.mitre_tactics.contains(tactic) {
                chain.mitre_tactics.push(tactic.clone());
            }
        }
        if severity_rank(&e.severity) > severity_rank(&chain.severity) {
            chain.severity = e.severity.clone();
        }
    }
    chain
}

struct JsonMeta {
    redaction: bool,
    attack_version: String,
}

fn export_json(
    events: &[RedSecEvent],
    chains: &[AttackChain],
    output_path: &str,
    meta: &JsonMeta,
) -> Result<String, String> {
    let events_json: Vec<serde_json::Value> = events
        .iter()
        .map(|e| serde_json::to_value(e).map_err(|err| format!("{err}")))
        .collect::<Result<Vec<_>, _>>()?;
    let chains_json: Vec<serde_json::Value> = chains
        .iter()
        .map(|c| serde_json::to_value(c).map_err(|err| format!("{err}")))
        .collect::<Result<Vec<_>, _>>()?;
    let data = json!({
        "schema_version": JSON_SCHEMA_VERSION,
        "redsec_version": VERSION,
        "attack_version": meta.attack_version,
        "generated_at": iso_py(&now_utc()),
        "redaction": meta.redaction,
        "total_events": events.len(),
        "total_chains": chains.len(),
        "events": events_json,
        "chains": chains_json,
    });
    let abs_path = abspath(output_path);
    if let Some(parent) = Path::new(&abs_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
        }
    }
    let text = serde_json::to_string_pretty(&data).map_err(|e| format!("{e}"))?;
    std::fs::write(&abs_path, text).map_err(|e| format!("{e}"))?;
    Ok(abs_path)
}

fn highest_severity(chains: &[AttackChain], events: &[RedSecEvent]) -> String {
    let mut best = "info".to_string();
    let sources: Vec<&str> = if !chains.is_empty() {
        chains.iter().map(|c| c.severity.as_str()).collect()
    } else {
        events.iter().map(|e| e.severity.as_str()).collect()
    };
    for sev in sources {
        if severity_rank(sev) > severity_rank(&best) {
            best = sev.to_string();
        }
    }
    best
}

fn severity_color_name(sev: &str) -> &'static str {
    match sev {
        "critical" => "red",
        "high" => "yellow",
        "medium" => "yellow",
        "low" => "green",
        "info" => "cyan",
        _ => "white",
    }
}

struct SummaryPaths {
    sec: Option<String>,
    html: Option<String>,
    json: Option<String>,
    log: Option<String>,
    logzilla_json: Option<String>,
    extra: Vec<(String, String)>,
}

fn print_summary(events: &[RedSecEvent], chains: &[AttackChain], paths: &SummaryPaths) {
    let unique_targets: usize = {
        let mut set = std::collections::HashSet::new();
        for e in events {
            set.insert(e.target.clone());
        }
        set.len()
    };
    let unique_techniques: usize = {
        let mut set = std::collections::HashSet::new();
        for e in events {
            if let Some(t) = &e.mitre_technique {
                if !t.is_empty() {
                    set.insert(t.clone());
                }
            }
        }
        set.len()
    };
    let highest = highest_severity(chains, events);

    println!();
    println!(
        "{}",
        style("  -- Summary ------------------------------------------", "cyan", false)
    );
    println!("  {:<28} {}", "Events parsed", events.len());
    println!("  {:<28} {}", "Chains found", chains.len());
    println!("  {:<28} {}", "Unique targets", unique_targets);
    println!("  {:<28} {}", "Unique MITRE techniques", unique_techniques);
    println!(
        "  {:<28} {}",
        "Highest severity",
        style(
            &highest.to_uppercase(),
            severity_color_name(&highest),
            true
        )
    );
    println!(
        "{}",
        style("  ----------------------------------------------------", "cyan", false)
    );
    println!("{}", style("  Output files:", "cyan", false));
    if let Some(p) = &paths.sec {
        println!("{}", style(&format!("    SEC  : {p}"), "green", false));
    }
    if let Some(p) = &paths.html {
        println!("{}", style(&format!("    HTML : {p}"), "green", false));
    }
    if let Some(p) = &paths.json {
        println!("{}", style(&format!("    JSON : {p}"), "green", false));
    }
    if let Some(p) = &paths.log {
        println!("{}", style(&format!("    LOG  : {p}"), "green", false));
    }
    if let Some(p) = &paths.logzilla_json {
        println!(
            "{}",
            style(&format!("    LOGZILLA JSON : {p}"), "green", false)
        );
    }
    for (label, p) in &paths.extra {
        println!(
            "{}",
            style(&format!("    {label} : {p}"), "green", false)
        );
    }
    println!();
}

fn print_reduction_metrics(metrics: &ReductionMetrics) {
    ok(&format!(
        "Alert reduction complete — {} -> {} events ({:.1}% reduction)",
        metrics.raw_count, metrics.reduced_count, metrics.reduction_pct
    ));
    if !metrics.template_coverage.is_empty() {
        info("Template coverage (distinct hosts per template):");
        let mut coverage = metrics.template_coverage.clone();
        coverage.sort_by_key(|item| std::cmp::Reverse(item.1));
        for (label, count) in &coverage {
            println!("    {count:>3} host(s) — {label}");
        }
        if let Some(most) = &metrics.most_widespread_template {
            let count = metrics
                .template_coverage
                .iter()
                .find(|(l, _)| l == most)
                .map(|(_, c)| *c)
                .unwrap_or(0);
            ok(&format!(
                "Most widespread template: '{most}' ({count} hosts)"
            ));
        }
    }
}

/// Run LLM template detection + alert reduction over the parsed events.
fn run_smart_correlate(
    args: &ScanArgs,
    all_events: &mut Vec<RedSecEvent>,
) -> Result<(), String> {
    let detector = TemplateDetector::with_config(
        &args.provider,
        args.llm_model.clone(),
        args.llm_base_url.clone(),
        args.llm_cache.clone(),
    );
    let assignments = detector.detect(all_events);
    let reducer = AlertReducer;
    let (reduced, metrics) = reducer.reduce(all_events, &assignments);
    *all_events = reduced;

    ok(&format!(
        "Smart correlation complete — {} -> {} events ({:.1}% reduction)",
        metrics.raw_count, metrics.reduced_count, metrics.reduction_pct
    ));
    if !metrics.template_coverage.is_empty() {
        info("Template coverage (distinct hosts per template):");
        let mut coverage = metrics.template_coverage.clone();
        coverage.sort_by_key(|item| std::cmp::Reverse(item.1));
        for (label, count) in &coverage {
            println!("    {count:>3} host(s) — {label}");
        }
        if let Some(most) = &metrics.most_widespread_template {
            let count = metrics
                .template_coverage
                .iter()
                .find(|(l, _)| l == most)
                .map(|(_, c)| *c)
                .unwrap_or(0);
            ok(&format!(
                "Most widespread template: '{most}' ({count} hosts)"
            ));
        }
    }
    Ok(())
}

/// Run offline alert clustering (MinHash or difflib) + reduction.
fn run_cluster_alerts(mode: &str, all_events: &mut Vec<RedSecEvent>) {
    let use_minhash = match mode {
        "minhash" => true,
        "difflib" => false,
        _ => all_events.len() > 200,
    };
    let engine_name = if use_minhash { "minhash" } else { "difflib" };
    info(&format!(
        "Running offline alert clustering ({engine_name}) over {} events...",
        all_events.len()
    ));
    let assignments = if use_minhash {
        minhash::cluster_events_minhash(all_events, minhash::MINHASH_THRESHOLD)
    } else {
        minhash::cluster_events_difflib(all_events, minhash::DIFFLIB_OFFLINE_THRESHOLD)
    };
    let reducer = AlertReducer;
    let (reduced, metrics) = reducer.reduce(all_events, &assignments);
    *all_events = reduced;
    print_reduction_metrics(&metrics);
}

fn validate_input_paths(args: &ScanArgs) -> Option<i32> {
    for (flag, _kind, path) in input_entries(args) {
        if let Some(p) = path {
            if !Path::new(p).exists() {
                eprintln!("Usage: redsec scan [OPTIONS]");
                eprintln!("Try 'redsec scan --help' for help.");
                eprintln!();
                // click reports the path with Python repr() in the message
                let quoted = if p.contains('\'') && !p.contains('"') {
                    format!("\"{}\"", p.replace('\\', "\\\\"))
                } else {
                    format!("'{}'", p.replace('\\', "\\\\"))
                };
                eprintln!("Error: Invalid value for '{flag}': Path {quoted} does not exist.");
                return Some(2);
            }
        }
    }
    if args.out_diff.is_some() && args.state.is_none() {
        eprintln!("Error: --out-diff requires --state (a baseline state file).");
        return Some(2);
    }
    None
}

fn run_tail_mode(args: &ScanArgs) -> i32 {
    let inputs: Vec<(String, String)> = input_entries(args)
        .into_iter()
        .filter_map(|(_flag, kind, p)| p.map(|path| (path.clone(), kind.to_string())))
        .collect();
    if inputs.is_empty() {
        err("No input files provided for --tail. Use --nmap, --nuclei, etc.");
        return 1;
    }
    let engine = match &args.rules_dir {
        Some(dir) => match CorrelationEngine::new(dir) {
            Ok(e) => e,
            Err(exc) => {
                warn(&format!(
                    "Correlation failed: {exc}. Using default rules."
                ));
                CorrelationEngine::with_default_rules()
            }
        },
        None => CorrelationEngine::with_default_rules(),
    };
    let opts = tail::TailOptions {
        interval: Duration::from_millis(args.interval_ms.max(10)),
        duration: if args.duration_seconds == 0 {
            None
        } else {
            Some(Duration::from_secs(args.duration_seconds))
        },
        out_log: args.out_log.clone(),
        redact: !args.no_redact,
    };
    info(&format!(
        "Tail mode: watching {} file(s), interval {}ms, duration {}s",
        inputs.len(),
        args.interval_ms,
        if args.duration_seconds == 0 {
            "∞".to_string()
        } else {
            args.duration_seconds.to_string()
        }
    ));
    tail::run(
        &inputs,
        &mut |kind, path| parse_kind(kind, path),
        &engine,
        &opts,
    )
}

fn cmd_scan(args: &ScanArgs) -> i32 {
    // click.Path(exists=True) validation happens before the command body runs
    // (so no banner is printed when a path is invalid).
    if let Some(code) = validate_input_paths(args) {
        return code;
    }

    println!(
        "{}",
        style(
            &format!("\nRedSEC v{VERSION} — scan starting\n"),
            "cyan",
            true
        )
    );

    if args.tail {
        return run_tail_mode(args);
    }

    // ── Step 1: Parse input files ──────────────────────────────────────────
    let provided: Vec<(String, String, String)> = input_entries(args)
        .into_iter()
        .filter_map(|(flag, kind, p)| {
            p.map(|path| (path.clone(), kind.to_string(), flag.to_string()))
        })
        .collect();

    if provided.is_empty() {
        err("No input files provided. Use --nmap, --nuclei, etc. Run with --help for options.");
        return 1;
    }

    info("Parsing input files...");
    let mut all_events: Vec<RedSecEvent> = Vec::new();
    let mut total_unparsed = 0usize;
    let mut total_ignored = 0usize;

    for (path, kind, _flag) in &provided {
        match parse_kind(kind, path) {
            Ok(outcome) => {
                let n = outcome.events.len();
                total_unparsed += outcome.stats.unparsed;
                total_ignored += outcome.stats.lines_ignored;
                if outcome.stats.unparsed > 0 {
                    warn(&format!(
                        "{kind}: {} event(s) from {} — {}",
                        n,
                        fs_basename(path),
                        outcome.stats.unparsed_summary()
                    ));
                } else {
                    ok(&format!(
                        "{kind}: {n} event(s) from {}",
                        fs_basename(path)
                    ));
                }
                all_events.extend(outcome.events);
            }
            Err(exc) => {
                warn(&format!(
                    "{kind}: failed to parse {} — {exc}",
                    fs_basename(path)
                ));
            }
        }
    }

    if total_unparsed > 0 {
        warn(&format!(
            "{total_unparsed} input line(s) could not be interpreted (ignored {total_ignored} banner/comment line(s)) — check that tool versions match the parsers."
        ));
    }

    if all_events.is_empty() {
        err("No events parsed from any input file. Check file formats.");
        return 1;
    }

    // ── Step 2: Smart correlation (optional, LLM) ───────────────────────────
    if args.smart_correlate {
        info("Running smart correlation (LLM template detection)...");
        if let Err(exc) = run_smart_correlate(args, &mut all_events) {
            warn(&format!(
                "Smart correlation failed: {exc}. Continuing with raw events."
            ));
        }
    }

    // ── Step 2b: Offline alert clustering (optional, no LLM) ────────────────
    if let Some(mode) = &args.cluster_alerts {
        run_cluster_alerts(mode, &mut all_events);
    }

    // ── Step 3: MITRE ATT&CK enrichment ────────────────────────────────────
    info(&format!(
        "Enriching events with MITRE ATT&CK v{} mapping...",
        mapper::attack_version()
    ));
    let mapper = MitreMapper;
    for event in all_events.iter_mut() {
        mapper.enrich(event);
    }
    ok(&format!("MITRE enrichment complete ({} events)", all_events.len()));

    // ── Step 4: Detection risk scoring ─────────────────────────────────────
    info("Scoring detection risk...");
    let scorer = DetectionScorer;
    scorer.enrich_events(&mut all_events);
    let sum_risk: f64 = all_events.iter().map(|e| e.detection_risk.unwrap_or(0.0)).sum();
    let avg_risk = if all_events.is_empty() {
        0.0
    } else {
        py_round(sum_risk / all_events.len() as f64, 3)
    };
    ok(&format!("Detection risk scored (average: {avg_risk:.3})"));

    // ── Step 5: Correlation ────────────────────────────────────────────────
    info("Running correlation engine...");
    let chains: Vec<AttackChain> = match &args.rules_dir {
        Some(dir) => match CorrelationEngine::new(dir) {
            Ok(engine) => {
                let c = engine.correlate(&all_events);
                ok(&format!("Correlation complete — {} chain(s) found", c.len()));
                c
            }
            Err(exc) => {
                warn(&format!(
                    "Correlation failed: {exc}. Continuing without chains."
                ));
                Vec::new()
            }
        },
        None => {
            let engine = CorrelationEngine::with_default_rules();
            let c = engine.correlate(&all_events);
            ok(&format!("Correlation complete — {} chain(s) found", c.len()));
            c
        }
    };

    // ── Step 5b: Secret redaction (default ON) ──────────────────────────────
    let mut chains = chains;
    if !args.no_redact {
        redact::redact_events(&mut all_events);
        for chain in chains.iter_mut() {
            redact::redact_events(&mut chain.events);
        }
        ok("Secret redaction applied to events and chains (use --no-redact to disable)");
    } else {
        warn("Secret redaction DISABLED (--no-redact) — outputs may contain credentials/hashes");
    }

    // ── Step 5c: Engagement state / baseline diff (optional) ────────────────
    let mut diff_for_html: Option<state::DiffSummary> = None;
    if let Some(state_path) = &args.state {
        info(&format!("Loading engagement state: {state_path}"));
        let prev = match state::load_state(state_path) {
            Ok(p) => p,
            Err(exc) => {
                warn(&format!("State file unreadable ({exc}); treating as fresh baseline."));
                None
            }
        };
        let now_iso = iso_py(&now_utc());
        let (new_state, diff) =
            state::build_state(prev.as_ref(), &all_events, &chains, &now_iso);
        if diff.baseline_loaded {
            ok(&format!(
                "Diff vs baseline: +{} new event(s), -{} resolved, +{} new chain(s), -{} resolved ({} unchanged event(s))",
                diff.new_events.len(),
                diff.resolved_events.len(),
                diff.new_chains.len(),
                diff.resolved_chains.len(),
                diff.unchanged_events
            ));
            diff_for_html = Some(diff.clone());
        } else {
            ok(&format!(
                "Baseline state created: {} event(s), {} chain(s) recorded",
                new_state.events.len(),
                new_state.chains.len()
            ));
        }
        match state::save_state(state_path, &new_state) {
            Ok(p) => ok(&format!("State saved to: {p}")),
            Err(exc) => warn(&format!("State save failed: {exc}")),
        }
        if let Some(out_diff) = &args.out_diff {
            let payload = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "redsec_version": VERSION,
                "generated_at": now_iso,
                "diff": diff,
            });
            match redsec::exporters::write_text(
                out_diff,
                &serde_json::to_string_pretty(&payload).unwrap_or_default(),
            ) {
                Ok(p) => ok(&format!("Diff written to: {p}")),
                Err(exc) => warn(&format!("Diff export failed: {exc}")),
            }
        }
    }

    // ── Step 6: SEC export ─────────────────────────────────────────────────
    info("Exporting SEC .conf file...");
    let sec_exporter = SecExporter;
    let sec_path: Option<String> = {
        let res = if !chains.is_empty() {
            sec_exporter.export_all(&chains, &args.out_sec)
        } else {
            sec_exporter.export_events(&all_events, &args.out_sec)
        };
        match res {
            Ok(p) => {
                ok(&format!("SEC rules written to: {p}"));
                Some(p)
            }
            Err(exc) => {
                warn(&format!("SEC export failed: {exc}"));
                None
            }
        }
    };

    // ── Step 7: HTML report ────────────────────────────────────────────────
    info("Generating HTML report...");
    let html_exporter = HtmlExporter;
    let html_ctx = ReportContext {
        diff: diff_for_html.clone(),
    };
    let html_path: Option<String> = {
        let res = if !chains.is_empty() {
            html_exporter.export_all_with_context(&chains, &args.out_html, &html_ctx)
        } else {
            // Wrap all events in a single chain for display.
            let fallback = events_to_chain(&all_events);
            html_exporter.export_all_with_context(
                std::slice::from_ref(&fallback),
                &args.out_html,
                &html_ctx,
            )
        };
        match res {
            Ok(p) => {
                ok(&format!("HTML report written to: {p}"));
                Some(p)
            }
            Err(exc) => {
                warn(&format!("HTML export failed: {exc}"));
                None
            }
        }
    };

    // ── Step 8: JSON export (optional) ─────────────────────────────────────
    let mut json_path: Option<String> = None;
    if let Some(out_json) = &args.out_json {
        info("Exporting JSON...");
        let meta = JsonMeta {
            redaction: !args.no_redact,
            attack_version: mapper::attack_version().to_string(),
        };
        match export_json(&all_events, &chains, out_json, &meta) {
            Ok(p) => {
                ok(&format!("JSON written to: {p}"));
                json_path = Some(p);
            }
            Err(exc) => warn(&format!("JSON export failed: {exc}")),
        }
    }

    // ── Step 8b: v2 SIEM / detection-engineering exports ───────────────────
    let mut extra_paths: Vec<(String, String)> = Vec::new();
    if let Some(path) = &args.out_ecs {
        info("Exporting ECS JSON-lines...");
        match ecs::export(&all_events, &chains, path) {
            Ok(p) => {
                ok(&format!("ECS written to: {p}"));
                extra_paths.push(("ECS".to_string(), p));
            }
            Err(exc) => warn(&format!("ECS export failed: {exc}")),
        }
    }
    if let Some(path) = &args.out_ocsf {
        info("Exporting OCSF JSON-lines...");
        match ocsf::export(&all_events, &chains, path) {
            Ok(p) => {
                ok(&format!("OCSF written to: {p}"));
                extra_paths.push(("OCSF".to_string(), p));
            }
            Err(exc) => warn(&format!("OCSF export failed: {exc}")),
        }
    }
    if let Some(path) = &args.out_cef {
        info("Exporting CEF...");
        match cef::export(&all_events, &chains, path) {
            Ok(p) => {
                ok(&format!("CEF written to: {p}"));
                extra_paths.push(("CEF".to_string(), p));
            }
            Err(exc) => warn(&format!("CEF export failed: {exc}")),
        }
    }
    if let Some(path) = &args.out_sigma {
        info("Exporting Sigma rules...");
        match sigma::export(&all_events, &chains, path) {
            Ok(p) => {
                ok(&format!("Sigma rules written to: {p}"));
                extra_paths.push(("SIGMA".to_string(), p));
            }
            Err(exc) => warn(&format!("Sigma export failed: {exc}")),
        }
    }
    if let Some(path) = &args.out_splunk {
        info("Exporting Splunk HEC JSON...");
        match splunk::export(&all_events, &chains, path) {
            Ok(p) => {
                ok(&format!("Splunk HEC JSON written to: {p}"));
                extra_paths.push(("SPLUNK".to_string(), p));
            }
            Err(exc) => warn(&format!("Splunk HEC export failed: {exc}")),
        }
    }
    if let Some(url) = &args.push_splunk {
        info("Pushing events to Splunk HEC...");
        let token = match &args.splunk_token {
            Some(t) if !t.is_empty() => Some(t.clone()),
            _ => std::env::var("SPLUNK_HEC_TOKEN").ok().filter(|t| !t.is_empty()),
        };
        match token {
            None => err("Splunk HEC push requested but no token provided. Use --splunk-token or set SPLUNK_HEC_TOKEN."),
            Some(token) => {
                let payload = splunk::render_hec(&all_events, &chains);
                match splunk::push(url, &token, &payload) {
                    Ok(code) => ok(&format!("Splunk HEC push complete (HTTP {code})")),
                    Err(exc) => warn(&format!("Splunk HEC push failed: {exc}")),
                }
            }
        }
    }

    if let Some(url) = &args.push_webhook {
        info("Pushing events to webhook...");
        let token = match &args.webhook_token {
            Some(t) if !t.is_empty() => Some(t.clone()),
            _ => std::env::var("REDSEC_WEBHOOK_TOKEN").ok().filter(|t| !t.is_empty()),
        };
        let payload = webhook::build_payload(&all_events, &chains).to_string();
        match webhook::push(url, token.as_deref(), &payload) {
            Ok(code) => ok(&format!("Webhook push complete (HTTP {code})")),
            Err(exc) => warn(&format!("Webhook push failed: {exc}")),
        }
    }

    // ── Step 9: SEC log file (optional) ────────────────────────────────────
    let mut log_path: Option<String> = None;
    if let Some(out_log) = &args.out_log {
        info("Writing SEC-compatible event log...");
        let result: Result<String, String> = (|| {
            let abs_log = abspath(out_log);
            if let Some(parent) = Path::new(&abs_log).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
                }
            }
            let mut content = String::new();
            for event in &all_events {
                content.push_str(&event.to_sec_line());
                content.push('\n');
            }
            std::fs::write(&abs_log, content).map_err(|e| format!("{e}"))?;
            Ok(abs_log)
        })();
        match result {
            Ok(abs_log) => {
                ok(&format!(
                    "SEC log written to: {abs_log} ({} line(s))",
                    all_events.len()
                ));
                log_path = Some(abs_log);
            }
            Err(exc) => warn(&format!("SEC log export failed: {exc}")),
        }
    }

    // ── Step 10: LogZilla JSON export (optional) ───────────────────────────
    let mut logzilla_json_path: Option<String> = None;
    if let Some(out_lz) = &args.out_logzilla_json {
        info("Exporting LogZilla JSON lines...");
        let exporter = LogzillaExporter;
        let chains_ref = if chains.is_empty() {
            None
        } else {
            Some(chains.as_slice())
        };
        match exporter.export_to_file(&all_events, out_lz, chains_ref) {
            Ok(p) => {
                ok(&format!("LogZilla JSON written to: {p}"));
                logzilla_json_path = Some(p);
            }
            Err(exc) => warn(&format!("LogZilla JSON export failed: {exc}")),
        }
    }

    // ── Step 11: Push to LogZilla (optional) ───────────────────────────────
    if let Some(push_url) = &args.push_logzilla {
        info("Pushing events to LogZilla...");
        let token = match &args.logzilla_token {
            Some(t) if !t.is_empty() => Some(t.clone()),
            _ => std::env::var("LOGZILLA_TOKEN").ok().filter(|t| !t.is_empty()),
        };
        match token {
            None => {
                err("LogZilla push requested but no token provided. Use --logzilla-token or set LOGZILLA_TOKEN.");
            }
            Some(token) => {
                let exporter = LogzillaExporter;
                let chains_ref = if chains.is_empty() {
                    None
                } else {
                    Some(chains.as_slice())
                };
                match exporter.push_to_logzilla(
                    &all_events,
                    push_url,
                    &token,
                    chains_ref,
                    100,
                    3,
                    1.0,
                    10.0,
                    args.logzilla_fresh_timestamps,
                ) {
                    Ok(result) => {
                        ok(&format!(
                            "LogZilla push complete — sent={} failed={}",
                            result.sent, result.failed
                        ));
                        for e in &result.errors {
                            warn(&format!("LogZilla: {e}"));
                        }
                    }
                    Err(exc) => warn(&format!("LogZilla push failed: {exc}")),
                }
            }
        }
    }

    // ── Step 12: Summary table ─────────────────────────────────────────────
    print_summary(
        &all_events,
        &chains,
        &SummaryPaths {
            sec: sec_path,
            html: html_path,
            json: json_path,
            log: log_path,
            logzilla_json: logzilla_json_path,
            extra: extra_paths,
        },
    );

    // ── Step 13: --fail-on gate ─────────────────────────────────────────────
    if let Some(threshold) = &args.fail_on {
        let highest = highest_severity(&chains, &all_events);
        if severity_rank(&highest) >= severity_rank(threshold) {
            eprintln!(
                "  [x] FAIL-ON: highest severity '{highest}' meets threshold '{threshold}'"
            );
            return 3;
        }
    }

    0
}

fn main() {
    load_dotenv();
    let cli = Cli::parse();
    let code = match &cli.command {
        Commands::Version => {
            cmd_version();
            0
        }
        Commands::LogzillaTest { url, token } => cmd_logzilla_test(url, token.as_deref()),
        Commands::Scan(args) => cmd_scan(args),
    };
    if code != 0 {
        std::process::exit(code);
    }
}
