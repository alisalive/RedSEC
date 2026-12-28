//! HTML report exporter for RedSEC.
//!
//! Generates dark-theme HTML reports with attack chain timelines, MITRE
//! technique badges, severity colour-coding, and SEC export hints.
//! The markup mirrors the original Jinja2 template (with HTML autoescaping).

use std::collections::HashSet;

use crate::models::chain::AttackChain;
use crate::util::{abspath, iso_sec_z, now_utc};

const REDSEC_VERSION: &str = "2.0.0";

pub fn severity_color(sev: &str) -> &'static str {
    match sev.to_lowercase().as_str() {
        "critical" => "#ff4444",
        "high" => "#ff8800",
        "medium" => "#ffcc00",
        "low" => "#44aa44",
        "info" => "#4488ff",
        _ => "#888888",
    }
}

pub fn tool_color(tool: &str) -> &'static str {
    match tool.to_lowercase().as_str() {
        "nmap" => "#4488ff",
        "subfinder" => "#aa44ff",
        "ffuf" => "#ff8800",
        "feroxbuster" => "#ff6644",
        "nuclei" => "#ff4444",
        "sqlmap" => "#ff44aa",
        "hydra" => "#ffcc00",
        "metasploit" => "#44ffaa",
        "impacket" => "#44ddff",
        _ => "#888888",
    }
}

pub fn risk_color(risk: f64) -> &'static str {
    if risk >= 0.75 {
        "#ff4444"
    } else if risk >= 0.5 {
        "#ff8800"
    } else if risk >= 0.25 {
        "#ffcc00"
    } else {
        "#44aa44"
    }
}

/// MarkupSafe-compatible HTML escaping (matches Jinja2 autoescape=True).
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '>' => out.push_str("&gt;"),
            '<' => out.push_str("&lt;"),
            '\'' => out.push_str("&#39;"),
            '"' => out.push_str("&#34;"),
            other => out.push(other),
        }
    }
    out
}

pub fn duration_str(chain: &AttackChain) -> String {
    let micros = (chain.end_time - chain.start_time)
        .num_microseconds()
        .unwrap_or(0);
    let total = micros / 1_000_000; // Python int(total_seconds()) truncates toward zero
    if total >= 3600 {
        let h = total / 3600;
        let rem = total % 3600;
        let m = rem / 60;
        let s = rem % 60;
        format!("{h}h {m}m {s}s")
    } else if total >= 60 {
        let m = total / 60;
        let s = total % 60;
        format!("{m}m {s}s")
    } else {
        format!("{total}s")
    }
}

pub fn overall_severity(chains: &[AttackChain]) -> String {
    fn rank(s: &str) -> i32 {
        match s {
            "info" => 0,
            "low" => 1,
            "medium" => 2,
            "high" => 3,
            "critical" => 4,
            _ => 0,
        }
    }
    let mut best = "info".to_string();
    for chain in chains {
        if rank(&chain.severity) > rank(&best) {
            best = chain.severity.clone();
        }
    }
    best
}

const HTML_HEAD: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RedSEC Report</title>
<style>
  :root {
    --bg:        #0d1117;
    --bg2:       #161b22;
    --bg3:       #21262d;
    --border:    #30363d;
    --text:      #c9d1d9;
    --text-dim:  #8b949e;
    --text-head: #f0f6fc;
    --accent:    #58a6ff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, monospace; font-size: 14px; line-height: 1.6; }

  /* Layout */
  .container { max-width: 1200px; margin: 0 auto; padding: 24px 16px; }

  /* Header */
  .site-header { border-bottom: 1px solid var(--border); padding-bottom: 24px; margin-bottom: 32px; }
  .logo { font-size: 28px; font-weight: 700; color: var(--text-head); letter-spacing: 2px; }
  .logo span { color: var(--accent); }
  .meta { color: var(--text-dim); font-size: 12px; margin-top: 6px; }
  .overall-severity { display: inline-block; margin-top: 10px; padding: 4px 14px; border-radius: 20px; font-weight: 700; font-size: 13px; }

  /* Summary cards */
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 16px; margin-bottom: 40px; }
  .card { background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }
  .card-value { font-size: 32px; font-weight: 700; color: var(--text-head); }
  .card-label { color: var(--text-dim); font-size: 12px; margin-top: 4px; text-transform: uppercase; letter-spacing: 1px; }

  /* Chain block */
  .chain { background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 32px; overflow: hidden; }
  .chain-header { padding: 18px 24px; border-bottom: 1px solid var(--border); display: flex; align-items: center; flex-wrap: wrap; gap: 12px; }
  .chain-name { font-size: 18px; font-weight: 700; color: var(--text-head); flex: 1; }
  .chain-meta { color: var(--text-dim); font-size: 12px; white-space: nowrap; }

  /* Badges */
  .badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; color: #fff; white-space: nowrap; }
  .badge-severity { font-size: 13px; padding: 4px 14px; }
  .mitre-list { padding: 10px 24px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .mitre-label { color: var(--text-dim); font-size: 12px; margin-right: 4px; }
  .mitre-badge { background: #1f3560; border: 1px solid #3b5ba5; color: #93c5fd; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }

  /* Timeline table */
  .timeline { width: 100%; border-collapse: collapse; }
  .timeline th { background: var(--bg3); color: var(--text-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 1px; padding: 8px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  .timeline td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 13px; }
  .timeline tr:last-child td { border-bottom: none; }
  .timeline tr:hover td { background: var(--bg3); }
  .ts { font-family: monospace; color: var(--text-dim); white-space: nowrap; font-size: 12px; }
  .target { font-family: monospace; color: var(--accent); }
  .port { font-family: monospace; color: var(--text-dim); }
  .desc { color: var(--text); }
  .risk-bar-wrap { display: flex; align-items: center; gap: 6px; min-width: 80px; }
  .risk-bar-bg { background: var(--bg3); border-radius: 4px; height: 6px; flex: 1; overflow: hidden; }
  .risk-bar-fill { height: 100%; border-radius: 4px; }
  .risk-val { font-size: 11px; color: var(--text-dim); white-space: nowrap; }

  /* SEC hint */
  .sec-hint { padding: 14px 24px; background: var(--bg3); border-top: 1px solid var(--border); font-size: 12px; color: var(--text-dim); font-family: monospace; }
  .sec-hint strong { color: var(--accent); }

  /* Footer */
  .footer { text-align: center; color: var(--text-dim); font-size: 12px; padding: 32px 0 16px; border-top: 1px solid var(--border); margin-top: 40px; }
  .footer a { color: var(--accent); text-decoration: none; }

  /* v2: ATT&CK heatmap, filter, diff, telemetry */
  .section-title { font-size: 16px; font-weight: 700; color: var(--text-head); margin: 0 0 12px 0; letter-spacing: 0.5px; }
  .attack-matrix { background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 32px; overflow-x: auto; }
  .heatmap { border-collapse: collapse; width: 100%; font-size: 12px; }
  .heatmap th, .heatmap td { border: 1px solid var(--border); padding: 4px 6px; text-align: center; }
  .heatmap th.tactic-col { color: var(--text-dim); font-weight: 600; font-size: 10px; text-transform: uppercase; white-space: nowrap; }
  .heatmap th.tech-name { text-align: left; color: var(--text); font-weight: 500; white-space: nowrap; }
  .heatmap td.hm-hit { min-width: 22px; }
  .heatmap td.hm-empty { background: var(--bg); }
  .filter-bar { margin-bottom: 16px; }
  .filter-bar input { width: 100%; padding: 10px 12px; background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; color: var(--text); font-size: 14px; }
  .telemetry { color: var(--text-dim); font-size: 11px; margin-top: 2px; }
  .diff-summary { background: var(--bg2); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 32px; }
  .diff-summary ul { margin: 6px 0 0 18px; }
  .chain-flow { padding: 10px 24px; border-bottom: 1px solid var(--border); font-size: 12px; color: var(--text-dim); font-family: monospace; }
  .flow-arrow { color: var(--accent); }
  .flow-step { background: var(--bg3); padding: 2px 6px; border-radius: 4px; color: var(--text); }
  .diff-new { color: #ff8800; }
  .diff-resolved { color: #44aa44; }

  /* Responsive */
  @media (max-width: 640px) {
    .chain-header { flex-direction: column; align-items: flex-start; }
    .summary-grid { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <header class="site-header">
    <div class="logo"><span style="color:#ff4444">RED</span><span>SEC</span></div>
"##;

fn text_color_for(sev: &str) -> &'static str {
    if sev == "medium" {
        "#111"
    } else {
        "#fff"
    }
}

/// Extra report context (v2): baseline diff to display.
#[derive(Clone, Debug, Default)]
pub struct ReportContext {
    pub diff: Option<crate::state::DiffSummary>,
}

fn render_with_ctx(chains: &[AttackChain], generated_at: &str, ctx: &ReportContext) -> String {
    let mut all_targets: HashSet<String> = HashSet::new();
    let mut all_techniques: HashSet<String> = HashSet::new();
    let mut total_events = 0usize;
    for chain in chains {
        total_events += chain.events.len();
        for event in &chain.events {
            all_targets.insert(event.target.clone());
        }
        for t in &chain.mitre_techniques {
            all_techniques.insert(t.clone());
        }
    }
    let overall = overall_severity(chains);
    let total_chains = chains.len();

    let mut out = String::new();
    out.push_str(HTML_HEAD);
    out.push_str(&format!(
        "    <div class=\"meta\">Generated {generated_at} &nbsp;|&nbsp; RedSEC v{REDSEC_VERSION}</div>\n"
    ));
    out.push_str("    <div>\n      <span class=\"badge badge-severity overall-severity\"\n");
    out.push_str(&format!(
        "            style=\"background:{}; color:{}\">\n",
        severity_color(&overall),
        text_color_for(&overall)
    ));
    out.push_str(&format!("        {}\n", esc(&overall.to_uppercase())));
    out.push_str("      </span>\n    </div>\n  </header>\n\n  <!-- Summary -->\n  <section class=\"summary-grid\">\n");
    out.push_str(&format!(
        "    <div class=\"card\"><div class=\"card-value\">{total_chains}</div><div class=\"card-label\">Attack Chains</div></div>\n"
    ));
    out.push_str(&format!(
        "    <div class=\"card\"><div class=\"card-value\">{total_events}</div><div class=\"card-label\">Total Events</div></div>\n"
    ));
    out.push_str(&format!(
        "    <div class=\"card\"><div class=\"card-value\">{}</div><div class=\"card-label\">Unique Targets</div></div>\n",
        all_targets.len()
    ));
    out.push_str(&format!(
        "    <div class=\"card\"><div class=\"card-value\">{}</div><div class=\"card-label\">MITRE Techniques</div></div>\n",
        all_techniques.len()
    ));
    out.push_str("  </section>\n\n");

    // ── v2: baseline diff (when a previous state was loaded) ────────────────
    if let Some(diff) = &ctx.diff {
        if diff.baseline_loaded {
            out.push_str("  <section class=\"diff-summary\">\n");
            out.push_str("    <h2 class=\"section-title\">Changes since baseline</h2>\n");
            out.push_str(&format!(
                "    <div><span class=\"diff-new\">+{}</span> new event(s), <span class=\"diff-resolved\">-{}</span> resolved event(s) &nbsp;|&nbsp; <span class=\"diff-new\">+{}</span> new chain(s), <span class=\"diff-resolved\">-{}</span> resolved chain(s)</div>\n",
                diff.new_events.len(),
                diff.resolved_events.len(),
                diff.new_chains.len(),
                diff.resolved_chains.len()
            ));
            if !diff.new_chains.is_empty() {
                out.push_str("    <ul class=\"diff-new\">\n");
                for c in &diff.new_chains {
                    out.push_str(&format!(
                        "      <li>NEW chain: {} ({}) — {}</li>\n",
                        esc(&c.name),
                        esc(&c.severity),
                        esc(&c.targets.join(", "))
                    ));
                }
                out.push_str("    </ul>\n");
            }
            if !diff.resolved_chains.is_empty() {
                out.push_str("    <ul class=\"diff-resolved\">\n");
                for c in &diff.resolved_chains {
                    out.push_str(&format!(
                        "      <li>RESOLVED chain: {} ({}) — {}</li>\n",
                        esc(&c.name),
                        esc(&c.severity),
                        esc(&c.targets.join(", "))
                    ));
                }
                out.push_str("    </ul>\n");
            }
            out.push_str("  </section>\n\n");
        }
    }

    // ── v2: ATT&CK technique × tactic heatmap ───────────────────────────────
    out.push_str(&render_attack_heatmap(chains));
    out.push_str(&render_host_summary(chains));

    // ── v2: client-side chain filter (inline, no external deps) ─────────────
    out.push_str("  <div class=\"filter-bar\">\n    <input id=\"chain-filter\" type=\"search\" placeholder=\"Filter chains by target, tool, technique, description…\" aria-label=\"Filter chains\">\n  </div>\n\n");

    out.push_str("  <!-- Chains -->\n  ");

    for chain in chains {
        let sev = chain.severity.clone();
        let sev_color = severity_color(&sev);
        let dark_text = sev == "medium";

        // loop body begins after the {% for %} tag
        out.push('\n');
        out.push_str("  \n  \n  \n");
        out.push_str("  <section class=\"chain\">\n");
        out.push_str("\n    <div class=\"chain-header\">\n");
        out.push_str(&format!(
            "      <span class=\"chain-name\">{}</span>\n",
            esc(&chain.name)
        ));
        out.push_str("      <span class=\"badge badge-severity\"\n");
        out.push_str(&format!(
            "            style=\"background:{sev_color}; color:{}\">\n",
            if dark_text { "#111" } else { "#fff" }
        ));
        out.push_str(&format!("        {}\n", esc(&sev.to_uppercase())));
        out.push_str("      </span>\n");
        out.push_str(&format!(
            "      <span class=\"chain-meta\">{} events</span>\n",
            chain.events.len()
        ));
        out.push_str(&format!(
            "      <span class=\"chain-meta\">{}</span>\n",
            duration_str(chain)
        ));
        out.push_str("    </div>\n\n");

        // v2: compact chain flow (kill-chain steps in order)
        out.push_str("    <div class=\"chain-flow\">\n      ");
        for (i, e) in chain.events.iter().enumerate() {
            if i > 0 {
                out.push_str(" <span class=\"flow-arrow\">→</span> ");
            }
            out.push_str(&format!(
                "<span class=\"flow-step\">{}</span>",
                esc(&format!("{}:{}", e.tool, e.event_type))
            ));
        }
        out.push_str("\n    </div>\n\n");

        // {% if chain.mitre_techniques %} ... {% endif %}
        out.push_str("    ");
        if !chain.mitre_techniques.is_empty() {
            out.push_str("\n    <div class=\"mitre-list\">\n");
            out.push_str("      <span class=\"mitre-label\">MITRE ATT&CK</span>\n");
            out.push_str("      ");
            for tid in &chain.mitre_techniques {
                out.push_str(&format!(
                    "\n      <span class=\"mitre-badge\">{}</span>\n      ",
                    esc(tid)
                ));
            }
            out.push_str("\n    </div>\n    ");
        }
        out.push_str("\n\n    <table class=\"timeline\">\n      <thead>\n        <tr>\n          <th>Timestamp</th>\n          <th>Tool</th>\n          <th>Event Type</th>\n          <th>Target</th>\n          <th>Port</th>\n          <th>Description</th>\n          <th>Risk</th>\n        </tr>\n      </thead>\n      <tbody>\n        ");

        for event in &chain.events {
            out.push('\n');
            out.push_str("        \n        \n        \n");
            out.push_str("        <tr>\n");
            out.push_str(&format!(
                "          <td class=\"ts\">{}</td>\n",
                event.timestamp.format("%Y-%m-%d %H:%M:%S")
            ));
            out.push_str("          <td>\n");
            out.push_str(&format!(
                "            <span class=\"badge\" style=\"background:{}\">{}</span>\n",
                tool_color(&event.tool),
                esc(&event.tool)
            ));
            out.push_str("          </td>\n          <td>\n");
            out.push_str(&format!(
                "            <span class=\"badge\" style=\"background:{}; color:{}\">\n",
                severity_color(&event.severity),
                text_color_for(&event.severity)
            ));
            out.push_str(&format!("              {}\n", esc(&event.event_type)));
            out.push_str("            </span>\n          </td>\n");
            out.push_str(&format!(
                "          <td class=\"target\">{}</td>\n",
                esc(&event.target)
            ));
            let port_str = match event.port {
                Some(p) if p != 0 => p.to_string(),
                _ => "&amp;mdash;".to_string(),
            };
            out.push_str(&format!("          <td class=\"port\">{port_str}</td>\n"));
            let needs = event.log_source.clone().unwrap_or_else(|| {
                crate::telemetry::suggested_log_source(&event.event_type).to_string()
            });
            out.push_str(&format!(
                "          <td class=\"desc\">{}<div class=\"telemetry\">Needs: {}</div></td>\n",
                esc(&event.description),
                esc(&needs)
            ));
            out.push_str("          <td>\n            ");

            match event.detection_risk {
                Some(risk) => {
                    let width = (risk * 100.0) as i64;
                    let factors = if event.risk_factors.is_empty() {
                        String::new()
                    } else {
                        format!(" title=\"{}\"", esc(&event.risk_factors.join(" · ")))
                    };
                    out.push_str(&format!("\n            <div class=\"risk-bar-wrap\"{factors}>\n              <div class=\"risk-bar-bg\">\n                <div class=\"risk-bar-fill\"\n"));
                    out.push_str(&format!(
                        "                     style=\"width:{width}%;\n                            background:{}\">\n",
                        risk_color(risk)
                    ));
                    out.push_str("                </div>\n              </div>\n");
                    out.push_str(&format!(
                        "              <span class=\"risk-val\">{:.2}</span>\n",
                        risk
                    ));
                    out.push_str("            </div>\n            ");
                }
                None => {
                    out.push_str("\n            <span style=\"color:var(--text-dim)\">—</span>\n            ");
                }
            }

            out.push_str("\n          </td>\n        </tr>\n        ");
        }

        out.push_str("\n      </tbody>\n    </table>\n\n    <div class=\"sec-hint\">\n      <strong>SEC export hint:</strong>\n");
        out.push_str(&format!(
            "      redsec export --format sec --chain \"{}\" --output report.conf\n",
            esc(&chain.name)
        ));
        out.push_str("      &nbsp;&nbsp;|&nbsp;&nbsp;\n      then: sec --conf=report.conf --input=logfile.log\n    </div>\n\n  </section>\n  ");
    }

    out.push_str("\n\n  <script>\n  (function(){var i=document.getElementById('chain-filter');if(!i)return;i.addEventListener('input',function(){var q=i.value.toLowerCase();var cs=document.querySelectorAll('.chain');for(var k=0;k<cs.length;k++){cs[k].style.display=(!q||cs[k].textContent.toLowerCase().indexOf(q)>=0)?'':'none';}});})();\n  </script>\n");
    out.push_str("\n\n  <footer class=\"footer\">\n    Generated by <strong>RedSEC v");
    out.push_str(REDSEC_VERSION);
    out.push_str("</strong> &mdash;\n    SEC integration: <a href=\"https://github.com/simple-evcorr/sec\" target=\"_blank\">Risto Vaarandi's SEC</a>\n  </footer>\n\n</div>\n</body>\n</html>");
    out
}

/// Render the per-host summary (events, chains, max risk, techniques).
fn render_host_summary(chains: &[AttackChain]) -> String {
    struct HostStat {
        host: String,
        events: usize,
        chains: Vec<String>,
        techniques: Vec<String>,
        max_risk: f64,
    }
    let mut hosts: Vec<HostStat> = Vec::new();
    for chain in chains {
        for event in &chain.events {
            if !hosts.iter().any(|h| h.host == event.target) {
                hosts.push(HostStat {
                    host: event.target.clone(),
                    events: 0,
                    chains: Vec::new(),
                    techniques: Vec::new(),
                    max_risk: 0.0,
                });
            }
            let entry = hosts.iter_mut().find(|h| h.host == event.target).unwrap();
            entry.events += 1;
            if !entry.chains.contains(&chain.name) {
                entry.chains.push(chain.name.clone());
            }
            if let Some(t) = &event.mitre_technique {
                if !t.is_empty() && !entry.techniques.contains(t) {
                    entry.techniques.push(t.clone());
                }
            }
            if let Some(r) = event.detection_risk {
                if r > entry.max_risk {
                    entry.max_risk = r;
                }
            }
        }
    }
    if hosts.is_empty() {
        return String::new();
    }
    hosts.sort_by(|a, b| b.events.cmp(&a.events).then(a.host.cmp(&b.host)));
    let mut out = String::new();
    out.push_str("  <section class=\"attack-matrix\">\n");
    out.push_str("    <h2 class=\"section-title\">Per-host timeline</h2>\n");
    out.push_str("    <table class=\"heatmap\">\n      <thead>\n        <tr><th class=\"tech-name\">Host</th><th class=\"tactic-col\">Events</th><th class=\"tactic-col\">Chains</th><th class=\"tactic-col\">Max risk</th><th class=\"tech-name\">Techniques</th></tr>\n      </thead>\n      <tbody>\n");
    for h in &hosts {
        out.push_str(&format!(
            "        <tr><th class=\"tech-name\">{}</th><td>{}</td><td>{}</td><td>{:.2}</td><td class=\"tech-name\">{}</td></tr>\n",
            esc(&h.host),
            h.events,
            h.chains.len(),
            h.max_risk,
            esc(&h.techniques.join(", "))
        ));
    }
    out.push_str("      </tbody>\n    </table>\n  </section>\n\n");
    out
}

/// Render the ATT&CK technique × tactic heatmap section (empty string when
/// no technique is present on any event).
fn render_attack_heatmap(chains: &[AttackChain]) -> String {
    // technique id -> (count, tactics)
    let mut techs: Vec<(String, usize, Vec<String>, String)> = Vec::new(); // id, count, tactics, name
    for chain in chains {
        for event in &chain.events {
            let Some(tid) = &event.mitre_technique else {
                continue;
            };
            if tid.is_empty() {
                continue;
            }
            let tactics: Vec<String> = if !event.mitre_tactics.is_empty() {
                event.mitre_tactics.clone()
            } else {
                crate::mitre::mapper::lookup(tid)
                    .map(crate::mitre::mapper::tactic_displays)
                    .unwrap_or_default()
            };
            let name = event
                .mitre_technique_name
                .clone()
                .or_else(|| crate::mitre::mapper::lookup(tid).map(|d| d.name.clone()))
                .unwrap_or_default();
            if let Some(entry) = techs.iter_mut().find(|(id, _, _, _)| id == tid) {
                entry.1 += 1;
                for t in tactics {
                    if !entry.2.contains(&t) {
                        entry.2.push(t);
                    }
                }
            } else {
                techs.push((tid.clone(), 1, tactics, name));
            }
        }
    }
    if techs.is_empty() {
        return String::new();
    }
    let tactic_cols = crate::mitre::mapper::tactic_order();
    let max_count = techs.iter().map(|(_, c, _, _)| *c).max().unwrap_or(1).max(1);

    let mut out = String::new();
    out.push_str("  <section class=\"attack-matrix\">\n");
    out.push_str("    <h2 class=\"section-title\">MITRE ATT&amp;CK coverage</h2>\n");
    out.push_str("    <table class=\"heatmap\">\n      <thead>\n        <tr><th class=\"tech-name\">Technique</th>");
    for t in &tactic_cols {
        out.push_str(&format!("<th class=\"tactic-col\">{}</th>", esc(t)));
    }
    out.push_str("<th class=\"tactic-col\">Count</th></tr>\n      </thead>\n      <tbody>\n");
    // Stable order: highest count first, then by id.
    let mut sorted = techs.clone();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (tid, count, tactics, name) in &sorted {
        let alpha = 0.20 + 0.75 * (*count as f64 / max_count as f64);
        out.push_str(&format!(
            "        <tr><th class=\"tech-name\" title=\"{}\">{} {}</th>",
            esc(name),
            esc(tid),
            esc(name)
        ));
        for t in &tactic_cols {
            if tactics.iter().any(|x| x == t) {
                out.push_str(&format!(
                    "<td class=\"hm-hit\" style=\"background:rgba(255,68,68,{:.2})\" title=\"{} ×{}\"></td>",
                    alpha,
                    esc(t),
                    count
                ));
            } else {
                out.push_str("<td class=\"hm-empty\"></td>");
            }
        }
        out.push_str(&format!("<td>{}</td></tr>\n", count));
    }
    out.push_str("      </tbody>\n    </table>\n  </section>\n\n");
    out
}

pub struct HtmlExporter;

impl HtmlExporter {
    /// Write an HTML report for a single AttackChain.
    pub fn export_chain(&self, chain: &AttackChain, output_path: &str) -> Result<String, String> {
        self.render_to(std::slice::from_ref(chain), output_path, &ReportContext::default())
    }

    /// Write an HTML report containing all AttackChains.
    pub fn export_all(&self, chains: &[AttackChain], output_path: &str) -> Result<String, String> {
        self.render_to(chains, output_path, &ReportContext::default())
    }

    /// Write an HTML report with v2 context (baseline diff).
    pub fn export_all_with_context(
        &self,
        chains: &[AttackChain],
        output_path: &str,
        ctx: &ReportContext,
    ) -> Result<String, String> {
        self.render_to(chains, output_path, ctx)
    }

    fn render_to(&self, chains: &[AttackChain], output_path: &str, ctx: &ReportContext) -> Result<String, String> {
        let generated_at = iso_sec_z(&now_utc());
        let html = render_with_ctx(chains, &generated_at, ctx);

        let abs_path = abspath(output_path);
        if let Some(parent) = std::path::Path::new(&abs_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| format!("{e}"))?;
            }
        }
        std::fs::write(&abs_path, html).map_err(|e| format!("{e}"))?;
        Ok(abs_path)
    }
}
