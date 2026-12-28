# redsec

redsec reads the output of red-team tools and turns it into one story: normalized events, MITRE
ATT&CK mapping, per-host attack chains, detection rules, SIEM exports and an HTML report.

That is the whole job. It is not a SIEM and it does not store logs.

v2 is the Rust rewrite of the old Python tool (alisalive/RedSEC v1.2.0). Python is gone. Same
CLI, same stdout and file formats on the v1 test set (the parity harness is still in
tests/tools/compare_e2e.py), then a batch of changes on purpose - see below. One binary, no
runtime deps.

## usage

    redsec version                       # version + which ATT&CK dataset is baked in
    redsec logzilla-test --url URL [--token TOKEN]

    redsec scan \
      --nmap scan.xml --nuclei findings.jsonl --subfinder subs.jsonl \
      --ffuf dirs.json --feroxbuster out.jsonl --sqlmap results.json \
      --hydra creds.txt --metasploit msf.json --impacket hashes.txt \
      --crackmapexec cme.txt --netexec nxc.txt --responder responder.log \
      --bloodhound users.json --certipy certipy.txt --rubeus rubeus.txt \
      --evilwinrm evilwinrm.log --kerbrute kerbrute.txt --gobuster gobuster.txt \
      --nikto nikto.txt --masscan masscan.xml --naabu naabu.jsonl \
      --cobaltstrike beacon_10.10.10.5.log --sliver sliver.jsonl \
      --out-html report.html --out-sec rules.conf --out-json out.json \
      --out-log redsec.log --out-logzilla-json lz.jsonl \
      --out-ecs out.ecs.jsonl --out-ocsf out.ocsf.jsonl --out-cef out.cef \
      --out-sigma sigma.yml --out-splunk hec.json \
      [--rules-dir DIR] [--smart-correlate --provider anthropic|groq|local|ollama] \
      [--llm-model M] [--llm-base-url URL] [--llm-cache cache.json] \
      [--cluster-alerts auto|difflib|minhash] \
      [--state state.json --out-diff diff.json] \
      [--fail-on info|low|medium|high|critical] [--no-redact] \
      [--tail --interval-ms 500 --duration-seconds 0] \
      [--push-logzilla URL --logzilla-token TOKEN] \
      [--push-splunk URL --splunk-token TOKEN] \
      [--push-webhook URL --webhook-token TOKEN]

23 inputs: nmap, nuclei, subfinder, ffuf, feroxbuster, sqlmap, hydra, metasploit, impacket,
crackmapexec, netexec, responder, bloodhound, certipy, rubeus, evilwinrm, kerbrute, gobuster,
nikto, masscan, naabu, cobaltstrike, sliver.

## what changed in v2

correlation:
- group_by (host / target). a host-bound rule no longer glues events from two machines into
  one chain. chains carry group_key and rule_name.
- default windows are minutes now, not 86400 seconds.
- per-condition counts: conditions: [{type: login_failed, count: 5}, login_success]
- where predicates on target, tool, event_type, port, severity, protocol, description, tags,
  user, source_ip, mitre_technique. ops: eq, ne, in, contains, regex, gte, lte, exists.
- window_mode: between (rolling from the previous match) or from_start (the old way).
- dedupe: true drops a sub-chain that a bigger chain already covers.
- default rules for AD / internal / C2 events: AD enumeration, Kerberoasting -> DCSync, AS-REP
  roast, hash capture -> login, certificate abuse, C2 command execution, persistence.

ATT&CK:
- data/attack_enterprise.json: 706 techniques cut from the official MITRE ATT&CK Enterprise
  STIX bundle (v20.2) by tools/gen_attack_data.py. The old hand-written 11-entry dict is gone.
- sub-techniques (T1110.001 Password Guessing, T1558.003 Kerberoasting ...), names, and every
  tactic per technique (mitre_tactics).
- redsec version prints the dataset version and provenance.

parsers:
- new: crackmapexec, netexec, responder, bloodhound, certipy (text + json), rubeus, evilwinrm,
  kerbrute, gobuster, nikto, masscan (auto-detected inside the XML), naabu, cobaltstrike
  (target taken from beacon_<host>.log), sliver.
- new event types: host_found, account_found, share_found, hash_captured, kerberoast,
  asrep_roast, dcsync, certificate_found, session_found, c2_checkin, command_exec, persistence.
- every parser reports lines_total / lines_ignored / unparsed + samples. format drift gets a
  warning instead of silently eating lines.
- timestamps with UTC offsets are normalized to UTC.
- parsers do not keep plaintext passwords. crackmapexec / netexec / kerbrute strip them before
  the event is built. hydra raw keeps what the file had and exports redact it.

redaction is ON by default. it runs before HTML / SEC / JSON / ECS / OCSF / CEF / Sigma / Splunk
/ LogZilla and before any LLM prompt. covers hydra passwords, cme DOMAIN\user:pass, impacket
LM:NT, Responder / NTLMv2 hashes, $krb5asrep$ / $krb5tgs$, url userinfo, Authorization
Bearer/Splunk/Basic, JWTs, AWS/GitHub/Slack/Google/GitLab keys, PEM blocks, crypt(3)/bcrypt,
json keys named like a secret. --no-redact is for the lab.

exports:
- ECS json lines (--out-ecs), OCSF Detection Finding 2004 (--out-ocsf), CEF:0 (--out-cef),
  Sigma rules + Sigma temporal correlation rules with stable ids (--out-sigma), Splunk HEC
  (--out-splunk, --push-splunk), generic webhook (--push-webhook).
- every event carries log_source: what telemetry a SOC would need to see it.
- risk scores print their parts (risk_factors: base / tool / sensitive port). they are
  heuristics. nobody claims they are the chance a SOC catches something.

html report:
- technique x tactic heatmap, chain filter box, per-host timeline, telemetry hint per event,
  risk tooltip, baseline diff section. no external js/css. dynamic values escaped.

state / diff / tail / ci:
- --state state.json: SHA-256 fingerprints only, no plaintext secrets. reports new / resolved
  events and chains vs the previous run. --out-diff diff.json writes the diff.
- --tail: polls the input files, prints new events as SEC lines, [ALERT] when a chain completes.
- --fail-on LEVEL: exit 3 when the top severity reaches LEVEL.
- json export: schema_version 2, attack_version, redaction, generated_at.

llm side:
- prompts are redacted even with --no-redact, descriptions cut at 500 chars, data marked as
  untrusted, temperature 0.
- local / ollama provider: any OpenAI-compatible server (--llm-base-url, default
  http://127.0.0.1:11434/v1; REDSEC_LLM_API_KEY, REDSEC_LLM_MODEL).
- --llm-cache: content-addressed cache. same input, same answer, no second request.
- no LLM at all: --cluster-alerts auto|difflib|minhash. minhash = word-shingle clustering,
  deterministic, difflib kept for legacy parity.

## build

    cargo build --release

Windows GNU toolchain: windows-sys / ring / getrandom want dlltool.exe on PATH
(C:\msys64\mingw64\bin).

## tests

    cargo test

142 tests, debug and release. v1 ported suite, the v2 suite in tests/upgrade.rs (39), plus
in-module tests for redaction, hashing, exporters, state. clippy clean.

## security

- #![forbid(unsafe_code)] in lib and bin.
- TLS via rustls with cert verification on (ureq). nothing disables it.
- secrets redacted by default in every exporter and before any LLM call. state file: SHA-256
  only. cme / kerbrute events never hold passwords.
- LogZilla / Splunk tokens never go to files or logs. error paths redact the token and truncate
  the response body.
- html escapes everything. CEF / Sigma / SEC escape newlines, |, = and regex metachars, so a
  hostile hostname cannot inject a rule or a log line.
- nmap XML depth cap 256. regex crate only, no ReDoS. YAML rules validated strictly: unknown
  event types, severities, fields, ops, thresholds rejected, bad files skipped.
- LLM base URL must be http(s). LLM cache keys are SHA-256.
- default rules and ATT&CK data are include_str! - no runtime data path to hijack.
- .env loader never overwrites a variable that is already set in the environment.
- provider API keys come from env only.

## layout

    src/main.rs              clap CLI: version, logzilla-test, scan
    src/correlation/         engine + rules/default.yaml
    src/mitre/               ATT&CK lookup, sub-technique inference, mapper
    src/parsers/             23 parsers
    src/exporters/           html, ecs, ocsf, cef, sigma, splunk, webhook
    src/redact.rs            secret redaction, default on
    src/state.rs             run state + diff (SHA-256 fingerprints)
    src/tail.rs              --tail mode
    src/smart_correlation/   LLM + minhash clustering
    data/attack_enterprise.json   ATT&CK v20.2 extract, 706 techniques
    tests/upgrade.rs         v2 tests
    tests/tools/compare_e2e.py    v1 parity harness (old baseline)
