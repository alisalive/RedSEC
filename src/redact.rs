//! Secret redaction for RedSEC outputs.
//!
//! Red team logs routinely contain credentials (hydra passwords, impacket NTLM
//! hashes, CrackMapExec credential pairs, API keys, JWTs, Kerberos roast
//! material). RedSEC redacts them by default before writing HTML / SEC / JSON /
//! ECS / OCSF / CEF / Sigma / LogZilla artifacts and before any text is sent
//! to an external LLM provider.
//!
//! This is best-effort pattern masking, not a guarantee: unknown secret
//! formats can still slip through. Pass `--no-redact` only for lab use.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

use crate::models::event::RedSecEvent;

pub const REDACTED: &str = "[REDACTED]";

struct Redactor {
    /// (pattern, replacement) pairs applied in order.
    rules: Vec<(Regex, &'static str)>,
}

#[allow(clippy::vec_init_then_push)]
fn redactor() -> &'static Redactor {
    static R: OnceLock<Redactor> = OnceLock::new();
    R.get_or_init(|| {
        let mut rules: Vec<(Regex, &'static str)> = Vec::new();

        // PEM private key blocks (multiline, non-greedy).
        rules.push((
            Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
            "[REDACTED_PRIVATE_KEY]",
        ));
        // Credentials embedded in URLs: scheme://user:password@host
        rules.push((
            Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/@:]+):([^\s/@]+)@").unwrap(),
            "${1}${2}:[REDACTED]@",
        ));
        // Authorization header / scheme credentials.
        rules.push((
            Regex::new(r"(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token|splunk|digest)\s+[A-Za-z0-9._~+/=\-]{4,}").unwrap(),
            "${1}${2} [REDACTED]",
        ));
        rules.push((
            Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~\-]{16,}").unwrap(),
            "Bearer [REDACTED]",
        ));
        // Kerberos roast material.
        rules.push((
            Regex::new(r"(?i)\$krb5(asrep|tgs)\$[^\s]+").unwrap(),
            "$krb5${1}$[REDACTED]",
        ));
        // NTLM LM:NT hash pair (impacket secretsdump / mimikatz).
        rules.push((
            Regex::new(r"(?i)\b[0-9a-f]{32}:[0-9a-f]{32}\b").unwrap(),
            "[REDACTED_NTLM]",
        ));
        // Responder / NTLMv2 response hash triplets.
        rules.push((
            Regex::new(r"(?i)\b[0-9a-f]{16,}:[0-9a-f]{16,}:[0-9a-f]{16,}\b").unwrap(),
            "[REDACTED_HASH]",
        ));
        // crypt(3) / bcrypt / argon2 password hashes.
        rules.push((
            Regex::new(r"\$(?:2[abxy]|1|5|6|7|argon2(?:id|i|d)?)\$[^\s:]+").unwrap(),
            "[REDACTED_HASH]",
        ));
        // JSON-Web Tokens.
        rules.push((
            Regex::new(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*").unwrap(),
            "[REDACTED_JWT]",
        ));
        // Cloud / API keys.
        rules.push((
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bAIza[0-9A-Za-z_\-]{30,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        rules.push((
            Regex::new(r"\bglpat-[A-Za-z0-9_\-]{16,}\b").unwrap(),
            "[REDACTED_KEY]",
        ));
        // CrackMapExec / NetExec credential pair: [+] DOMAIN\user:pass
        rules.push((
            Regex::new(r"(?i)(\[[+*\-]\]\s+[^\s:]+\\[^\s:]+:)[^\s(]+").unwrap(),
            "${1}[REDACTED]",
        ));
        // Hydra explicit password on a matching line.
        rules.push((
            Regex::new(r"(?i)(\blogin\s*:\s*\S+\s+password\s*:\s*)\S+").unwrap(),
            "${1}[REDACTED]",
        ));
        // JSON-style secret keys: "password": "value"
        rules.push((
            Regex::new(r#"(?i)("(?:pass(?:word|wd)?|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|token|auth[_-]?token|session[_-]?id|private[_-]?key|ntlm[_-]?hash|lm[_-]?hash|nt[_-]?hash|password[_-]?hash|credential)"\s*:\s*")([^"]*)(")"#).unwrap(),
            "${1}[REDACTED]${3}",
        ));
        // Quoted key: value / key=value secrets.
        rules.push((
            Regex::new(r#"(?i)\b(pass(?:word|wd)?|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|token|auth[_-]?token|session[_-]?id|private[_-]?key|ntlm[_-]?hash|lm[_-]?hash|nt[_-]?hash|password[_-]?hash)\b(\s*[:=]\s*)(["'])([^"'\r\n]+)(["'])"#).unwrap(),
            "${1}${2}${3}[REDACTED]${5}",
        ));
        // Bare key: value / key=value secrets.
        rules.push((
            Regex::new(r#"(?i)\b(pass(?:word|wd)?|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|token|auth[_-]?token|session[_-]?id|private[_-]?key|ntlm[_-]?hash|lm[_-]?hash|nt[_-]?hash|password[_-]?hash|password)\b(\s*[:=]\s*)(["']?)([^\s"'`,;]+)"#).unwrap(),
            "${1}${2}${3}[REDACTED]",
        ));

        Redactor { rules }
    })
}

/// Redact secret patterns from a free-text string.
pub fn redact_text(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    for (re, replacement) in &redactor().rules {
        if re.is_match(&out) {
            out = re.replace_all(&out, *replacement).into_owned();
        }
    }
    out
}

/// True if `redact_text` would change the string.
pub fn has_secret(text: &str) -> bool {
    redact_text(text) != text
}

fn key_is_secret(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('-', "_");
    const NEEDLES: [&str; 14] = [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "hash",
        "credential",
        "ntlm",
        "pwd",
        "auth",
        "cookie",
    ];
    NEEDLES.iter().any(|n| k.contains(n))
}

fn redact_json_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            if has_secret(s) {
                *s = redact_text(s);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if key_is_secret(k) {
                    match val {
                        Value::String(s) if !s.is_empty() => *s = REDACTED.to_string(),
                        Value::Number(_) | Value::Bool(_) => *val = Value::String(REDACTED.to_string()),
                        Value::Array(arr) => {
                            for item in arr.iter_mut() {
                                if item.is_string() || item.is_number() {
                                    *item = Value::String(REDACTED.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    redact_json_value(val);
                }
            }
        }
        _ => {}
    }
}

/// Redact a JSON value (secret-named keys become `[REDACTED]`, other strings
/// are pattern-scanned).
pub fn redact_json(v: &Value) -> Value {
    let mut out = v.clone();
    redact_json_value(&mut out);
    out
}

/// Redact secrets in-place from an event's description, raw payload and tags.
pub fn redact_event(event: &mut RedSecEvent) {
    event.description = redact_text(&event.description);
    event.raw = redact_json(&event.raw);
    for tag in event.tags.iter_mut() {
        *tag = redact_text(tag);
    }
}

/// Redact a cloned event without touching the original.
pub fn redact_event_clone(event: &RedSecEvent) -> RedSecEvent {
    let mut copy = event.clone();
    redact_event(&mut copy);
    copy
}

/// Redact secrets in-place across a slice of events.
pub fn redact_events(events: &mut [RedSecEvent]) {
    for event in events.iter_mut() {
        redact_event(event);
    }
}
