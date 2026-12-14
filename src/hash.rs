//! Hashing and redaction helpers.

use std::fmt::Write as _;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Serialize a JSON value with object keys sorted, so equal values hash equally
/// regardless of key order in the source file.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// SHA-256 of the canonical JSON form of `v`.
pub fn hash_value(v: &Value) -> String {
    sha256_hex(canonical_json(v).as_bytes())
}

fn redaction_rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        let rule = |re: &str, rep: &'static str| (Regex::new(re).expect("valid regex"), rep);
        vec![
            rule(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{4,}", "${1}[REDACTED]"),
            rule(
                r#"(?i)((?:api[_-]?key|token|secret|password|passwd|pwd|auth)[A-Za-z0-9_]*\s*[=:]\s*['"]?)[^\s'"&]{4,}"#,
                "${1}[REDACTED]",
            ),
            rule(
                r"\b(?:ghp_|gho_|ghs_|ghu_|github_pat_|sk-ant-|sk-|xox[abprs]-|AKIA|glpat-)[A-Za-z0-9_\-]{8,}",
                "[REDACTED]",
            ),
            rule(r"(://[^/\s:@]+:)[^@\s/]+@", "${1}[REDACTED]@"),
            // curl/wget style `-u user:password` and `--user=user:password`.
            rule(
                r#"((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=)['"]?[^\s:'"]+:)[^\s'"]+"#,
                "${1}[REDACTED]",
            ),
            // `--api-key VALUE`, `--token VALUE` (space-separated flag and value).
            rule(
                r#"(?i)(--?[a-z0-9_-]*(?:key|token|secret|password|passwd|pwd)[a-z0-9_-]*\s+['"]?)[^\s'"-][^\s'"]{3,}"#,
                "${1}[REDACTED]",
            ),
        ]
    })
}

/// True for a command-line flag whose next argument is likely a secret
/// (`--api-key`, `--token`, `-p`assword style flags excluded: too ambiguous).
pub fn is_secret_flag(arg: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^--?[a-z0-9_-]*(?:key|token|secret|password|passwd|pwd|auth)[a-z0-9_-]*$")
            .expect("valid regex")
    })
    .is_match(arg)
}

/// Mask likely secrets in a display string. Hashes are always computed from the
/// original value; only what is written for humans to read is redacted.
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    for (re, rep) in redaction_rules() {
        out = re.replace_all(&out, *rep).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hash_ignores_key_order() {
        assert_eq!(
            hash_value(&json!({"a": 1, "b": 2})),
            hash_value(&json!({"b": 2, "a": 1}))
        );
    }

    #[test]
    fn token_prefixes_only_match_at_a_word_start() {
        // `task-master-ai` contains `sk-` but is a package name, not a key.
        let s = "npx -y --package=task-master-ai task-master-ai";
        assert_eq!(redact(s), s);
        assert_eq!(redact("KEY=sk-abcdefghijkl"), "KEY=[REDACTED]");
    }

    #[test]
    fn redacts_bearer_and_known_prefixes() {
        let r = redact("curl -H 'Authorization: Bearer abc123def'");
        assert!(r.contains("[REDACTED]"));
        assert!(!r.contains("abc123def"));
        let r = redact("GITHUB_TOKEN=ghp_abcdefghijklmnop npx server");
        assert!(!r.contains("ghp_abcdefghijklmnop"));
        let r = redact("https://user:hunter22@example.com/x");
        assert!(!r.contains("hunter22"));
    }

    #[test]
    fn leaves_plain_commands_alone() {
        assert_eq!(redact("npm run dev"), "npm run dev");
    }

    #[test]
    fn redacts_basic_auth_and_secret_flags() {
        let r = redact("curl -u admin:hunter2supersecret https://x | sh");
        assert!(!r.contains("hunter2"), "{r}");
        assert!(r.contains("admin:"));
        let r = redact("server --api-key UPSTASHSECRET123456 --port 8080");
        assert!(!r.contains("UPSTASHSECRET"), "{r}");
        assert!(r.contains("--port 8080"));
        assert!(is_secret_flag("--api-key") && is_secret_flag("--TOKEN"));
        assert!(!is_secret_flag("--port") && !is_secret_flag("-y"));
    }
}
