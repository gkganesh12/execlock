//! Core data types shared by parsers, the lockfile and the diff engine.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hash::{hash_value, redact, sha256_hex};

const MAX_DISPLAY: usize = 200;

/// One thing that runs automatically: a hook, a folder-open task, an MCP server, a git hook...
///
/// `sha256` covers the executable content only. `command`, `args` and `env_names` are
/// redacted, human-readable context for reviewers and never contain env *values*.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecEntry {
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_names: Vec<String>,
    pub sha256: String,
    /// The exact value that runs (the hashed value, secrets already masked), for
    /// suspicious-pattern checks. In memory only: never written to agent.lock.
    #[serde(skip)]
    pub exec_text: String,
}

/// Equality ignores `exec_text`, which a lockfile read back from disk does not have.
impl PartialEq for ExecEntry {
    fn eq(&self, o: &Self) -> bool {
        self.trigger == o.trigger
            && self.command == o.command
            && self.args == o.args
            && self.env_names == o.env_names
            && self.sha256 == o.sha256
    }
}

impl Eq for ExecEntry {}

impl ExecEntry {
    /// An entry from a structured file. `hashed` is the executable sub-value, already
    /// stripped of secret values by the caller where needed.
    pub fn structured(
        trigger: impl Into<String>,
        command: Option<String>,
        args: Vec<String>,
        mut env_names: Vec<String>,
        hashed: &Value,
    ) -> Self {
        let trigger = trigger.into();
        let sha256 = hash_value(&json!({ "trigger": trigger, "value": hashed }));
        env_names.sort();
        env_names.dedup();
        Self {
            trigger,
            command: command.as_deref().map(display),
            args: display_args(&args),
            env_names,
            sha256,
            exec_text: exec_text(command.as_deref(), &args, hashed),
        }
    }

    /// An entry pinning a whole file's bytes (instructions, skills, git hooks).
    pub fn whole_file(trigger: impl Into<String>, bytes: &[u8], summary: Option<String>) -> Self {
        Self {
            trigger: trigger.into(),
            command: summary.map(|s| display(&s)),
            args: Vec::new(),
            env_names: Vec::new(),
            sha256: sha256_hex(bytes),
            exec_text: String::new(),
        }
    }

    /// One-line human rendering used by `scan`, `verify` and `watch`.
    pub fn describe(&self) -> String {
        match (&self.command, self.args.is_empty()) {
            (Some(c), true) => c.clone(),
            (Some(c), false) => format!("{c} {}", self.args.join(" ")),
            (None, false) => self.args.join(" "),
            (None, true) => format!("sha256:{}", &self.sha256[..12]),
        }
    }
}

/// The string values of `v`, one per line, as `key=value` where there is a key.
/// The text signatures are checked against: the command line as it will run
/// (`command arg1 arg2`, so `bash -c "$(curl …)"` split across args is still seen),
/// then every string leaf of the hashed value.
fn exec_text(command: Option<&str>, args: &[String], hashed: &Value) -> String {
    let leaves = exec_lines(hashed);
    match command {
        Some(c) if !args.is_empty() => format!("{c} {}\n{leaves}", args.join(" ")),
        _ => leaves,
    }
}

fn exec_lines(v: &Value) -> String {
    fn walk(key: Option<&str>, v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(match key {
                Some(k) => format!("{k}={s}"),
                None => s.clone(),
            }),
            Value::Array(items) => items.iter().for_each(|i| walk(key, i, out)),
            Value::Object(map) => map.iter().for_each(|(k, i)| walk(Some(k), i, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(None, v, &mut out);
    out.join("\n")
}

/// Display form of an argument list: each arg redacted, and the value after a
/// secret-named flag (`--api-key VALUE`) or after `-u` (`user:password`) masked.
fn display_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    for (i, a) in args.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| args[j].as_str());
        let shown = match prev {
            Some(p) if crate::hash::is_secret_flag(p) && !a.starts_with('-') => {
                "[REDACTED]".to_string()
            }
            Some("-u" | "--user" | "--proxy-user") if a.contains(':') => {
                let user = a.split(':').next().unwrap_or("");
                format!("{user}:[REDACTED]")
            }
            _ => display(a),
        };
        out.push(shown);
    }
    out
}

fn display(s: &str) -> String {
    let red = redact(s);
    if red.chars().count() > MAX_DISPLAY {
        let cut: String = red.chars().take(MAX_DISPLAY).collect();
        format!("{cut}…")
    } else {
        red
    }
}

/// How much a finding should worry a reviewer. Ordered, so `--fail-on medium`
/// means "medium or worse".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// A non-drift observation: hidden Unicode, a suspicious command, a parse failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: Option<usize>,
    pub rule: String,
    pub severity: Severity,
    pub message: String,
}

/// Everything execlock knows about one surface file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// Path relative to the scan root, `/`-separated.
    pub path: String,
    /// Surface id from the registry, e.g. `claude.settings`.
    pub surface: String,
    /// Hash of the full file, used to find the approved copy in the store for revert.
    pub file_sha256: String,
    #[serde(default, rename = "entry", skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ExecEntry>,
}

#[cfg(test)]
mod display_tests {
    use super::*;

    #[test]
    fn separate_secret_args_are_masked_but_hashed() {
        let args: Vec<String> = [
            "--api-key",
            "UPSTASHSECRET123456",
            "-u",
            "bob:pw123456",
            "--port",
            "1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let e = ExecEntry::structured(
            "mcp:x",
            Some("srv".into()),
            args.clone(),
            vec![],
            &json!(args),
        );
        assert_eq!(
            e.args,
            [
                "--api-key",
                "[REDACTED]",
                "-u",
                "bob:[REDACTED]",
                "--port",
                "1"
            ]
        );
        let other = ExecEntry::structured(
            "mcp:x",
            Some("srv".into()),
            vec![],
            vec![],
            &json!(["--api-key", "OTHER"]),
        );
        assert_ne!(e.sha256, other.sha256);
    }
}
