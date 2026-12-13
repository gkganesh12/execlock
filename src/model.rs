//! Core data types shared by parsers, the lockfile and the diff engine.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hash::{hash_value, redact, sha256_hex};

const MAX_DISPLAY: usize = 200;

/// One thing that runs automatically: a hook, a folder-open task, an MCP server, a git hook...
///
/// `sha256` covers the executable content only. `command`, `args` and `env_names` are
/// redacted, human-readable context for reviewers and never contain env *values*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecEntry {
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_names: Vec<String>,
    pub sha256: String,
}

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
            command: command.map(|c| display(&c)),
            args: args.iter().map(|a| display(a)).collect(),
            env_names,
            sha256,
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

fn display(s: &str) -> String {
    let red = redact(s);
    if red.chars().count() > MAX_DISPLAY {
        let cut: String = red.chars().take(MAX_DISPLAY).collect();
        format!("{cut}…")
    } else {
        red
    }
}

/// A non-drift observation, such as hidden Unicode or a file that failed to parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: Option<usize>,
    pub rule: String,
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
