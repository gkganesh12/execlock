//! Committed secrets: a rule engine over text. Values are never returned, only
//! a 4-character preview and a fingerprint.

pub mod rules;
pub mod sources;

pub use rules::{CompiledRule, SecretRule, rules};

use serde::Serialize;

use crate::model::Severity;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretFinding {
    pub path: String,
    pub line: usize,
    pub rule: String,
    pub severity: Severity,
    /// The first 4 characters and `…`: enough to recognise, not to use.
    pub preview: String,
    /// sha256(path \0 rule \0 secret): stable across runs, for baselines.
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

/// Every secret in `text`, in order.
pub fn scan_text(path: &str, text: &str) -> Vec<SecretFinding> {
    rules::scan(path, text)
}
