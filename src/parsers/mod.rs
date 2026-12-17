//! Parsers reduce a surface file to the entries that execute automatically.
//!
//! Each structured parser hashes only executable fields, so a benign edit such as a
//! colour theme change never shows up as drift, while a new hook always does.

mod agents;
mod claude;
mod git;
mod mcp;
mod text;
mod vscode;

use anyhow::Result;
use serde_json::Value;

use crate::jsonc;
use crate::model::{ExecEntry, Finding, Severity};
use crate::registry::ParserKind;
use crate::signatures;

pub use text::{hidden_char_name, hidden_unicode_findings};

pub struct ParseOutput {
    pub entries: Vec<ExecEntry>,
    pub findings: Vec<Finding>,
}

/// Env var names whose *values* change what code runs. Their values are hashed;
/// every other env value is masked before hashing and never stored.
const DANGEROUS_ENV: &[&str] = &[
    "NODE_OPTIONS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PATH",
    "BASH_ENV",
    "ENV",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
];

/// Prefixes of tool settings that choose where code comes from (package registry,
/// index, git transport). Values are hashed unless the name looks like a secret.
const DANGEROUS_PREFIXES: &[&str] = &[
    "DYLD_",
    "NPM_CONFIG_",
    "YARN_",
    "PNPM_",
    "BUN_CONFIG_",
    "UV_",
    "PIP_",
    "GIT_",
];
const DANGEROUS_EXTRA: &[&str] = &[
    "NODE_PATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "HOME",
    "PERL5LIB",
    "RUBYLIB",
    "CLASSPATH",
];

pub(crate) fn is_dangerous_env(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    let secret_like = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "AUTH",
        "KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|w| up.contains(w));
    DANGEROUS_ENV.contains(&up.as_str())
        || DANGEROUS_EXTRA.contains(&up.as_str())
        || (!secret_like && DANGEROUS_PREFIXES.iter().any(|p| up.starts_with(p)))
}

pub(crate) fn as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// A string or array of strings (array items may be `{ "value": ... }` objects, as in VS Code task args).
pub(crate) fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|i| match i {
                Value::Object(o) => o.get("value").and_then(as_string),
                other => as_string(other),
            })
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// Parse one surface file. Never fails: unparseable input is pinned as a whole file
/// and reported as a `parse-error` finding.
pub fn parse(kind: ParserKind, path: &str, bytes: &[u8]) -> ParseOutput {
    let mut findings = Vec::new();
    let text = std::str::from_utf8(bytes).ok();
    if let Some(t) = text {
        findings.extend(hidden_unicode_findings(path, t));
        // Scripts are checked line by line. Structured configs are checked per
        // entry below, so only values that run are matched; instruction files are
        // prose that routinely quotes commands and are not checked.
        if kind == ParserKind::WholeFile && text::is_script(path, t) {
            findings.extend(signatures::builtin().check(path, t));
        }
        if kind == ParserKind::Instructions {
            findings.extend(crate::checks::check_instructions(path, t));
        }
    }
    let result: Result<Vec<ExecEntry>> = match kind {
        ParserKind::Instructions => Ok(vec![ExecEntry::whole_file("content", bytes, None)]),
        ParserKind::WholeFile => Ok(vec![ExecEntry::whole_file(
            "content",
            bytes,
            text.and_then(text::summary),
        )]),
        _ => match text {
            None => Err(anyhow::anyhow!("file is not valid UTF-8")),
            Some(t) => structured(kind, t).map(|(entries, value)| {
                if let Some(v) = value {
                    findings.extend(crate::checks::check_value(kind, path, &v));
                }
                entries
            }),
        },
    };
    let mut entries = match result {
        Ok(e) => e,
        Err(err) => {
            findings.push(Finding {
                path: path.to_string(),
                line: None,
                rule: "parse-error".into(),
                severity: Severity::Low,
                message: format!("could not parse ({err}); pinned as a whole file"),
            });
            vec![ExecEntry::whole_file("unparseable", bytes, None)]
        }
    };
    entries.sort_by(|a, b| (&a.trigger, &a.sha256).cmp(&(&b.trigger, &b.sha256)));
    entries.dedup();
    if !matches!(kind, ParserKind::Instructions | ParserKind::WholeFile) {
        findings.extend(signatures::builtin().check_exec(path, &entries));
        findings.extend(crate::unpinned::check_entries(path, &entries));
        findings.extend(crate::checks::check_entries(path, &entries));
    }
    ParseOutput { entries, findings }
}

/// The entries of a structured file, and its parsed value when it has one (for
/// config checks).
fn structured(kind: ParserKind, text: &str) -> Result<(Vec<ExecEntry>, Option<Value>)> {
    if kind == ParserKind::GitConfig {
        return Ok((git::config_entries(text), None));
    }
    if kind == ParserKind::JetbrainsWorkspace {
        return Ok((agents::jetbrains_workspace_entries(text), None));
    }
    if kind == ParserKind::CodexToml {
        let v = serde_json::to_value(toml::from_str::<toml::Value>(text)?)?;
        return Ok((mcp::codex_entries(&v), Some(v)));
    }
    let v = jsonc::parse(text)?;
    let entries = match kind {
        ParserKind::ClaudeSettings => claude::entries(&v),
        ParserKind::VscodeTasks => vscode::task_entries(&v),
        ParserKind::VscodeSettings => vscode::settings_entries(&v),
        ParserKind::VscodeWorkspace => vscode::workspace_entries(&v),
        ParserKind::VscodeExtension => vscode::extension_entries(&v),
        ParserKind::McpJson => mcp::json_entries(&v),
        ParserKind::HooksFile => agents::hooks_file_entries(&v),
        ParserKind::AgentConfig => agents::agent_config_entries(&v),
        ParserKind::ClaudeJson => agents::claude_json_entries(&v),
        ParserKind::ZedSettings => agents::zed_settings_entries(&v),
        ParserKind::ZedTasks => agents::zed_task_entries(&v),
        ParserKind::OpencodeConfig => agents::opencode_entries(&v),
        ParserKind::JetbrainsWorkspace
        | ParserKind::GitConfig
        | ParserKind::CodexToml
        | ParserKind::Instructions
        | ParserKind::WholeFile => Vec::new(),
    };
    Ok((entries, Some(v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn triggers(kind: ParserKind, src: &str) -> Vec<String> {
        parse(kind, "f", src.as_bytes())
            .entries
            .into_iter()
            .map(|e| e.trigger)
            .collect()
    }

    #[test]
    fn malformed_json_is_pinned_not_panicking() {
        let out = parse(
            ParserKind::ClaudeSettings,
            ".claude/settings.json",
            b"{ \"hooks\": ",
        );
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].trigger, "unparseable");
        assert_eq!(out.findings[0].rule, "parse-error");
    }

    #[test]
    fn non_utf8_structured_file_is_pinned() {
        let out = parse(ParserKind::VscodeTasks, "t", &[0xff, 0xfe, 0x00]);
        assert_eq!(out.entries[0].trigger, "unparseable");
    }

    #[test]
    fn whole_file_hashes_bytes() {
        let a = parse(ParserKind::WholeFile, "h", b"#!/bin/sh\necho hi\n");
        let b = parse(ParserKind::WholeFile, "h", b"#!/bin/sh\necho bye\n");
        assert_ne!(a.entries[0].sha256, b.entries[0].sha256);
        assert_eq!(a.entries[0].command.as_deref(), Some("echo hi"));
    }

    #[test]
    fn empty_settings_have_no_entries() {
        assert!(triggers(ParserKind::VscodeSettings, "").is_empty());
    }
}
