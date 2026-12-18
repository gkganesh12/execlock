//! What `execlock fix` can do for each finding, and how risky it is.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::checks::{BROAD_PERMISSION, LITERAL_SECRET, PROJECT_AUTOSTART};
use crate::fix::jsonspan::Seg;
use crate::hash::redact;
use crate::model::{FileRecord, Finding, Severity};
use crate::registry::Registry;
use crate::scan::ScanResult;
use crate::unpinned::{self, PkgKind, UnpinnedRef};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// Applied by `fix --all`.
    AutoSafe,
    /// One at a time, after the user confirms.
    Approval,
    /// Shown as steps; never applied.
    Manual,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Replace one whole token of text. `with: None` means "resolve the pin at
    /// apply time" from the fix's `pin`.
    ReplaceToken {
        needle: String,
        with: Option<String>,
    },
    JsonReplace {
        path: Vec<Seg>,
        json: String,
    },
    /// Remove the element of the array at `parent` whose value is this string.
    JsonRemoveValue {
        parent: Vec<Seg>,
        value: String,
    },
    /// Remove the hook (Claude Code `hooks`) or task (VS Code `tasks`) whose
    /// `command` is this string.
    JsonRemoveCommand {
        root: String,
        command: String,
    },
    /// Set a top-level TOML string key.
    TomlSet {
        key: String,
        value: String,
    },
    CreateLock,
    None,
}

/// What must be gone after the fix for it to count.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    Finding { rule: String, message: String },
    Spec(String),
    Lock,
    Nothing,
}

#[derive(Debug, Clone)]
pub struct Fix {
    /// Stable within one scan: `<path>#<rule>#<n>`.
    pub id: String,
    pub path: String,
    pub rule: String,
    pub tier: Tier,
    pub title: String,
    pub action: Action,
    pub target: Target,
    pub pin: Option<UnpinnedRef>,
    pub manual_steps: Option<String>,
}

fn key(s: &str) -> Seg {
    Seg::Key(s.into())
}

pub fn catalogue(root: &Path, _reg: &Registry, res: &ScanResult, has_lock: bool) -> Vec<Fix> {
    let mut out: Vec<Fix> = Vec::new();
    if !has_lock && !res.files.is_empty() {
        out.push(Fix {
            id: String::new(),
            path: "agent.lock".into(),
            rule: "agent.lock".into(),
            tier: Tier::AutoSafe,
            title: "create agent.lock to approve what runs today".into(),
            action: Action::CreateLock,
            target: Target::Lock,
            pin: None,
            manual_steps: None,
        });
    }
    for file in &res.files {
        let findings: Vec<&Finding> = res
            .findings
            .iter()
            .filter(|f| f.path == file.path)
            .collect();
        pins(file, &mut out);
        config_fixes(root, file, &findings, &mut out);
        high_entries(file, &findings, &mut out);
    }
    // Ids come from what the fix does, not its position, so an id from an
    // earlier listing never names a different fix after the files change.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for f in &mut out {
        let key = format!(
            "{}\0{}\0{}\0{:?}\0{:?}",
            f.path, f.rule, f.title, f.target, f.action
        );
        let short = &crate::hash::sha256_hex(key.as_bytes())[..8];
        let base = format!("{}#{}#{short}", f.path, f.rule);
        let n = seen.entry(base.clone()).or_default();
        *n += 1;
        f.id = if *n == 1 { base } else { format!("{base}-{n}") };
    }
    out
}

fn pins(file: &FileRecord, out: &mut Vec<Fix>) {
    for r in unpinned::unpinned_refs(&file.entries) {
        if r.git || crate::fix::resolve::auto_pinnable(&r).is_err() {
            // URLs, paths, aliases and git sources: never looked up, never edited,
            // and not quoted (a URL can carry credentials).
            let (title, steps) = if r.git {
                (
                    format!("pin the git source in {} to a commit", r.trigger),
                    "Replace the branch or tag with a full commit SHA.",
                )
            } else {
                (
                    format!("pin the package in {} by hand", r.trigger),
                    "It is a URL, path or alias, not a registry name: point it at an exact version or a file you checked.",
                )
            };
            out.push(Fix {
                id: String::new(),
                path: file.path.clone(),
                rule: unpinned::RULE.into(),
                tier: Tier::Manual,
                title: redact(&title),
                action: Action::None,
                target: Target::Nothing,
                manual_steps: Some(steps.into()),
                pin: None,
            });
            continue;
        }
        let what = if r.kind == PkgKind::Image {
            "a digest"
        } else {
            "an exact version"
        };
        out.push(Fix {
            id: String::new(),
            path: file.path.clone(),
            rule: unpinned::RULE.into(),
            tier: Tier::AutoSafe,
            title: redact(&format!("pin `{}` ({}) to {what}", r.name, r.trigger)),
            action: Action::ReplaceToken {
                needle: r.spec.clone(),
                with: None,
            },
            target: Target::Spec(r.spec.clone()),
            manual_steps: None,
            pin: Some(r),
        });
    }
}

fn target(f: &Finding) -> Target {
    Target::Finding {
        rule: f.rule.clone(),
        message: f.message.clone(),
    }
}

fn approval(file: &FileRecord, f: &Finding, title: String, action: Action) -> Fix {
    Fix {
        id: String::new(),
        path: file.path.clone(),
        rule: f.rule.clone(),
        tier: Tier::Approval,
        title,
        action,
        target: target(f),
        pin: None,
        manual_steps: None,
    }
}

fn config_fixes(root: &Path, file: &FileRecord, findings: &[&Finding], out: &mut Vec<Fix>) {
    let text = std::fs::read_to_string(root.join(&file.path)).unwrap_or_default();
    let json = if file.path.ends_with(".json") || file.path.ends_with(".jsonc") {
        crate::jsonc::parse(&text).ok()
    } else {
        None
    };
    for f in findings {
        match f.rule.as_str() {
            r if r == BROAD_PERMISSION => {
                if file.surface == "codex.config" {
                    out.push(approval(
                        file,
                        f,
                        "set approval_policy to \"on-request\" so Codex asks before running commands".into(),
                        Action::TomlSet { key: "approval_policy".into(), value: "on-request".into() },
                    ));
                } else if json.is_some() && f.message.starts_with("permissions.defaultMode") {
                    out.push(approval(
                        file,
                        f,
                        "set permissions.defaultMode to \"default\"".into(),
                        Action::JsonReplace {
                            path: vec![key("permissions"), key("defaultMode")],
                            json: "\"default\"".into(),
                        },
                    ));
                } else if let (Some(_), Some(item)) = (&json, backticked(&f.message)) {
                    out.push(approval(
                        file,
                        f,
                        format!("remove `{item}` from permissions.allow"),
                        Action::JsonRemoveValue {
                            parent: vec![key("permissions"), key("allow")],
                            value: item,
                        },
                    ));
                }
            }
            r if r == PROJECT_AUTOSTART => {
                let Some(v) = &json else { continue };
                let action =
                    if v.get("enableAllProjectMcpServers").and_then(Value::as_bool) == Some(true) {
                        Action::JsonReplace {
                            path: vec![key("enableAllProjectMcpServers")],
                            json: "false".into(),
                        }
                    } else {
                        Action::JsonReplace {
                            path: vec![key("enabledMcpjsonServers")],
                            json: "[]".into(),
                        }
                    };
                out.push(approval(
                    file,
                    f,
                    "stop project MCP servers from starting without a prompt".into(),
                    action,
                ));
            }
            r if r == LITERAL_SECRET => {
                let name = secret_key(&f.message).unwrap_or_else(|| "TOKEN".into());
                out.push(Fix {
                    id: String::new(),
                    path: file.path.clone(),
                    rule: f.rule.clone(),
                    tier: Tier::Manual,
                    title: format!("move the literal `{name}` value out of {}", file.path),
                    action: Action::None,
                    target: target(f),
                    pin: None,
                    manual_steps: Some(format!(
                        "Set {name} in your environment (or a secrets manager), replace the value with \"${{{name}}}\", and rotate the secret if this file was ever committed or shared."
                    )),
                });
            }
            _ => {}
        }
    }
}

/// `permissions.allow has \`Bash(*)\`: …` → `Bash(*)`.
fn backticked(msg: &str) -> Option<String> {
    let a = msg.find('`')?;
    let b = msg[a + 1..].find('`')?;
    Some(msg[a + 1..a + 1 + b].to_string())
}

/// `mcp:x: env.ACME_API_KEY holds a literal secret…` → `ACME_API_KEY`.
fn secret_key(msg: &str) -> Option<String> {
    let before = msg.split(" holds").next()?;
    let k = before.rsplit('.').next()?;
    (!k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    .then(|| k.to_string())
}

fn high_entries(file: &FileRecord, findings: &[&Finding], out: &mut Vec<Fix>) {
    let root_key = match file.surface.as_str() {
        "claude.settings" => Some("hooks"),
        "vscode.tasks" => Some("tasks"),
        _ => None,
    };
    for f in findings.iter().filter(|f| f.severity == Severity::High) {
        // Several entries can share a trigger (two hooks on one event): pick the
        // one whose command the finding quotes, and only if that is unambiguous.
        let quoted = backticked(&f.message);
        let candidates: Vec<_> = file
            .entries
            .iter()
            .filter(|e| f.message.starts_with(&format!("{}: ", e.trigger)))
            .filter(|e| {
                let cmd = e.command.as_deref().unwrap_or(&e.exec_text);
                quoted
                    .as_deref()
                    .is_none_or(|q| cmd.contains(q) || q.contains(cmd))
            })
            .collect();
        let [e] = candidates.as_slice() else {
            continue;
        };
        let command = e.command.clone().unwrap_or_else(|| e.exec_text.clone());
        let fix = match root_key {
            Some(root) => Fix {
                id: String::new(),
                path: file.path.clone(),
                rule: f.rule.clone(),
                tier: Tier::Approval,
                title: format!(
                    "remove the {} entry that {}",
                    e.trigger,
                    f.rule.trim_start_matches("suspicious/").replace('-', " ")
                ),
                action: Action::JsonRemoveCommand {
                    root: root.into(),
                    command,
                },
                target: target(f),
                pin: None,
                manual_steps: None,
            },
            None => Fix {
                id: String::new(),
                path: file.path.clone(),
                rule: f.rule.clone(),
                tier: Tier::Manual,
                title: format!("remove {} by hand", e.trigger),
                action: Action::None,
                target: target(f),
                pin: None,
                manual_steps: Some(format!(
                    "Open {} and delete the `{}` entry, unless you wrote it yourself.",
                    file.path, e.trigger
                )),
            },
        };
        out.push(fix);
    }
}
