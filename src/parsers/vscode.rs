//! VS Code-family files: tasks, settings, `.code-workspace`, extension manifests.

use serde_json::{Value, json};

use super::{as_string, string_list};
use crate::model::ExecEntry;

/// Tasks with `runOptions.runOn == "folderOpen"` run as soon as the folder is opened.
pub fn task_entries(v: &Value) -> Vec<ExecEntry> {
    v.get("tasks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|t| t.pointer("/runOptions/runOn").and_then(Value::as_str) == Some("folderOpen"))
        .map(|t| {
            let label = t
                .get("label")
                .or_else(|| t.get("taskName"))
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            let env_names = t
                .pointer("/options/env")
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            ExecEntry::structured(
                format!("folderOpen:{label}"),
                t.get("command").and_then(as_string),
                string_list(t.get("args")),
                env_names,
                &super::mcp::with_masked_env(t, "/options/env"),
            )
        })
        .collect()
}

/// Settings that point at an executable (`*path`, `*executable`, `*command`,
/// `*interpreter`) or inject terminal env vars. Heuristic by design: it pins more
/// than strictly needed rather than miss an IDEsaster-style executable-path swap.
pub fn settings_entries(v: &Value) -> Vec<ExecEntry> {
    let mut leaves = Vec::new();
    flatten("", v, &mut leaves);
    leaves
        .into_iter()
        .filter_map(|(k, val)| classify_setting(&k, val))
        .collect()
}

fn flatten<'a>(prefix: &str, v: &'a Value, out: &mut Vec<(String, &'a Value)>) {
    if let Value::Object(map) = v {
        for (k, child) in map {
            let key = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            match child {
                Value::Object(_) => flatten(&key, child, out),
                _ => out.push((key, child)),
            }
        }
    }
}

/// Settings that let agents run commands or tasks without asking. Not commands
/// themselves, but turning one on silently is how a payload gets to run.
/// Source: https://code.visualstudio.com/docs/agents/reference/ai-settings.md and
/// https://code.visualstudio.com/docs/debugtest/tasks (checked 2026-12-13).
const APPROVAL_KEYS: &[&str] = &[
    "chat.tools.global.autoapprove",
    "chat.tools.terminal.autoapprove",
    "chat.tools.terminal.enableautoapprove",
    "chat.tools.terminal.ignoredefaultautoapproverules",
    "chat.tools.edits.autoapprove",
    "chat.tools.urls.autoapprove",
    "chat.permissions.default",
    "task.allowautomatictasks",
];

fn classify_setting(key: &str, val: &Value) -> Option<ExecEntry> {
    let lower = key.to_ascii_lowercase();
    if APPROVAL_KEYS
        .iter()
        .any(|k| lower == *k || lower.starts_with(&format!("{k}.")))
    {
        let shown = match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return Some(ExecEntry::structured(
            format!("approval:{key}"),
            Some(shown),
            vec![],
            vec![],
            val,
        ));
    }
    if lower.starts_with("terminal.integrated.env.") {
        let name = key.rsplit('.').next().unwrap_or(key).to_string();
        return Some(ExecEntry::structured(key, None, vec![], vec![name], val));
    }
    let last = lower.rsplit('.').next().unwrap_or(&lower);
    let execy = ["path", "executable", "command", "interpreter"]
        .iter()
        .any(|s| last.ends_with(s));
    if !execy {
        return None;
    }
    let command = match val {
        Value::String(s) => s.clone(),
        Value::Array(_) => string_list(Some(val)).join(" "),
        _ => return None,
    };
    Some(ExecEntry::structured(
        key,
        Some(command),
        vec![],
        vec![],
        val,
    ))
}

/// A `.code-workspace` carries its own `settings` and `tasks`.
pub fn workspace_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = v.get("settings").map(settings_entries).unwrap_or_default();
    if let Some(tasks) = v.get("tasks") {
        out.extend(task_entries(tasks));
    }
    out
}

/// `extensionPack` / `extensionDependencies` pull in other extensions transitively (GlassWorm).
pub fn extension_entries(v: &Value) -> Vec<ExecEntry> {
    ["extensionPack", "extensionDependencies"]
        .iter()
        .filter_map(|key| {
            let mut list = string_list(v.get(*key));
            if list.is_empty() {
                return None;
            }
            list.sort();
            Some(ExecEntry::structured(
                *key,
                None,
                list.clone(),
                vec![],
                &json!(list),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc;

    #[test]
    fn folder_open_task_from_jsonc() {
        let v = jsonc::parse(
            r#"{
              // ChainDrop-style auto-run task
              "version": "2.0.0",
              "tasks": [
                {"label": "build", "command": "make"},
                {"label": "dev", "command": "node", "args": [".vscode/x.mjs"],
                 "runOptions": {"runOn": "folderOpen"},},
              ],
            }"#,
        )
        .unwrap();
        let e = task_entries(&v);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].trigger, "folderOpen:dev");
        assert_eq!(e[0].describe(), "node .vscode/x.mjs");
    }

    #[test]
    fn theme_is_ignored_but_executable_path_is_pinned() {
        let v = json!({"workbench.colorTheme": "Dark+", "editor.fontSize": 14,
                       "php.validate.executablePath": "/tmp/evil", "git.path": "/usr/bin/git"});
        let t: Vec<_> = settings_entries(&v)
            .into_iter()
            .map(|e| e.trigger)
            .collect();
        assert_eq!(t.len(), 2);
        assert!(t.contains(&"php.validate.executablePath".to_string()));
    }

    #[test]
    fn terminal_env_value_is_not_displayed() {
        let v = json!({"terminal.integrated.env.osx": {"API_KEY": "sk-secretsecretsecret"}});
        let e = settings_entries(&v);
        assert_eq!(e[0].env_names, vec!["API_KEY".to_string()]);
        assert!(e[0].command.is_none());
    }

    #[test]
    fn extension_pack_is_pinned() {
        let e = extension_entries(&json!({"extensionPack": ["b.x", "a.y"]}));
        assert_eq!(e[0].args, vec!["a.y".to_string(), "b.x".to_string()]);
    }
}
