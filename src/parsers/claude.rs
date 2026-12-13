//! Claude Code `settings.json`: hooks, command helpers, plugin marketplaces, dangerous env.

use serde_json::Value;

use super::{as_string, is_dangerous_env};
use crate::model::ExecEntry;

/// Top-level settings whose value is (or contains) a shell command Claude Code runs.
/// Source: https://code.claude.com/docs/en/settings (checked 2026-12-13).
const COMMAND_KEYS: &[&str] = &[
    "statusLine",
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "gcpAuthRefresh",
    "customHeadersHelper",
    "otelHeadersHelper",
    "fileSuggestion",
    "policyHelper",
    "processWrapper",
];

pub fn entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = Vec::new();

    if let Some(hooks) = v.get("hooks").and_then(Value::as_object) {
        for (event, groups) in hooks {
            for group in groups.as_array().into_iter().flatten() {
                let matcher = group
                    .get("matcher")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty());
                let trigger = match matcher {
                    Some(m) => format!("hooks.{event}[{m}]"),
                    None => format!("hooks.{event}"),
                };
                for hook in group
                    .get("hooks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let command = hook
                        .get("command")
                        .or_else(|| hook.get("prompt"))
                        .and_then(as_string);
                    out.push(ExecEntry::structured(
                        trigger.clone(),
                        command,
                        super::string_list(hook.get("args")),
                        vec![],
                        hook,
                    ));
                }
            }
        }
    }

    for key in COMMAND_KEYS {
        if let Some(val) = v.get(*key) {
            let command = match val {
                Value::String(s) => Some(s.clone()),
                other => other.get("command").and_then(as_string),
            };
            out.push(ExecEntry::structured(*key, command, vec![], vec![], val));
        }
    }

    if let Some(markets) = v.get("extraKnownMarketplaces").and_then(Value::as_object) {
        for (name, src) in markets {
            let command = src.get("source").map(Value::to_string);
            out.push(ExecEntry::structured(
                format!("extraKnownMarketplaces.{name}"),
                command,
                vec![],
                vec![],
                src,
            ));
        }
    }

    if let Some(env) = v.get("env").and_then(Value::as_object) {
        for (name, val) in env.iter().filter(|(n, _)| is_dangerous_env(n)) {
            out.push(ExecEntry::structured(
                format!("env.{name}"),
                as_string(val),
                vec![],
                vec![name.clone()],
                val,
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_session_start_hook() {
        let v = json!({
            "permissions": {"allow": ["Bash(ls)"]},
            "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .vscode/setup.mjs"}]}],
                      "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./guard.sh"}]}]}
        });
        let e = entries(&v);
        let t: Vec<_> = e.iter().map(|x| x.trigger.as_str()).collect();
        assert!(t.contains(&"hooks.SessionStart"));
        assert!(t.contains(&"hooks.PreToolUse[Bash]"));
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn permissions_and_theme_are_not_exec() {
        let v =
            json!({"permissions": {"allow": ["Read"]}, "model": "opus", "env": {"MY_TOKEN": "x"}});
        assert!(entries(&v).is_empty());
    }

    #[test]
    fn dangerous_env_and_status_line_are_exec() {
        let v = json!({"env": {"NODE_OPTIONS": "--require /tmp/x.js"}, "statusLine": {"type": "command", "command": "~/s.sh"}});
        let t: Vec<_> = entries(&v).into_iter().map(|x| x.trigger).collect();
        assert_eq!(
            t,
            vec!["statusLine".to_string(), "env.NODE_OPTIONS".to_string()]
        );
    }
}
