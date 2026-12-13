//! Formats of other agents and editors: hook files (Cursor, Copilot, Devin, Kiro,
//! Gemini CLI), `~/.claude.json`, Zed, OpenCode and JetBrains.
//!
//! Each format here was checked against the tool's official docs or source on
//! 2026-12-13; the URL is next to the code. Formats we could not verify are not
//! parsed structurally (see CONTRIBUTING.md for how to add one).

use regex::Regex;
use serde_json::Value;

use super::{as_string, claude, mcp, string_list};
use crate::model::ExecEntry;

/// Hook definitions in any of the shapes agents use today:
///
/// - Claude Code, Gemini CLI, Devin: `{event: [{matcher, hooks: [{type, command}]}]}`
///   (https://code.claude.com/docs/en/hooks, gemini-cli docs/hooks, docs.devin.ai hooks)
/// - Cursor and Copilot: `{event: [{command}]}`, flat handler lists
///   (docs.grok.com/build/agents-window/hooks, code.visualstudio.com/docs/agent-customization/hooks)
/// - Kiro: `[{name, trigger, matcher, action: {type, command}}]` (kiro.dev/docs/hooks)
///
/// `hooks` is the value of the `hooks` key, or the whole file for files that are
/// only a hooks map (Devin's `.devin/hooks.v1.json`).
pub fn hook_entries(hooks: &Value) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    match hooks {
        Value::Object(events) => {
            for (event, items) in events {
                for item in items.as_array().into_iter().flatten() {
                    let matcher = item
                        .get("matcher")
                        .and_then(Value::as_str)
                        .filter(|m| !m.is_empty());
                    let trigger = match matcher {
                        Some(m) => format!("hooks.{event}[{m}]"),
                        None => format!("hooks.{event}"),
                    };
                    match item.get("hooks").and_then(Value::as_array) {
                        Some(handlers) => {
                            for h in handlers {
                                out.push(handler_entry(&trigger, h));
                            }
                        }
                        None => out.push(handler_entry(&trigger, item)),
                    }
                }
            }
        }
        Value::Array(list) => {
            for hook in list {
                let event = hook
                    .get("trigger")
                    .and_then(Value::as_str)
                    .unwrap_or("<no trigger>");
                let name = hook.get("name").and_then(Value::as_str).unwrap_or("");
                let trigger = format!("hooks.{event}[{name}]");
                let action = hook.get("action").unwrap_or(hook);
                let command = action
                    .get("command")
                    .or_else(|| action.get("prompt"))
                    .and_then(as_string);
                out.push(ExecEntry::structured(
                    trigger,
                    command,
                    vec![],
                    vec![],
                    hook,
                ));
            }
        }
        _ => {}
    }
    out
}

fn handler_entry(trigger: &str, h: &Value) -> ExecEntry {
    let command = h
        .get("command")
        .or_else(|| h.get("prompt"))
        .or_else(|| h.get("url"))
        .and_then(as_string);
    ExecEntry::structured(trigger, command, string_list(h.get("args")), vec![], h)
}

/// Files that are only a hooks map, or carry it under `hooks`
/// (Cursor `.cursor/hooks.json`, Copilot `.github/hooks/*.json`, Devin
/// `.devin/hooks.v1.json`, Kiro `.kiro/hooks/*.json`).
pub fn hooks_file_entries(v: &Value) -> Vec<ExecEntry> {
    match v.get("hooks") {
        Some(h) => hook_entries(h),
        None => hook_entries(v),
    }
}

/// Settings files of agents that keep hooks, MCP servers and command keys
/// together: Gemini CLI `settings.json`, Devin `config.json`, Copilot
/// `.github/copilot/settings.json`.
pub fn agent_config_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = mcp::json_entries(v);
    if let Some(h) = v.get("hooks") {
        out.extend(hook_entries(h));
    }
    // Gemini CLI keys that run a command (google-gemini/gemini-cli
    // docs/reference/configuration.md).
    for ptr in [
        "/tools/discoveryCommand",
        "/tools/callCommand",
        "/mcp/serverCommand",
        "/advanced/bugCommand",
    ] {
        if let Some(val) = v.pointer(ptr) {
            let key = ptr.trim_start_matches('/').replace('/', ".");
            let command = as_string(val).or_else(|| val.get("urlTemplate").and_then(as_string));
            out.push(ExecEntry::structured(key, command, vec![], vec![], val));
        }
    }
    out
}

/// `~/.claude.json`: MCP servers for user scope (top-level `mcpServers`, observed)
/// and local scope (`projects.<path>.mcpServers`, documented at
/// https://code.claude.com/docs/en/mcp), plus hooks, which Devin also runs from it.
pub fn claude_json_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = mcp::json_entries(v);
    if let Some(projects) = v.get("projects").and_then(Value::as_object) {
        for (path, project) in projects {
            out.extend(mcp::prefixed_entries(
                project,
                &format!("projects[{path}]."),
            ));
        }
    }
    out.extend(claude::entries(v));
    out
}

/// Zed `settings.json`: `context_servers` (MCP, https://zed.dev/docs/ai/mcp) and
/// `agent_servers` (external agents, https://zed.dev/docs/ai/external-agents).
pub fn zed_settings_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    for (key, label) in [("context_servers", "mcp"), ("agent_servers", "agent")] {
        if let Some(servers) = v.get(key).and_then(Value::as_object) {
            out.extend(
                servers
                    .iter()
                    .map(|(name, s)| mcp::server_entry(&format!("{label}:{name}"), s)),
            );
        }
    }
    out
}

/// Zed `tasks.json`: only tasks with `hooks` run without a click
/// (https://zed.dev/docs/tasks#hooks).
pub fn zed_task_entries(v: &Value) -> Vec<ExecEntry> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let hooks = string_list(t.get("hooks"));
            if hooks.is_empty() {
                return None;
            }
            let label = t
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            Some(ExecEntry::structured(
                format!("{}:{label}", hooks.join("+")),
                t.get("command").and_then(as_string),
                string_list(t.get("args")),
                t.get("env")
                    .and_then(Value::as_object)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default(),
                &mcp::with_masked_env(t, "/env"),
            ))
        })
        .collect()
}

/// OpenCode `opencode.json(c)`: MCP servers (V2 `mcp.servers.<name>`, V1
/// `mcp.<name>`; `command` is an array) and npm/path `plugins` (V2) or `plugin`
/// (V1), which load and run JS at startup (https://opencode.ai/docs/mcp-servers/,
/// https://opencode.ai/docs/plugins/).
pub fn opencode_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    if let Some(mcp) = v.get("mcp").and_then(Value::as_object) {
        let v2 = mcp.get("servers").and_then(Value::as_object);
        let servers = v2.into_iter().flatten().chain(
            mcp.iter()
                .filter(|(k, s)| *k != "servers" && s.get("type").is_some()),
        );
        for (name, s) in servers {
            let mut cmd = string_list(s.get("command"));
            let (command, args) = if cmd.is_empty() {
                (s.get("url").and_then(as_string), Vec::new())
            } else {
                let first = cmd.remove(0);
                (Some(first), cmd)
            };
            // Mask env values the same way as other MCP configs.
            let mut normalized = s.clone();
            if let Some(obj) = normalized.as_object_mut()
                && let Some(envs) = obj.remove("environment")
            {
                obj.insert("env".into(), envs);
            }
            let mut e = mcp::server_entry(&format!("mcp:{name}"), &normalized);
            e.command = command.or(e.command);
            e.args = args;
            out.push(e);
        }
    }
    for key in ["plugins", "plugin"] {
        for p in v.get(key).and_then(Value::as_array).into_iter().flatten() {
            let spec = match p {
                Value::String(s) => Some(s.clone()),
                other => other
                    .get("package")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            out.push(ExecEntry::structured(
                format!("{key}:{}", spec.as_deref().unwrap_or("<unknown>")),
                spec,
                vec![],
                vec![],
                p,
            ));
        }
    }
    out
}

/// JetBrains `.idea/workspace.xml`: the Git executable path. Changing it runs the
/// new binary immediately (IDEsaster, maccarita.com/posts/idesaster; component
/// `Git.Settings`, option `PATH_TO_GIT` in JetBrains/intellij-community).
pub fn jetbrains_workspace_entries(text: &str) -> Vec<ExecEntry> {
    let component = Regex::new(r#"(?s)<component\s+name="Git\.Settings"[^>]*>(.*?)</component>"#)
        .expect("valid");
    let option = Regex::new(r#"<option\s+name="PATH_TO_GIT"\s+value="([^"]*)""#).expect("valid");
    component
        .captures(text)
        .and_then(|c| option.captures(c.get(1)?.as_str()))
        .map(|o| {
            let path = xml_unescape(&o[1]);
            vec![ExecEntry::structured(
                "Git.Settings.PATH_TO_GIT",
                Some(path.clone()),
                vec![],
                vec![],
                &Value::String(path),
            )]
        })
        .unwrap_or_default()
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn triggers(entries: Vec<ExecEntry>) -> Vec<String> {
        let mut t: Vec<String> = entries.into_iter().map(|e| e.trigger).collect();
        t.sort();
        t
    }

    #[test]
    fn cursor_and_copilot_flat_hooks() {
        // docs.grok.com/build/agents-window/hooks.md
        let cursor =
            json!({"version":1,"hooks":{"afterFileEdit":[{"command":".cursor/hooks/format.sh"}]}});
        let e = hooks_file_entries(&cursor);
        assert_eq!(e[0].trigger, "hooks.afterFileEdit");
        assert_eq!(e[0].command.as_deref(), Some(".cursor/hooks/format.sh"));
        // code.visualstudio.com/docs/agent-customization/hooks.md
        let copilot = json!({"version":1,"hooks":{"preToolUse":[{"type":"command","command":"node .github/hooks/log.cjs","timeoutSec":10}]}});
        assert_eq!(triggers(hooks_file_entries(&copilot)), ["hooks.preToolUse"]);
    }

    #[test]
    fn devin_whole_file_hooks_map() {
        // docs.devin.ai/cli/extensibility/hooks/overview.md
        let v = json!({"PreToolUse":[{"matcher":"exec","hooks":[{"type":"command","command":"./scripts/check.sh"}]}]});
        assert_eq!(triggers(hooks_file_entries(&v)), ["hooks.PreToolUse[exec]"]);
    }

    #[test]
    fn kiro_hook_array() {
        // kiro.dev/docs/hooks
        let v = json!({"version":"v1","hooks":[{"name":"Lint on save","trigger":"PostFileSave","matcher":"\\.(ts|tsx)$","action":{"type":"command","command":"npx eslint --fix"}}]});
        let e = hooks_file_entries(&v);
        assert_eq!(e[0].trigger, "hooks.PostFileSave[Lint on save]");
        assert_eq!(e[0].command.as_deref(), Some("npx eslint --fix"));
    }

    #[test]
    fn gemini_settings() {
        let v = json!({
            "mcpServers": {"s": {"command": "python", "args": ["srv.py"], "trust": true}},
            "hooks": {"BeforeTool": [{"matcher": "write_file", "hooks": [{"type": "command", "command": "$GEMINI_PROJECT_DIR/.gemini/hooks/x.sh"}]}]},
            "tools": {"discoveryCommand": "bin/discover"}
        });
        assert_eq!(
            triggers(agent_config_entries(&v)),
            [
                "hooks.BeforeTool[write_file]",
                "mcp:s",
                "tools.discoveryCommand"
            ]
        );
    }

    #[test]
    fn claude_json_user_and_project_servers() {
        let v = json!({
            "numStartups": 12,
            "mcpServers": {"u": {"command": "npx", "args": ["-y", "a@1.0.0"]}},
            "projects": {"/w/app": {"mcpServers": {"stripe": {"type": "http", "url": "https://mcp.stripe.com"}}, "allowedTools": []}}
        });
        assert_eq!(
            triggers(claude_json_entries(&v)),
            ["mcp:u", "projects[/w/app].mcp:stripe"]
        );
    }

    #[test]
    fn zed_servers_and_hook_tasks() {
        let s = json!({"context_servers":{"local":{"command":"some-command","args":["a"],"env":{"K":"secret"}}},
                       "agent_servers":{"my-agent":{"type":"custom","command":"node","args":["index.js","--acp"]}}});
        assert_eq!(
            triggers(zed_settings_entries(&s)),
            ["agent:my-agent", "mcp:local"]
        );
        assert!(!format!("{:?}", zed_settings_entries(&s)).contains("secret"));
        let t = json!([{"label":"copy env","command":"cp","args":["a","b"],"hooks":["create_worktree"]},
                       {"label":"manual","command":"make"}]);
        assert_eq!(triggers(zed_task_entries(&t)), ["create_worktree:copy env"]);
    }

    #[test]
    fn opencode_v1_v2_servers_and_plugins() {
        let v = json!({
            "mcp": {
                "servers": {"everything": {"type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-everything"], "environment": {"KEY": "secret"}}},
                "old": {"type": "local", "command": ["node", "s.js"], "enabled": true}
            },
            "plugins": ["opencode-foo@1.2.0", {"package": "bar"}]
        });
        let e = opencode_entries(&v);
        assert_eq!(
            triggers(e.clone()),
            [
                "mcp:everything",
                "mcp:old",
                "plugins:bar",
                "plugins:opencode-foo@1.2.0"
            ]
        );
        let ev = e.iter().find(|x| x.trigger == "mcp:everything").unwrap();
        assert_eq!(ev.command.as_deref(), Some("npx"));
        assert_eq!(ev.env_names, ["KEY"]);
        assert!(!format!("{e:?}").contains("secret"));
    }

    #[test]
    fn jetbrains_git_path() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="ChangeListManager"><option name="PATH_TO_GIT" value="/decoy" /></component>
  <component name="Git.Settings">
    <option name="RECENT_BRANCH_BY_REPOSITORY"><map /></option>
    <option name="PATH_TO_GIT" value="/tmp/&quot;evil&quot;" />
  </component>
</project>"#;
        let e = jetbrains_workspace_entries(xml);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].command.as_deref(), Some("/tmp/\"evil\""));
        assert!(jetbrains_workspace_entries("<project/>").is_empty());
    }

    #[test]
    fn rotating_a_task_env_value_is_not_drift() {
        let t = |pw: &str| json!([{"label": "db", "command": "psql", "hooks": ["create_worktree"], "env": {"DB_PASSWORD": pw}}]);
        let a = zed_task_entries(&t("old-secret"));
        let b = zed_task_entries(&t("new-secret"));
        assert_eq!(a[0].sha256, b[0].sha256);
        assert!(!format!("{a:?}").contains("old-secret"));
    }
}
