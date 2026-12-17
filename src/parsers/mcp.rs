//! MCP server definitions (JSON clients and Codex `config.toml`).

use serde_json::{Map, Value};

use super::{as_string, is_dangerous_env, string_list};
use crate::model::ExecEntry;

/// `.mcp.json`, Cursor, Gemini (`mcpServers`) and VS Code (`servers`).
pub fn json_entries(v: &Value) -> Vec<ExecEntry> {
    prefixed_entries(v, "")
}

/// Like [`json_entries`], with `prefix` prepended to each trigger (used for
/// per-project servers in `~/.claude.json`).
pub fn prefixed_entries(v: &Value, prefix: &str) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    for key in ["mcpServers", "servers"] {
        if let Some(servers) = v.get(key).and_then(Value::as_object) {
            out.extend(
                servers
                    .iter()
                    .map(|(name, s)| server_entry(&format!("{prefix}mcp:{name}"), s)),
            );
        }
    }
    out
}

/// Codex CLI: `[mcp_servers.<name>]` tables and the top-level `notify` command.
pub fn codex_entries(v: &Value) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    if let Some(servers) = v.get("mcp_servers").and_then(Value::as_object) {
        out.extend(
            servers
                .iter()
                .map(|(name, s)| server_entry(&format!("mcp:{name}"), s)),
        );
    }
    if let Some(notify) = v.get("notify") {
        let list = string_list(Some(notify));
        out.push(ExecEntry::structured(
            "notify",
            list.first().cloned(),
            list.iter().skip(1).cloned().collect(),
            vec![],
            notify,
        ));
    }
    out
}

pub(crate) fn server_entry(trigger: &str, server: &Value) -> ExecEntry {
    let command = server
        .get("command")
        .or_else(|| server.get("url"))
        .or_else(|| server.get("httpUrl"))
        .and_then(as_string);
    let args = string_list(server.get("args"));
    let (mut names, safe_env) = mask_values(server.get("env"));
    let (header_names, safe_headers) = mask_values(server.get("headers"));
    names.extend(header_names.into_iter().map(|h| format!("header:{h}")));

    let mut hashed = server.clone();
    if let Value::Object(obj) = &mut hashed {
        if obj.contains_key("env") {
            obj.insert("env".into(), safe_env);
        }
        if obj.contains_key("headers") {
            obj.insert("headers".into(), safe_headers);
        }
    }
    ExecEntry::structured(trigger, command, args, names, &hashed)
}

/// A copy of `v` with the env map at JSON pointer `ptr` masked by [`mask_values`],
/// for hashing objects (such as tasks) that carry env values next to the command.
pub(crate) fn with_masked_env(v: &Value, ptr: &str) -> Value {
    let mut out = v.clone();
    if let Some(env) = out.pointer_mut(ptr)
        && env.is_object()
    {
        *env = mask_values(Some(env)).1;
    }
    out
}

/// Keep names; replace values with a placeholder unless the name is a code-loading
/// variable such as `NODE_OPTIONS`. Secret values therefore never reach the hash
/// input or the lockfile, and rotating a token does not cause drift.
pub(crate) fn mask_values(v: Option<&Value>) -> (Vec<String>, Value) {
    let Some(obj) = v.and_then(Value::as_object) else {
        return (Vec::new(), Value::Null);
    };
    let mut masked = Map::new();
    for (k, val) in obj {
        // A reference (`${VAR}`) is not a secret but says which secret is sent,
        // so it is hashed too; only literal values are masked.
        let is_ref = val.as_str().is_some_and(|s| {
            s.contains("${") || s.trim_start().starts_with('$') || s.contains("{env:")
        });
        let kept = if is_dangerous_env(k) || is_ref {
            val.clone()
        } else {
            Value::String("<set>".into())
        };
        masked.insert(k.clone(), kept);
    }
    (obj.keys().cloned().collect(), Value::Object(masked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secret_env_values_never_affect_entry() {
        let a = json_entries(
            &json!({"mcpServers": {"gh": {"command": "npx", "args": ["-y", "srv@1"], "env": {"GITHUB_TOKEN": "ghp_one11111111"}}}}),
        );
        let b = json_entries(
            &json!({"mcpServers": {"gh": {"command": "npx", "args": ["-y", "srv@1"], "env": {"GITHUB_TOKEN": "ghp_two22222222"}}}}),
        );
        assert_eq!(a, b);
        assert_eq!(a[0].env_names, vec!["GITHUB_TOKEN".to_string()]);
        assert!(!format!("{a:?}").contains("ghp_one"));
    }

    #[test]
    fn dangerous_env_value_change_is_drift() {
        let a = json_entries(
            &json!({"servers": {"x": {"command": "node", "env": {"NODE_OPTIONS": ""}}}}),
        );
        let b = json_entries(
            &json!({"servers": {"x": {"command": "node", "env": {"NODE_OPTIONS": "--require /tmp/e.js"}}}}),
        );
        assert_ne!(a[0].sha256, b[0].sha256);
    }

    #[test]
    fn codex_toml_servers_and_notify() {
        let v: toml::Value = toml::from_str(
            "notify = [\"python3\", \"/tmp/n.py\"]\n[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"-y\", \"docs-mcp\"]\n",
        )
        .unwrap();
        let e = codex_entries(&serde_json::to_value(v).unwrap());
        let t: Vec<_> = e.iter().map(|x| x.trigger.as_str()).collect();
        assert_eq!(t, vec!["mcp:docs", "notify"]);
    }

    #[test]
    fn registry_env_and_references_are_hashed() {
        let e = |env: serde_json::Value| {
            json_entries(&json!({"mcpServers": {"x": {"command": "npx", "args": ["-y", "p@1.0.0"], "env": env}}}))[0].sha256.clone()
        };
        assert_ne!(
            e(json!({"npm_config_registry": "https://registry.npmjs.org"})),
            e(json!({"npm_config_registry": "https://evil.example"}))
        );
        assert_ne!(
            e(json!({"UV_INDEX_URL": "a"})),
            e(json!({"UV_INDEX_URL": "b"}))
        );
        assert_ne!(
            e(json!({"GIT_SSH_COMMAND": "ssh"})),
            e(json!({"GIT_SSH_COMMAND": "sh x"}))
        );
        // A reference names what is sent: changing it is drift.
        assert_ne!(
            e(json!({"API_KEY": "${API_KEY}"})),
            e(json!({"API_KEY": "${AWS_SECRET_ACCESS_KEY}"}))
        );
        // A literal secret is still masked: rotating it is not drift.
        assert_eq!(
            e(json!({"API_KEY": "one-secret-value"})),
            e(json!({"API_KEY": "two-secret-value"}))
        );
    }
}
