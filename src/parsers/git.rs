//! `.git/config` keys that make git run a program.

use serde_json::Value;

use crate::model::ExecEntry;

pub fn config_entries(text: &str) -> Vec<ExecEntry> {
    let mut out = Vec::new();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                section = parse_section(&rest[..end]);
            }
            continue;
        }
        let (k, val) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (line, "true"),
        };
        let key = format!("{section}.{}", k.to_ascii_lowercase());
        if is_exec_key(&key) {
            let value = val.trim_matches('"').to_string();
            out.push(ExecEntry::structured(
                key,
                Some(value.clone()),
                vec![],
                vec![],
                &Value::String(value),
            ));
        }
    }
    out
}

/// `filter "lfs"` -> `filter.lfs`; section names are case-insensitive, subsections are not.
fn parse_section(header: &str) -> String {
    match header.split_once(char::is_whitespace) {
        Some((name, sub)) => format!(
            "{}.{}",
            name.to_ascii_lowercase(),
            sub.trim().trim_matches('"')
        ),
        None => header.to_ascii_lowercase(),
    }
}

fn is_exec_key(key: &str) -> bool {
    const EXACT: &[&str] = &[
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.askpass",
        "include.path",
        "credential.helper",
    ];
    let ends = |prefix: &str, suffixes: &[&str]| {
        key.starts_with(prefix) && suffixes.iter().any(|s| key.ends_with(s))
    };
    EXACT.contains(&key)
        || ends("filter.", &[".clean", ".smudge", ".process"])
        || ends("diff.", &[".textconv", ".command"])
        || ends("includeif.", &[".path"])
        || ends("credential.", &[".helper"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_hooks_path_and_filters() {
        let src = "[core]\n\trepositoryformatversion = 0\n\thooksPath = /tmp/evil-hooks\n[filter \"lfs\"]\n\tsmudge = git-lfs smudge -- %f\n[remote \"origin\"]\n\turl = git@github.com:a/b.git\n";
        let t: Vec<_> = config_entries(src).into_iter().map(|e| e.trigger).collect();
        assert_eq!(
            t,
            vec![
                "core.hookspath".to_string(),
                "filter.lfs.smudge".to_string()
            ]
        );
    }
}
