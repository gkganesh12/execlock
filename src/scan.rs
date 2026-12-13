//! Walk a tree and collect every auto-exec surface.

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use walkdir::{DirEntry, WalkDir};

use crate::hash::sha256_hex;
use crate::model::{ExecEntry, FileRecord, Finding};
use crate::parsers;
use crate::registry::Registry;

/// Directory names never descended into: dependency caches, build output, our own state.
const PRUNE: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
    ".npm",
    ".pnpm-store",
    ".yarn",
    ".gradle",
    ".m2",
    ".rustup",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".Trash",
    ".execlock",
];

#[derive(Debug, Default, Serialize)]
pub struct ScanResult {
    pub files: Vec<FileRecord>,
    pub findings: Vec<Finding>,
    /// Paths that could not be read (permissions, races). Reported, never fatal.
    pub unreadable: usize,
}

impl ScanResult {
    pub fn entry_count(&self) -> usize {
        self.files.iter().map(|f| f.entries.len()).sum()
    }
}

/// True if a directory named `name` under a directory named `parent` should be skipped.
fn prune_dir(parent: &str, name: &str, depth: usize) -> bool {
    PRUNE.contains(&name)
        || (depth == 1 && (name == "Library" || name == "AppData"))
        || match parent {
            ".git" => matches!(
                name,
                "objects" | "refs" | "logs" | "lfs" | "modules" | "worktrees"
            ),
            ".cargo" => matches!(name, "registry" | "git"),
            ".claude" => matches!(
                name,
                "projects" | "todos" | "shell-snapshots" | "statsig" | "file-history"
            ),
            _ => false,
        }
}

fn pruned(e: &DirEntry) -> bool {
    if e.depth() == 0 || !e.file_type().is_dir() {
        return false;
    }
    let name = e.file_name().to_string_lossy();
    let parent = e
        .path()
        .parent()
        .and_then(Path::file_name)
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    prune_dir(&parent, &name, e.depth())
}

/// True if any directory component of a root-relative path is pruned (used by `watch`).
pub fn is_pruned_rel(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let dirs = parts.len().saturating_sub(1);
    (0..dirs).any(|i| prune_dir(if i == 0 { "" } else { parts[i - 1] }, parts[i], i + 1))
}

/// Whether `watch` should ignore a changed path: pruned like `scan` prunes it,
/// unless it sits inside one of the registry's always-scanned config dirs (within
/// that dir's depth, and not in an editor state folder).
pub fn is_ignored_rel(reg: &Registry, rel: &str) -> bool {
    let in_config_dir = reg.config_dirs().iter().any(|d| {
        rel.strip_prefix(d.path.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| {
                let parts: Vec<&str> = rest.split('/').collect();
                parts.len() <= d.depth
                    && !parts[..parts.len() - 1]
                        .iter()
                        .any(|p| PRUNE.contains(p) || STATE_DIRS.contains(p))
            })
    });
    !in_config_dir && is_pruned_rel(rel)
}

/// `path` relative to `root`, `/`-separated, or `None` if it is outside `root`.
pub fn rel_string(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

/// Editor state folders inside config dirs that hold no config and can be huge.
const STATE_DIRS: &[&str] = &[
    "globalStorage",
    "workspaceStorage",
    "History",
    "logs",
    "CachedData",
    "Cache",
    "Code Cache",
    "Crashpad",
    "scratch-workspaces",
];

pub fn scan(root: &Path, reg: &Registry) -> Result<ScanResult> {
    let mut res = ScanResult::default();
    let mut seen: HashSet<String> = HashSet::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !pruned(e));
    visit(root, reg, walker, &mut seen, &mut res);

    for dir in reg.config_dirs() {
        let abs = root.join(&dir.path);
        if !abs.is_dir() {
            continue;
        }
        let walker = WalkDir::new(&abs)
            .follow_links(false)
            .max_depth(dir.depth)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                e.depth() == 0
                    || !(e.file_type().is_dir()
                        && (PRUNE.contains(&name.as_ref()) || STATE_DIRS.contains(&name.as_ref())))
            });
        visit(root, reg, walker, &mut seen, &mut res);
    }
    res.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(res)
}

fn visit<I>(
    root: &Path,
    reg: &Registry,
    walker: I,
    seen: &mut HashSet<String>,
    res: &mut ScanResult,
) where
    I: Iterator<Item = walkdir::Result<walkdir::DirEntry>>,
{
    for item in walker {
        let entry = match item {
            Ok(e) => e,
            Err(_) => {
                res.unreadable += 1;
                continue;
            }
        };
        if entry.file_type().is_dir() {
            continue;
        }
        let Some(rel) = rel_string(root, entry.path()) else {
            continue;
        };
        if !seen.insert(rel.clone()) {
            continue;
        }
        match scan_file(root, &rel, reg) {
            Ok(Some((rec, findings))) => {
                res.files.push(rec);
                res.findings.extend(findings);
            }
            Ok(None) => {}
            Err(_) => res.unreadable += 1,
        }
    }
}

/// Parse one root-relative path. `Ok(None)` if it is not a surface or does not exist.
/// A symlinked surface is followed and its target pinned too, so swapping the
/// link target is drift.
pub fn scan_file(
    root: &Path,
    rel: &str,
    reg: &Registry,
) -> Result<Option<(FileRecord, Vec<Finding>)>> {
    let Some(surface) = reg.classify(rel) else {
        return Ok(None);
    };
    let abs = root.join(rel);
    let meta = match fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {rel}")),
    };
    let mut extra = Vec::new();
    if meta.file_type().is_symlink() {
        let target = fs::read_link(&abs)?.to_string_lossy().into_owned();
        extra.push(ExecEntry::structured(
            "symlink",
            Some(target.clone()),
            vec![],
            vec![],
            &Value::String(target),
        ));
        if !abs.is_file() {
            let rec = FileRecord {
                path: rel.to_string(),
                surface: surface.id.clone(),
                file_sha256: sha256_hex(b""),
                entries: extra,
            };
            return Ok(Some((rec, Vec::new())));
        }
    } else if !meta.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&abs).with_context(|| format!("reading {rel}"))?;
    let out = parsers::parse(surface.parser, rel, &bytes);
    let mut entries = out.entries;
    entries.extend(extra);
    entries.sort_by(|a, b| (&a.trigger, &a.sha256).cmp(&(&b.trigger, &b.sha256)));
    let rec = FileRecord {
        path: rel.to_string(),
        surface: surface.id.clone(),
        file_sha256: sha256_hex(&bytes),
        entries,
    };
    Ok(Some((rec, out.findings)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruned_rel_paths() {
        assert!(is_pruned_rel("node_modules/x/.claude/settings.json"));
        assert!(is_pruned_rel("a/.git/objects/ab/cd"));
        assert!(!is_pruned_rel("a/.git/hooks/pre-commit"));
        assert!(!is_pruned_rel(".claude/settings.json"));
    }

    #[test]
    fn config_dirs_are_scanned_inside_pruned_library() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("Library/Application Support/Code/User");
        fs::create_dir_all(user.join("globalStorage/ext")).unwrap();
        fs::write(
            user.join("tasks.json"),
            r#"{"tasks":[{"label":"x","command":"sh x.sh","runOptions":{"runOn":"folderOpen"}}]}"#,
        )
        .unwrap();
        // State folders are skipped even inside a config dir.
        fs::write(user.join("globalStorage/ext/tasks.json"), "{}").unwrap();
        // Other Library content stays pruned.
        fs::create_dir_all(dir.path().join("Library/Other/.vscode")).unwrap();
        fs::write(dir.path().join("Library/Other/.vscode/tasks.json"), "{}").unwrap();

        let res = scan(dir.path(), &Registry::builtin()).unwrap();
        let paths: Vec<&str> = res.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["Library/Application Support/Code/User/tasks.json"]);
        assert_eq!(res.entry_count(), 1);
    }

    #[test]
    fn watch_sees_config_dirs_but_not_other_pruned_paths() {
        let reg = Registry::builtin();
        assert!(!is_ignored_rel(
            &reg,
            "Library/Application Support/Code/User/tasks.json"
        ));
        assert!(!is_ignored_rel(
            &reg,
            "Library/Application Support/Claude/claude_desktop_config.json"
        ));
        assert!(!is_ignored_rel(
            &reg,
            "AppData/Roaming/Code/User/profiles/p1/settings.json"
        ));
        assert!(is_ignored_rel(
            &reg,
            "Library/Application Support/Code/User/globalStorage/x/tasks.json"
        ));
        assert!(is_ignored_rel(
            &reg,
            "Library/Application Support/Claude/sub/dir/x.json"
        ));
        assert!(is_ignored_rel(&reg, "Library/Other/.vscode/tasks.json"));
        assert!(is_ignored_rel(
            &reg,
            "proj/node_modules/x/.vscode/tasks.json"
        ));
        assert!(!is_ignored_rel(&reg, "proj/.vscode/tasks.json"));
    }
}
