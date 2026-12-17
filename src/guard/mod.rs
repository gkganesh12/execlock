//! `execlock guard`: watch every locked repository on this machine from one
//! background service, so drift is caught outside pull requests too.
//!
//! The list of folders lives in `<config dir>/execlock/guard.toml`. Each folder's
//! `agent.lock` is loaded once when the guard starts, like `watch`.

pub mod service;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::diff::diff;
use crate::lockfile::Lockfile;
use crate::registry::Registry;
use crate::scan::{is_pruned_rel, rel_string, scan};
use crate::store::Store;
use crate::watch::RootCtx;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardConfig {
    pub version: u32,
    #[serde(default)]
    pub repos: Vec<PathBuf>,
    #[serde(default)]
    pub revert: bool,
}

/// `$XDG_CONFIG_HOME` or `~/.config` on Linux and macOS, `%APPDATA%` on Windows.
pub fn config_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        return std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("execlock"));
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .map(|d| d.join("execlock"))
}

pub fn config_path() -> Result<PathBuf> {
    Ok(config_dir()
        .context("cannot find a config directory (HOME / XDG_CONFIG_HOME / APPDATA)")?
        .join("guard.toml"))
}

impl GuardConfig {
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(t) => {
                let c: GuardConfig =
                    toml::from_str(&t).with_context(|| format!("parsing {}", path.display()))?;
                if c.version != 1 {
                    bail!("{}: unsupported version {}", path.display(), c.version);
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                version: 1,
                ..Self::default()
            }),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(d) = path.parent() {
            fs::create_dir_all(d)?;
        }
        fs::write(path, toml::to_string(self)?)
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// Add a folder. It must have an `agent.lock`. Returns false if it was already there.
pub fn add(cfg: &mut GuardConfig, path: &Path) -> Result<bool> {
    let p = dunce::canonicalize(path).with_context(|| format!("cannot open {}", path.display()))?;
    if !p.join("agent.lock").is_file() {
        bail!(
            "{} has no agent.lock; run `execlock lock` there first",
            p.display()
        );
    }
    if cfg.repos.contains(&p) {
        return Ok(false);
    }
    cfg.repos.push(p);
    cfg.repos.sort();
    Ok(true)
}

/// Remove a folder (as given or canonicalized). Returns false if it was not listed.
pub fn remove(cfg: &mut GuardConfig, path: &Path) -> bool {
    let canon = dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let before = cfg.repos.len();
    cfg.repos.retain(|r| r != &canon && r != path);
    cfg.repos.len() != before
}

/// Folders under `home` that contain an `agent.lock`, skipping dependency and
/// cache directories. Searches at most 6 levels deep.
pub fn discover(home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = WalkDir::new(home)
        .max_depth(7)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || rel_string(home, e.path()).is_none_or(|r| {
                    let top_skip = e.depth() == 1
                        && e.file_type().is_dir()
                        && matches!(r.as_str(), "Library" | "AppData" | ".Trash");
                    !(is_pruned_rel(&r) || top_skip)
                })
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && e.file_name() == "agent.lock")
        .filter_map(|e| e.path().parent().map(Path::to_path_buf))
        .filter_map(|p| dunce::canonicalize(p).ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Load every configured folder for watching. Folders that cannot be loaded are
/// returned as warnings, not errors, so one broken repo does not stop the guard.
pub fn load_roots(cfg: &GuardConfig) -> (Vec<RootCtx>, Vec<String>) {
    let mut roots = Vec::new();
    let mut warnings = Vec::new();
    for r in &cfg.repos {
        let lock_path = r.join("agent.lock");
        let loaded = (|| -> Result<RootCtx> {
            let root = dunce::canonicalize(r)?;
            let lock = Lockfile::read(&lock_path)?;
            let store = Store::open(&root)?;
            Ok(RootCtx {
                root,
                lock,
                lock_path: lock_path.clone(),
                store,
            })
        })();
        match loaded {
            Ok(rc) => roots.push(rc),
            Err(e) => warnings.push(format!("{}: {e:#}", r.display())),
        }
    }
    (roots, warnings)
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoStatus {
    pub path: PathBuf,
    /// Unapproved changes right now, or None if the folder could not be checked.
    pub drift: Option<usize>,
    pub error: Option<String>,
    /// The last line of `.execlock/events.jsonl`, if any.
    pub last_event: Option<LastEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastEvent {
    pub ts: u64,
    pub event: String,
    pub path: Option<String>,
}

pub fn last_event(root: &Path) -> Option<LastEvent> {
    let text = fs::read_to_string(root.join(".execlock/events.jsonl")).ok()?;
    let v: serde_json::Value = serde_json::from_str(text.lines().last()?).ok()?;
    Some(LastEvent {
        ts: v["ts"].as_u64().unwrap_or(0),
        event: v["event"].as_str()?.to_string(),
        path: v["path"].as_str().map(str::to_string),
    })
}

pub fn status(cfg: &GuardConfig, reg: &Registry) -> Vec<RepoStatus> {
    cfg.repos
        .iter()
        .map(|r| {
            let checked = (|| -> Result<usize> {
                let lock = Lockfile::read(&r.join("agent.lock"))?;
                let res = scan(r, reg)?;
                Ok(diff(&lock, &res.files).len())
            })();
            let (drift, error) = match checked {
                Ok(n) => (Some(n), None),
                Err(e) => (None, Some(format!("{e:#}"))),
            };
            RepoStatus {
                path: r.clone(),
                drift,
                error,
                last_event: last_event(r),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(dir: &Path) {
        fs::create_dir_all(dir.join(".claude")).unwrap();
        fs::write(
            dir.join(".claude/settings.json"),
            r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm run lint"}]}]}}"#,
        )
        .unwrap();
        let reg = Registry::builtin();
        Lockfile::new(scan(dir, &reg).unwrap().files)
            .write(&dir.join("agent.lock"))
            .unwrap();
    }

    #[test]
    fn add_requires_agent_lock_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = GuardConfig {
            version: 1,
            ..GuardConfig::default()
        };
        let err = add(&mut cfg, dir.path()).unwrap_err();
        assert!(err.to_string().contains("no agent.lock"));
        locked(dir.path());
        assert!(add(&mut cfg, dir.path()).unwrap());
        assert!(!add(&mut cfg, &dir.path().join(".")).unwrap());
        assert_eq!(cfg.repos.len(), 1);
        assert!(remove(&mut cfg, dir.path()));
        assert!(cfg.repos.is_empty());
    }

    #[test]
    fn config_round_trips_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/guard.toml");
        let empty = GuardConfig::load(&p).unwrap();
        assert_eq!(empty.version, 1);
        let cfg = GuardConfig {
            version: 1,
            repos: vec![PathBuf::from("/a"), PathBuf::from("/b c")],
            revert: true,
        };
        cfg.save(&p).unwrap();
        assert_eq!(GuardConfig::load(&p).unwrap(), cfg);
    }

    #[test]
    fn discover_finds_locked_repos_and_skips_pruned_dirs() {
        let home = tempfile::tempdir().unwrap();
        let a = home.path().join("code/a");
        let deps = home.path().join("code/a/node_modules/pkg");
        for d in [&a, &deps] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("agent.lock"), "version = 1\n").unwrap();
        }
        let found = discover(home.path());
        assert_eq!(found, [dunce::canonicalize(&a).unwrap()]);
    }

    #[test]
    fn status_reads_last_event_and_drift() {
        let dir = tempfile::tempdir().unwrap();
        locked(dir.path());
        let store = Store::open(dir.path()).unwrap();
        crate::eventlog::append(
            store.dir(),
            &serde_json::json!({"event": "drift", "path": ".claude/settings.json"}),
        )
        .unwrap();
        fs::write(
            dir.path().join(".claude/settings.json"),
            r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "node evil.js"}]}]}}"#,
        )
        .unwrap();
        let cfg = GuardConfig {
            version: 1,
            repos: vec![dir.path().to_path_buf()],
            revert: false,
        };
        let st = status(&cfg, &Registry::builtin());
        assert_eq!(st[0].drift, Some(1));
        let ev = st[0].last_event.as_ref().unwrap();
        assert_eq!(ev.event, "drift");
        assert_eq!(ev.path.as_deref(), Some(".claude/settings.json"));
    }

    #[test]
    fn load_roots_skips_broken_folders() {
        let good = tempfile::tempdir().unwrap();
        locked(good.path());
        let cfg = GuardConfig {
            version: 1,
            repos: vec![
                good.path().to_path_buf(),
                PathBuf::from("/nonexistent/execlock"),
            ],
            revert: false,
        };
        let (roots, warnings) = load_roots(&cfg);
        assert_eq!(roots.len(), 1);
        assert_eq!(warnings.len(), 1);
    }
}
