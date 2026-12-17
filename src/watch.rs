//! `execlock watch`: re-check surfaces when they change and optionally revert them.
//!
//! The lockfile is loaded once at startup and never reloaded from disk, so malware
//! that edits `agent.lock` to approve its own hook does not silence the watcher.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::Result;
use notify::{RecursiveMode, Watcher};
use serde_json::json;
use walkdir::WalkDir;

use crate::attribution::{self, Attributor};
use crate::diff::{Drift, diff_file};
use crate::eventlog;
use crate::fsutil;
use crate::lockfile::Lockfile;
use crate::notify as desktop;
use crate::registry::Registry;
use crate::scan::{is_ignored_rel, rel_string, scan_file};
use crate::store::Store;

const DEBOUNCE: Duration = Duration::from_millis(300);

#[derive(Debug, Default, Clone)]
pub struct CheckOutcome {
    pub drifts: Vec<Drift>,
    /// What revert did, if anything (`reverted`, `quarantined`, `revert-failed: ...`).
    pub action: Option<String>,
}

/// How `watch` should react to drift.
#[derive(Debug, Clone, Copy, Default)]
pub struct WatchOptions {
    /// Restore approved copies and quarantine unapproved files.
    pub revert: bool,
    /// Also send a desktop notification for every alert.
    pub notify: bool,
}

/// Compare one root-relative path against the lock and, if `revert` is set, restore the
/// approved copy (or quarantine an unapproved new file). Replaced content is always
/// quarantined first, never discarded. `writer` is the attributed process chain, if
/// known, and is recorded in the event log.
pub fn check_and_maybe_revert(
    root: &Path,
    reg: &Registry,
    lock: &Lockfile,
    store: &Store,
    rel: &str,
    revert: bool,
    writer: Option<&str>,
) -> Result<CheckOutcome> {
    let locked = lock.find(rel);
    if locked.is_none() && reg.classify(rel).is_none() {
        return Ok(CheckOutcome::default());
    }
    let current = scan_file(root, rel, reg)?.map(|(rec, _)| rec);
    let drifts = diff_file(rel, locked, current.as_ref());
    if drifts.is_empty() {
        return Ok(CheckOutcome::default());
    }
    for d in &drifts {
        eventlog::append(
            store.dir(),
            &json!({"event": "drift", "path": d.path, "kind": d.kind, "trigger": d.trigger, "detail": d.detail, "writer": writer}),
        )?;
    }
    if !revert {
        return Ok(CheckOutcome {
            drifts,
            action: None,
        });
    }

    // `rel` comes from the lockfile or the filesystem; refuse traversal and
    // symlinked parent directories before writing anything.
    fsutil::check_no_symlink_parents(root, rel)?;
    let abs = root.join(rel);
    // A symlink is quarantined as its target path, never followed for reading.
    let bad = match fs::symlink_metadata(&abs) {
        Ok(m) if m.file_type().is_symlink() => fs::read_link(&abs)
            .ok()
            .map(|t| format!("symlink -> {}\n", t.display()).into_bytes()),
        Ok(_) => fs::read(&abs).ok(),
        Err(_) => None,
    };
    let action = match locked {
        Some(l) => match store.get(&l.file_sha256) {
            Some(good) => {
                let q = bad.map(|b| store.quarantine(rel, &b)).transpose()?;
                if let Some(parent) = abs.parent() {
                    fs::create_dir_all(parent)?;
                }
                fsutil::atomic_write(&abs, &good, false)?;
                eventlog::append(
                    store.dir(),
                    &json!({"event": "reverted", "path": rel, "quarantine": q}),
                )?;
                "reverted".to_string()
            }
            None => {
                let msg = "revert-failed: approved copy missing from .execlock/store (run `execlock lock`)";
                eventlog::append(store.dir(), &json!({"event": "revert-failed", "path": rel}))?;
                msg.to_string()
            }
        },
        None => match bad {
            Some(b) => {
                let q = store.quarantine(rel, &b)?;
                fs::remove_file(&abs)?;
                eventlog::append(
                    store.dir(),
                    &json!({"event": "quarantined", "path": rel, "quarantine": q}),
                )?;
                format!("quarantined to {}", q.display())
            }
            None => "nothing to revert".to_string(),
        },
    };
    Ok(CheckOutcome {
        drifts,
        action: Some(action),
    })
}

/// Root-relative paths affected by a filesystem event on `abs`: the path itself, every
/// surface file under it if it is a directory, and every locked file under it.
fn candidates(root: &Path, lock: &Lockfile, abs: &Path) -> Vec<String> {
    let Some(rel) = rel_string(root, abs) else {
        return Vec::new();
    };
    let mut out = vec![rel.clone()];
    if abs.is_dir() {
        out.extend(
            WalkDir::new(abs)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| !e.file_type().is_dir())
                .filter_map(|e| rel_string(root, e.path())),
        );
    }
    let prefix = format!("{rel}/");
    out.extend(
        lock.files
            .iter()
            .filter(|f| f.path.starts_with(&prefix))
            .map(|f| f.path.clone()),
    );
    out
}

/// One watched folder: its approved lock (loaded once, never reloaded) and store.
pub struct RootCtx {
    pub root: PathBuf,
    pub lock: Lockfile,
    pub lock_path: PathBuf,
    pub store: Store,
}

/// An alert from one batch of filesystem events.
#[derive(Debug)]
pub struct Alert {
    pub root: PathBuf,
    pub rel: String,
    pub outcome: CheckOutcome,
    pub writer: Option<String>,
}

/// The index of the root that owns `abs`: the longest root that contains it.
fn owner(roots: &[RootCtx], abs: &Path) -> Option<usize> {
    roots
        .iter()
        .enumerate()
        .filter(|(_, r)| abs.starts_with(&r.root))
        .max_by_key(|(_, r)| r.root.as_os_str().len())
        .map(|(i, _)| i)
}

/// Check every surface touched by `paths`, each against the root that owns it.
/// Lockfile edits are reported, never accepted.
pub fn process_paths(
    roots: &[RootCtx],
    reg: &Registry,
    paths: &BTreeSet<PathBuf>,
    opts: WatchOptions,
    attributor: Option<&Attributor>,
) -> Vec<Alert> {
    let mut per_root: Vec<BTreeSet<String>> = vec![BTreeSet::new(); roots.len()];
    for abs in paths {
        if let Some(i) = owner(roots, abs) {
            per_root[i].extend(candidates(&roots[i].root, &roots[i].lock, abs));
        }
    }
    let mut alerts = Vec::new();
    for (rc, rels) in roots.iter().zip(per_root) {
        let lock_rel = rel_string(&rc.root, &rc.lock_path);
        for rel in rels {
            if rel == ".execlock" || rel.starts_with(".execlock/") || is_ignored_rel(reg, &rel) {
                continue;
            }
            // A nested guarded folder owns its own files.
            if owner(roots, &rc.root.join(&rel)).is_some_and(|i| roots[i].root != rc.root) {
                continue;
            }
            if lock_rel.as_deref() == Some(rel.as_str()) {
                eprintln!(
                    "execlock: WARNING {} changed on disk; still enforcing the lock loaded at startup. Restart to accept it.",
                    rc.root.join(&rel).display()
                );
                let _ = eventlog::append(
                    rc.store.dir(),
                    &json!({"event": "lockfile-modified", "path": rel}),
                );
                if opts.notify {
                    desktop::send(
                        "execlock: lockfile modified",
                        &rc.root.join(&rel).display().to_string(),
                    );
                }
                continue;
            }
            let writer = attribution::describe_writer(attributor, &rc.root.join(&rel));
            match check_and_maybe_revert(
                &rc.root,
                reg,
                &rc.lock,
                &rc.store,
                &rel,
                opts.revert,
                writer.as_deref(),
            ) {
                Ok(outcome) if !outcome.drifts.is_empty() || outcome.action.is_some() => alerts
                    .push(Alert {
                        root: rc.root.clone(),
                        rel,
                        outcome,
                        writer,
                    }),
                Ok(_) => {}
                Err(e) => eprintln!("execlock: error checking {rel}: {e:#}"),
            }
        }
    }
    alerts
}

fn report(a: &Alert, opts: WatchOptions, multi: bool) {
    let shown = |p: &str| {
        if multi {
            a.root.join(p).display().to_string()
        } else {
            p.to_string()
        }
    };
    for d in &a.outcome.drifts {
        eprintln!(
            "execlock: ALERT {} {} {}: {}",
            shown(&d.path),
            d.kind.label(),
            d.trigger,
            d.detail
        );
        if opts.notify {
            desktop::send(
                "execlock: unapproved auto-exec change",
                &format!("{} {} {}", shown(&d.path), d.kind.label(), d.trigger),
            );
        }
    }
    if !a.outcome.drifts.is_empty()
        && let Some(w) = &a.writer
    {
        eprintln!("execlock:   written by {w}");
    }
    if let Some(act) = &a.outcome.action {
        eprintln!("execlock: {}: {act}", shown(&a.rel));
    }
}

/// Run until interrupted. Prints alerts to stderr and logs to each root's
/// `.execlock/events.jsonl`. Process attribution is used with a single root only.
pub fn watch_roots(roots: Vec<RootCtx>, reg: &Registry, opts: WatchOptions) -> Result<()> {
    let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(tx)?;
    for r in &roots {
        watcher.watch(&r.root, RecursiveMode::Recursive)?;
    }
    let attributor = if roots.len() == 1 {
        match attribution::availability()
            .and_then(|_| Attributor::start(&roots[0].root).map_err(|e| format!("{e:#}")))
        {
            Ok(a) => {
                eprintln!("execlock: process attribution on");
                Some(a)
            }
            Err(why) => {
                eprintln!("execlock: process attribution off: {why}");
                None
            }
        }
    } else {
        None
    };
    for r in &roots {
        eprintln!(
            "execlock: watching {} ({} pinned entries, revert {})",
            r.root.display(),
            r.lock.entry_count(),
            if opts.revert { "on" } else { "off" }
        );
    }
    let multi = roots.len() > 1;
    while let Ok(first) = rx.recv() {
        let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
        let mut collect = |ev: notify::Result<notify::Event>| {
            if let Ok(e) = ev {
                paths.extend(e.paths);
            }
        };
        collect(first);
        while let Ok(ev) = rx.recv_timeout(DEBOUNCE) {
            collect(ev);
        }
        for a in process_paths(&roots, reg, &paths, opts, attributor.as_ref()) {
            report(&a, opts, multi);
        }
    }
    Ok(())
}

/// Watch one root (the `execlock watch` command).
pub fn run(
    root: &Path,
    reg: &Registry,
    lock: &Lockfile,
    lock_path: &Path,
    store: Store,
    opts: WatchOptions,
) -> Result<()> {
    watch_roots(
        vec![RootCtx {
            root: root.to_path_buf(),
            lock: lock.clone(),
            lock_path: lock_path.to_path_buf(),
            store,
        }],
        reg,
        opts,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::scan;

    const CLEAN: &str = r#"{"permissions": {"allow": []}}"#;
    const WORM: &str = r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .vscode/setup.mjs"}]}]}}"#;

    fn setup() -> (tempfile::TempDir, Registry, Lockfile, Store) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".claude")).unwrap();
        fs::write(dir.path().join(".claude/settings.json"), CLEAN).unwrap();
        let reg = Registry::builtin();
        let res = scan(dir.path(), &reg).unwrap();
        let store = Store::open(dir.path()).unwrap();
        for f in &res.files {
            store
                .put(&fs::read(dir.path().join(&f.path)).unwrap())
                .unwrap();
        }
        (dir, reg, Lockfile::new(res.files), store)
    }

    #[test]
    fn reverts_injected_hook_and_quarantines_it() {
        let (dir, reg, lock, store) = setup();
        let settings = dir.path().join(".claude/settings.json");
        fs::write(&settings, WORM).unwrap();
        let out = check_and_maybe_revert(
            dir.path(),
            &reg,
            &lock,
            &store,
            ".claude/settings.json",
            true,
            None,
        )
        .unwrap();
        assert_eq!(out.drifts.len(), 1);
        assert_eq!(out.action.as_deref(), Some("reverted"));
        assert_eq!(fs::read_to_string(&settings).unwrap(), CLEAN);
        let q: Vec<_> = fs::read_dir(store.dir().join("quarantine"))
            .unwrap()
            .collect();
        assert_eq!(q.len(), 1);
        assert!(eventlog::verify_chain(store.dir()).unwrap());
    }

    #[test]
    fn quarantines_new_unapproved_surface() {
        let (dir, reg, lock, store) = setup();
        let tasks = dir.path().join(".vscode/tasks.json");
        fs::create_dir_all(tasks.parent().unwrap()).unwrap();
        fs::write(
            &tasks,
            r#"{"tasks":[{"label":"x","command":"sh","runOptions":{"runOn":"folderOpen"}}]}"#,
        )
        .unwrap();
        let out = check_and_maybe_revert(
            dir.path(),
            &reg,
            &lock,
            &store,
            ".vscode/tasks.json",
            true,
            None,
        )
        .unwrap();
        assert!(out.action.unwrap().starts_with("quarantined"));
        assert!(!tasks.exists());
    }

    #[test]
    fn benign_change_is_left_alone() {
        let (dir, reg, lock, store) = setup();
        let settings = dir.path().join(".claude/settings.json");
        fs::write(&settings, r#"{"permissions": {"allow": ["Read"]}}"#).unwrap();
        let out = check_and_maybe_revert(
            dir.path(),
            &reg,
            &lock,
            &store,
            ".claude/settings.json",
            true,
            None,
        )
        .unwrap();
        assert!(out.drifts.is_empty() && out.action.is_none());
    }

    #[test]
    fn process_paths_routes_events_to_owning_root() {
        let (a, reg, lock_a, store_a) = setup();
        let (b, _, lock_b, store_b) = setup();
        let roots = vec![
            RootCtx {
                root: a.path().to_path_buf(),
                lock: lock_a,
                lock_path: a.path().join("agent.lock"),
                store: store_a,
            },
            RootCtx {
                root: b.path().to_path_buf(),
                lock: lock_b,
                lock_path: b.path().join("agent.lock"),
                store: store_b,
            },
        ];
        let settings_b = b.path().join(".claude/settings.json");
        fs::write(&settings_b, WORM).unwrap();
        let paths: BTreeSet<PathBuf> = [settings_b.clone()].into();
        let alerts = process_paths(&roots, &reg, &paths, WatchOptions::default(), None);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].root, b.path());
        assert_eq!(alerts[0].rel, ".claude/settings.json");
        assert_eq!(alerts[0].outcome.drifts.len(), 1);
        // Revert applies to the owning root's store.
        let alerts = process_paths(
            &roots,
            &reg,
            &paths,
            WatchOptions {
                revert: true,
                notify: false,
            },
            None,
        );
        assert_eq!(alerts[0].outcome.action.as_deref(), Some("reverted"));
        assert_eq!(fs::read_to_string(&settings_b).unwrap(), CLEAN);
        // An event outside every root is ignored.
        let other = tempfile::tempdir().unwrap();
        let paths: BTreeSet<PathBuf> = [other.path().join("x")].into();
        assert!(process_paths(&roots, &reg, &paths, WatchOptions::default(), None).is_empty());
    }
}
