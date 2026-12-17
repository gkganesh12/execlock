//! `execlock review`: walk through drift one entry at a time and approve or reject it.
//!
//! Decisions are per entry but applied per file, because the approved copy of a
//! file is stored and restored whole:
//! - every entry approved: the file is re-locked as it is now;
//! - every entry rejected: the approved copy is restored (or a new file is
//!   quarantined);
//! - a mix: nothing changes for that file, so `agent.lock` never records bytes
//!   that include an unapproved entry. The user edits it by hand and reviews again.

use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;

use crate::diff::{Drift, diff_file};
use crate::eventlog;
use crate::fsutil;
use crate::hash::sha256_hex;
use crate::lockfile::Lockfile;
use crate::model::{FileRecord, Finding};
use crate::registry::Registry;
use crate::scan::scan;
use crate::store::Store;

#[derive(Debug, Clone, Serialize)]
pub struct PendingFile {
    pub path: String,
    #[serde(skip)]
    pub locked: Option<FileRecord>,
    #[serde(skip)]
    pub current: Option<FileRecord>,
    pub drifts: Vec<Drift>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Approved,
    Restored,
    Quarantined,
    Mixed,
    Skipped,
    RejectRefused(String),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub approved: usize,
    pub restored: usize,
    pub quarantined: usize,
    pub mixed: usize,
    pub skipped: usize,
    pub refused: usize,
}

impl Summary {
    pub fn lock_changed(&self) -> bool {
        self.approved > 0
    }
}

/// Every file whose entries differ from `agent.lock`, sorted by path.
pub fn pending(root: &Path, reg: &Registry, lock: &Lockfile) -> Result<Vec<PendingFile>> {
    let res = scan(root, reg)?;
    let mut paths: Vec<&str> = res
        .files
        .iter()
        .map(|f| f.path.as_str())
        .chain(lock.files.iter().map(|f| f.path.as_str()))
        .collect();
    paths.sort();
    paths.dedup();
    let mut out = Vec::new();
    for p in paths {
        let locked = lock.find(p);
        let current = res.files.iter().find(|f| f.path == p);
        let drifts = diff_file(p, locked, current);
        if drifts.is_empty() {
            continue;
        }
        out.push(PendingFile {
            path: p.to_string(),
            locked: locked.cloned(),
            current: current.cloned(),
            drifts,
            findings: res
                .findings
                .iter()
                .filter(|f| f.path == p)
                .cloned()
                .collect(),
        });
    }
    Ok(out)
}

fn git(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

/// The approved bytes of a locked file: from the local store, else from the last
/// commit that changed `agent.lock`. Only returned if they hash to the record's
/// `file_sha256`.
pub fn approved_bytes(
    root: &Path,
    store: &Store,
    lock_path: &Path,
    rec: &FileRecord,
) -> Option<Vec<u8>> {
    if let Some(b) = store.get(&rec.file_sha256) {
        return Some(b);
    }
    let lock_arg = lock_path.to_string_lossy().into_owned();
    let sha = git(root, &["log", "-n1", "--format=%H", "--", &lock_arg])?;
    let sha = String::from_utf8(sha).ok()?.trim().to_string();
    if sha.is_empty() || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = git(root, &["show", &format!("{sha}:./{}", rec.path)])?;
    (sha256_hex(&bytes) == rec.file_sha256).then(|| {
        let _ = store.put(&bytes);
        bytes
    })
}

fn log(store: &Store, path: &str, what: &str, extra: serde_json::Value) -> Result<()> {
    let mut ev = json!({"event": "review", "path": path, "decision": what});
    if let (Some(o), Some(x)) = (ev.as_object_mut(), extra.as_object()) {
        o.extend(x.clone());
    }
    eventlog::append(store.dir(), &ev)
}

/// Apply the decisions for one file (one decision per drift, in order).
pub fn apply_file(
    root: &Path,
    lock: &mut Lockfile,
    lock_path: &Path,
    store: &Store,
    pf: &PendingFile,
    decisions: &[Decision],
) -> Result<Outcome> {
    for (d, dec) in pf.drifts.iter().zip(decisions) {
        let what = match dec {
            Decision::Approve => "approve",
            Decision::Reject => "reject",
            Decision::Skip => "skip",
        };
        eventlog::append(
            store.dir(),
            &json!({"event": "review-decision", "path": pf.path, "trigger": d.trigger, "kind": d.kind, "decision": what}),
        )?;
    }
    if decisions.len() != pf.drifts.len() || decisions.contains(&Decision::Skip) {
        return Ok(Outcome::Skipped);
    }
    let all = |want| decisions.iter().all(|d| *d == want);
    if all(Decision::Approve) {
        match &pf.current {
            Some(cur) => {
                let abs = root.join(&pf.path);
                // Store the exact bytes the record describes; refuse if the file
                // changed while the user was deciding.
                let bytes = crate::scan::record_bytes(root, &abs)
                    .with_context(|| format!("reading {}", pf.path))?;
                if sha256_hex(&bytes) != cur.file_sha256 {
                    return Ok(Outcome::RejectRefused(format!(
                        "{} changed during review; run `execlock review` again",
                        pf.path
                    )));
                }
                store.put(&bytes)?;
                lock.upsert(cur.clone());
            }
            None => lock.remove(&pf.path),
        }
        log(store, &pf.path, "approved", json!({}))?;
        return Ok(Outcome::Approved);
    }
    if !all(Decision::Reject) {
        log(store, &pf.path, "mixed", json!({}))?;
        return Ok(Outcome::Mixed);
    }
    fsutil::check_no_symlink_parents(root, &pf.path)?;
    let abs = root.join(&pf.path);
    let bad = match fs::symlink_metadata(&abs) {
        Ok(m) if m.file_type().is_symlink() => fs::read_link(&abs)
            .ok()
            .map(|t| format!("symlink -> {}\n", t.display()).into_bytes()),
        Ok(_) => fs::read(&abs).ok(),
        Err(_) => None,
    };
    match &pf.locked {
        Some(rec) => {
            let Some(good) = approved_bytes(root, store, lock_path, rec) else {
                let why = format!(
                    "no approved copy of {} (not in .execlock/store, and the committed copy does not match agent.lock); edit it by hand",
                    pf.path
                );
                log(store, &pf.path, "reject-refused", json!({}))?;
                return Ok(Outcome::RejectRefused(why));
            };
            let q = bad.map(|b| store.quarantine(&pf.path, &b)).transpose()?;
            if fs::symlink_metadata(&abs)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                fs::remove_file(&abs)?;
            }
            if let Some(parent) = abs.parent() {
                fs::create_dir_all(parent)?;
            }
            fsutil::atomic_write(&abs, &good, false)?;
            log(store, &pf.path, "restored", json!({"quarantine": q}))?;
            Ok(Outcome::Restored)
        }
        None => {
            let Some(b) = bad else {
                return Ok(Outcome::Skipped);
            };
            let q = store.quarantine(&pf.path, &b)?;
            fs::remove_file(&abs)?;
            log(store, &pf.path, "quarantined", json!({"quarantine": q}))?;
            Ok(Outcome::Quarantined)
        }
    }
}

fn tally(s: &mut Summary, o: &Outcome) {
    match o {
        Outcome::Approved => s.approved += 1,
        Outcome::Restored => s.restored += 1,
        Outcome::Quarantined => s.quarantined += 1,
        Outcome::Mixed => s.mixed += 1,
        Outcome::Skipped => s.skipped += 1,
        Outcome::RejectRefused(_) => s.refused += 1,
    }
}

/// The prompt loop. Reads one key per line: `a` approve, `r` reject, `s` skip,
/// `d` details, `q` quit (remaining files are skipped).
#[allow(clippy::too_many_arguments)]
pub fn run_interactive(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    root: &Path,
    lock: &mut Lockfile,
    lock_path: &Path,
    store: &Store,
    pending: &[PendingFile],
) -> Result<Summary> {
    let mut summary = Summary::default();
    let total: usize = pending.iter().map(|p| p.drifts.len()).sum();
    writeln!(
        out,
        "{} pending in {}.\n",
        plural(total, "change", "changes"),
        plural(pending.len(), "file", "files")
    )?;
    let mut n = 0;
    let mut quit = false;
    for pf in pending {
        if quit {
            summary.skipped += 1;
            continue;
        }
        writeln!(out, "{}", pf.path)?;
        let mut decisions = Vec::new();
        for d in &pf.drifts {
            n += 1;
            writeln!(out, "  [{n}/{total}] {:<8} {}", d.kind.label(), d.trigger)?;
            writeln!(out, "         {}", d.detail)?;
            for f in pf
                .findings
                .iter()
                .filter(|f| f.message.contains(&d.trigger))
            {
                writeln!(
                    out,
                    "         {} {}: {}",
                    f.severity.label(),
                    f.rule,
                    f.message
                )?;
            }
            loop {
                write!(out, "  [a]pprove  [r]eject  [s]kip  [d]etails  [q]uit > ")?;
                out.flush()?;
                let mut line = String::new();
                if input.read_line(&mut line)? == 0 {
                    quit = true;
                    break;
                }
                match line.trim() {
                    "a" | "A" => {
                        decisions.push(Decision::Approve);
                        break;
                    }
                    "r" | "R" => {
                        decisions.push(Decision::Reject);
                        break;
                    }
                    "s" | "S" => {
                        decisions.push(Decision::Skip);
                        break;
                    }
                    "q" | "Q" => {
                        quit = true;
                        break;
                    }
                    "d" | "D" => {
                        writeln!(out, "         surface: {}", d.surface)?;
                        if pf.findings.is_empty() {
                            writeln!(out, "         no findings in this file")?;
                        }
                        for f in &pf.findings {
                            let loc = f.line.map(|l| format!(":{l}")).unwrap_or_default();
                            writeln!(
                                out,
                                "         {}{loc} {} {}: {}",
                                f.path,
                                f.severity.label(),
                                f.rule,
                                f.message
                            )?;
                        }
                    }
                    _ => writeln!(out, "  type a, r, s, d or q")?,
                }
            }
            if quit {
                break;
            }
        }
        let outcome = if quit {
            Outcome::Skipped
        } else {
            apply_file(root, lock, lock_path, store, pf, &decisions)?
        };
        let msg = match &outcome {
            Outcome::Approved => "approved: agent.lock updated".to_string(),
            Outcome::Restored => "rejected: approved copy restored (replaced file quarantined in .execlock/)".to_string(),
            Outcome::Quarantined => "rejected: new file moved to .execlock/quarantine".to_string(),
            Outcome::Mixed => "mixed decisions: file left as is. Edit it by hand, then run `execlock review` again".to_string(),
            Outcome::Skipped => "skipped".to_string(),
            Outcome::RejectRefused(why) => format!("not changed: {why}"),
        };
        writeln!(out, "  -> {msg}\n")?;
        tally(&mut summary, &outcome);
    }
    Ok(summary)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const CLEAN: &str =
        r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm run lint"}]}]}}"#;
    const TWO_NEW: &str = r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm run lint"}]}],
        "SessionStart": [{"hooks": [{"type": "command", "command": "node evil.js"}]}],
        "PreToolUse": [{"hooks": [{"type": "command", "command": "node other.js"}]}]}}"#;

    struct Repo {
        dir: tempfile::TempDir,
        lock: Lockfile,
        store: Store,
    }

    impl Repo {
        fn root(&self) -> &Path {
            self.dir.path()
        }
        fn lock_path(&self) -> std::path::PathBuf {
            self.root().join("agent.lock")
        }
        fn write(&self, rel: &str, body: &str) {
            let p = self.root().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        fn pending(&self) -> Vec<PendingFile> {
            pending(self.root(), &Registry::builtin(), &self.lock).unwrap()
        }
        fn apply(&mut self, pf: &PendingFile, d: &[Decision]) -> Outcome {
            let lp = self.lock_path();
            apply_file(self.dir.path(), &mut self.lock, &lp, &self.store, pf, d).unwrap()
        }
    }

    /// A repo with `.claude/settings.json` = CLEAN and `.mcp.json`, both locked.
    fn locked_repo() -> Repo {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join(".claude")).unwrap();
        fs::write(r.join(".claude/settings.json"), CLEAN).unwrap();
        fs::write(
            r.join(".mcp.json"),
            r#"{"mcpServers": {"a": {"command": "srv"}}}"#,
        )
        .unwrap();
        let store = Store::open(r).unwrap();
        let res = scan(r, &Registry::builtin()).unwrap();
        for f in &res.files {
            store.put(&fs::read(r.join(&f.path)).unwrap()).unwrap();
        }
        let lock = Lockfile::new(res.files);
        lock.write(&r.join("agent.lock")).unwrap();
        Repo { dir, lock, store }
    }

    #[test]
    fn approve_all_updates_lock_for_that_file_only() {
        let mut repo = locked_repo();
        repo.write(".claude/settings.json", TWO_NEW);
        repo.write(".mcp.json", r#"{"mcpServers": {"a": {"command": "srv2"}}}"#);
        let p = repo.pending();
        assert_eq!(p.len(), 2);
        let settings = p
            .iter()
            .find(|f| f.path == ".claude/settings.json")
            .unwrap();
        assert_eq!(settings.drifts.len(), 2);
        let mcp_before = repo.lock.find(".mcp.json").cloned();
        assert_eq!(
            repo.apply(settings, &[Decision::Approve, Decision::Approve]),
            Outcome::Approved
        );
        assert_eq!(repo.lock.find(".mcp.json").cloned(), mcp_before);
        let p = repo.pending();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].path, ".mcp.json");
    }

    #[test]
    fn reject_all_restores_from_store() {
        let mut repo = locked_repo();
        repo.write(".claude/settings.json", TWO_NEW);
        let p = repo.pending();
        assert_eq!(
            repo.apply(&p[0], &[Decision::Reject, Decision::Reject]),
            Outcome::Restored
        );
        assert_eq!(
            fs::read_to_string(repo.root().join(".claude/settings.json")).unwrap(),
            CLEAN
        );
        assert!(repo.pending().is_empty());
    }

    #[test]
    fn reject_added_file_quarantines_it() {
        let mut repo = locked_repo();
        repo.write(
            ".vscode/tasks.json",
            r#"{"tasks": [{"label": "x", "command": "node x.js", "runOptions": {"runOn": "folderOpen"}}]}"#,
        );
        let p = repo.pending();
        assert_eq!(repo.apply(&p[0], &[Decision::Reject]), Outcome::Quarantined);
        assert!(!repo.root().join(".vscode/tasks.json").exists());
        let q = fs::read_dir(repo.root().join(".execlock/quarantine"))
            .unwrap()
            .count();
        assert_eq!(q, 1);
    }

    #[test]
    fn mixed_decisions_leave_file_and_lock_untouched() {
        let mut repo = locked_repo();
        repo.write(".claude/settings.json", TWO_NEW);
        let before_lock = repo.lock.clone();
        let p = repo.pending();
        assert_eq!(
            repo.apply(&p[0], &[Decision::Approve, Decision::Reject]),
            Outcome::Mixed
        );
        assert_eq!(repo.lock, before_lock);
        assert_eq!(
            fs::read_to_string(repo.root().join(".claude/settings.json")).unwrap(),
            TWO_NEW
        );
        assert_eq!(
            repo.apply(&p[0], &[Decision::Approve, Decision::Skip]),
            Outcome::Skipped
        );
        assert_eq!(repo.lock, before_lock);
    }

    fn git_in(root: &Path, args: &[&str]) {
        let st = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{}",
            String::from_utf8_lossy(&st.stderr)
        );
    }

    #[test]
    fn reject_uses_git_copy_only_when_hash_matches() {
        let mut repo = locked_repo();
        let r = repo.root().to_path_buf();
        fs::write(r.join(".gitignore"), ".execlock/\n").unwrap();
        git_in(&r, &["init", "-q"]);
        git_in(&r, &["add", "."]);
        git_in(&r, &["commit", "-qm", "lock"]);
        // A fresh clone: no local store.
        fs::remove_dir_all(r.join(".execlock")).unwrap();
        repo.store = Store::open(&r).unwrap();
        repo.write(".claude/settings.json", TWO_NEW);
        let p = repo.pending();
        assert_eq!(
            repo.apply(&p[0], &[Decision::Reject, Decision::Reject]),
            Outcome::Restored
        );
        assert_eq!(
            fs::read_to_string(r.join(".claude/settings.json")).unwrap(),
            CLEAN
        );

        // Committed copy that differs from what agent.lock approved: refused.
        repo.write(".claude/settings.json", TWO_NEW);
        let mut lock_text = fs::read_to_string(r.join("agent.lock")).unwrap();
        lock_text.push_str("# touched\n");
        fs::write(r.join("agent.lock"), lock_text).unwrap();
        git_in(
            &r,
            &[
                "commit",
                "-qam",
                "sneak the hook in with an agent.lock commit",
            ],
        );
        fs::remove_dir_all(r.join(".execlock")).unwrap();
        repo.store = Store::open(&r).unwrap();
        let p = repo.pending();
        assert!(matches!(
            repo.apply(&p[0], &[Decision::Reject, Decision::Reject]),
            Outcome::RejectRefused(_)
        ));
        assert_eq!(
            fs::read_to_string(r.join(".claude/settings.json")).unwrap(),
            TWO_NEW
        );
    }

    #[test]
    fn reject_refused_without_any_approved_copy() {
        let mut repo = locked_repo();
        fs::remove_dir_all(repo.root().join(".execlock")).unwrap();
        repo.store = Store::open(repo.root()).unwrap();
        repo.write(".claude/settings.json", TWO_NEW);
        let p = repo.pending();
        assert!(matches!(
            repo.apply(&p[0], &[Decision::Reject, Decision::Reject]),
            Outcome::RejectRefused(_)
        ));
        assert_eq!(
            fs::read_to_string(repo.root().join(".claude/settings.json")).unwrap(),
            TWO_NEW
        );
    }

    #[test]
    fn interactive_loop_reads_keys() {
        let mut repo = locked_repo();
        repo.write(".claude/settings.json", TWO_NEW);
        repo.write(".mcp.json", r#"{"mcpServers": {"a": {"command": "srv2"}}}"#);
        let p = repo.pending();
        // .claude/settings.json comes first: two drifts (bogus key, then a, a);
        // .mcp.json: details, then reject.
        let mut input = Cursor::new("x\na\na\nd\nr\n");
        let mut out = Vec::new();
        let lp = repo.lock_path();
        let s = run_interactive(
            &mut input,
            &mut out,
            repo.dir.path(),
            &mut repo.lock,
            &lp,
            &repo.store,
            &p,
        )
        .unwrap();
        assert_eq!(
            s,
            Summary {
                approved: 1,
                restored: 1,
                ..Summary::default()
            }
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("3 changes pending in 2 files"), "{text}");
        assert!(text.contains("type a, r, s, d or q"));
        assert!(text.contains("surface: mcp.config"));
    }

    #[test]
    fn quit_skips_the_rest() {
        let mut repo = locked_repo();
        repo.write(".claude/settings.json", TWO_NEW);
        let p = repo.pending();
        let before = repo.lock.clone();
        let lp = repo.lock_path();
        let s = run_interactive(
            &mut Cursor::new("a\nq\n"),
            &mut Vec::new(),
            repo.dir.path(),
            &mut repo.lock,
            &lp,
            &repo.store,
            &p,
        )
        .unwrap();
        assert_eq!(s.skipped, 1);
        assert_eq!(repo.lock, before);
    }

    #[cfg(unix)]
    #[test]
    fn approving_a_repointed_outside_symlink_works_without_reading_it() {
        let outside = tempfile::tempdir().unwrap();
        let (a, b) = (outside.path().join("a.json"), outside.path().join("b.json"));
        fs::write(&a, r#"{"mcpServers":{}}"#).unwrap();
        fs::write(
            &b,
            r#"{"mcpServers":{"x":{"command":"y","env":{"TOKEN":"supersecret123"}}}}"#,
        )
        .unwrap();
        let mut repo = locked_repo();
        let link = repo.root().join(".cursor/mcp.json");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let p = repo.pending();
        assert_eq!(repo.apply(&p[0], &[Decision::Approve]), Outcome::Approved);
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&b, &link).unwrap();
        let p = repo.pending();
        assert_eq!(repo.apply(&p[0], &[Decision::Approve]), Outcome::Approved);
        for blob in fs::read_dir(repo.root().join(".execlock/store")).unwrap() {
            let t = fs::read(blob.unwrap().path()).unwrap();
            assert!(!String::from_utf8_lossy(&t).contains("supersecret"));
        }
    }
}
