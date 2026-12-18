//! Apply one fix: snapshot, minimal edit, re-parse and re-scan, keep or restore.

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde_json::json;

use crate::fix::catalogue::{Action, Fix, Target};
use crate::fix::jsonspan::{self, Seg};
use crate::fix::resolve::{Registries, resolve};
use crate::hash::redact;
use crate::model::{Finding, Severity};
use crate::registry::Registry;
use crate::store::Store;

#[derive(Debug, Clone)]
pub struct ApplyOpts {
    pub dry_run: bool,
    /// `Some` with `--online`: registries to resolve versions and digests from.
    pub online: Option<Registries>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `change` is the edited token, `` `old` -> `new` ``; `before_sha256` names
    /// the original bytes, kept in `.execlock/`.
    Applied {
        diff: String,
        change: String,
        before_sha256: String,
    },
    WouldApply {
        diff: String,
        change: String,
    },
    Refused(String),
    /// The edit failed its check and the original bytes are back.
    RolledBack(String),
    /// The edit failed its check and writing the original back failed too.
    RestoreFailed(String),
}

pub fn apply(root: &Path, reg: &Registry, fix: &Fix, opts: &ApplyOpts) -> Outcome {
    // Reasons can quote what is in the file: never print or log it unredacted.
    let out = match apply_inner(root, reg, fix, opts) {
        Outcome::Refused(r) => Outcome::Refused(redact(&r)),
        Outcome::RolledBack(r) => Outcome::RolledBack(redact(&r)),
        Outcome::RestoreFailed(r) => Outcome::RestoreFailed(redact(&r)),
        other => other,
    };
    let event = match &out {
        Outcome::Applied { before_sha256, .. } => {
            Some(("fix.apply", None, Some(before_sha256.clone())))
        }
        Outcome::RolledBack(r) => Some(("fix.rollback", Some(r.clone()), None)),
        Outcome::RestoreFailed(r) => Some(("fix.restore-failed", Some(r.clone()), None)),
        Outcome::Refused(r) => Some(("fix.refused", Some(r.clone()), None)),
        Outcome::WouldApply { .. } => None,
    };
    if let Some((name, reason, before)) = event
        && let Ok(store) = Store::open(root)
    {
        let mut ev = json!({"event": name, "path": fix.path, "rule": fix.rule, "id": fix.id});
        if let Some(r) = reason {
            ev["reason"] = r.into();
        }
        if let Some(b) = before {
            ev["before_sha256"] = b.into();
        }
        let _ = crate::eventlog::append(store.dir(), &ev);
    }
    out
}

fn apply_inner(root: &Path, reg: &Registry, fix: &Fix, opts: &ApplyOpts) -> Outcome {
    match &fix.action {
        Action::None => {
            return Outcome::Refused(format!(
                "this one is manual: {}",
                fix.manual_steps.as_deref().unwrap_or("fix it by hand")
            ));
        }
        Action::CreateLock => {
            return Outcome::Refused("run `execlock lock` to create agent.lock".into());
        }
        _ => {}
    }
    if let Err(e) = crate::fsutil::check_no_symlink_parents(root, &fix.path) {
        return Outcome::Refused(format!("{e:#}"));
    }
    let abs = root.join(&fix.path);
    let meta = match fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) => return Outcome::Refused(format!("cannot read {}: {e}", fix.path)),
    };
    if meta.file_type().is_symlink() {
        return Outcome::Refused(format!(
            "{} is a symlink; execlock does not write through links",
            fix.path
        ));
    }
    if crate::protect::is_protected(&abs).unwrap_or(false) {
        return Outcome::Refused(format!(
            "{} is protected; run `execlock unprotect` first",
            fix.path
        ));
    }
    let Ok(before) = fs::read_to_string(&abs) else {
        return Outcome::Refused(format!("{} is not UTF-8 text", fix.path));
    };
    let old_findings = match crate::scan::scan_file(root, &fix.path, reg) {
        Ok(Some((_, f))) => f,
        _ => {
            return Outcome::Refused(format!(
                "{} is not a surface execlock can re-check",
                fix.path
            ));
        }
    };
    let after = match edit(root, &before, fix, opts) {
        Ok(t) => t,
        Err(reason) => return Outcome::Refused(reason),
    };
    if after == before {
        return Outcome::Refused("the edit would change nothing".into());
    }
    let (diff, change) = minimal_diff(&fix.path, &before, &after);
    if opts.dry_run {
        return Outcome::WouldApply { diff, change };
    }
    // Keep the original first, so the edit can be undone whatever happens next.
    let before_sha256 = match Store::open(root).and_then(|s| s.put(before.as_bytes())) {
        Ok(sha) => sha,
        Err(e) => return Outcome::Refused(format!("could not save the original: {e:#}")),
    };
    // The new file gets the old file's permissions before it replaces it.
    let write = |text: &str| -> Result<(), String> {
        crate::fsutil::atomic_write_keep_perms(&abs, text.as_bytes(), &meta.permissions())
            .map_err(|e| format!("{e:#}"))
    };
    if let Err(e) = write(&after) {
        return Outcome::Refused(format!("could not write {}: {e}", fix.path));
    }
    match verify(root, reg, fix, &old_findings) {
        Ok(()) => Outcome::Applied {
            diff,
            change,
            before_sha256,
        },
        Err(reason) => match write(&before) {
            Ok(()) => Outcome::RolledBack(reason),
            Err(e) => Outcome::RestoreFailed(format!(
                "{reason}; writing the original back failed ({e}); it is in .execlock/store as {before_sha256}"
            )),
        },
    }
}

fn edit(root: &Path, text: &str, fix: &Fix, opts: &ApplyOpts) -> Result<String, String> {
    match &fix.action {
        Action::ReplaceToken { needle, with } => {
            let with = match with {
                Some(w) => w.clone(),
                None => {
                    let r = fix.pin.as_ref().ok_or("no package to pin")?;
                    resolve(r, root, opts.online.as_ref(), opts.timeout)?.0
                }
            };
            replace_token(text, needle, &with).map_err(|n| {
                format!(
                    "`{needle}` appears {n} times in {}; pin it by hand",
                    fix.path
                )
            })
        }
        Action::JsonReplace { path, json } => jsonspan::replace_value(text, path, json)
            .ok_or_else(|| format!("could not find {} in {}", show(path), fix.path)),
        Action::JsonRemoveValue { parent, value } => {
            let leaves = jsonspan::leaves(text).map_err(|e| e.to_string())?;
            let hits: Vec<_> = leaves
                .iter()
                .filter(|l| {
                    l.path.len() == parent.len() + 1
                        && l.path.starts_with(parent)
                        && l.value == value.as_str()
                })
                .collect();
            if hits.len() != 1 {
                return Err(format!(
                    "`{value}` appears {} times in {}",
                    hits.len(),
                    show(parent)
                ));
            }
            jsonspan::remove_element(text, &hits[0].path)
                .ok_or_else(|| "could not remove it".into())
        }
        Action::JsonRemoveCommand { root: key, command } => {
            let leaves = jsonspan::leaves(text).map_err(|e| e.to_string())?;
            let hits: Vec<_> = leaves
                .iter()
                .filter(|l| {
                    l.path.first() == Some(&Seg::Key(key.clone()))
                        && l.path.last() == Some(&Seg::Key("command".into()))
                        && l.value == command.as_str()
                })
                .collect();
            if hits.len() != 1 {
                return Err(format!(
                    "that command appears {} times under `{key}`; remove it by hand",
                    hits.len()
                ));
            }
            let p = &hits[0].path;
            // Claude Code: hooks.<Event>[i].hooks[j].command → the hook object.
            // VS Code: tasks[i].command → the task.
            let cut = if key == "tasks" {
                &p[..2]
            } else {
                &p[..p.len() - 1]
            };
            jsonspan::remove_element(text, cut).ok_or_else(|| "could not remove it".into())
        }
        Action::TomlSet { key, value } => toml_set(text, key, value),
        Action::CreateLock | Action::None => Err("nothing to edit".into()),
    }
}

fn show(path: &[Seg]) -> String {
    path.iter()
        .map(|s| match s {
            Seg::Key(k) => k.clone(),
            Seg::Index(i) => i.to_string(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Replace `needle` where it stands as a whole token (between quotes, spaces or
/// the ends of the text). Exactly one occurrence, or `Err(count)`.
fn replace_token(text: &str, needle: &str, with: &str) -> Result<String, usize> {
    let is_edge =
        |c: Option<char>| c.is_none_or(|c| matches!(c, '"' | '\'' | ' ' | '\t' | '\n' | '\r'));
    let hits: Vec<usize> = text
        .match_indices(needle)
        .map(|(i, _)| i)
        .filter(|&i| {
            // `--package=name` / `--from=name`: the spec can follow an `=`.
            let before = text[..i].chars().next_back();
            (is_edge(before) || before == Some('='))
                && is_edge(text[i + needle.len()..].chars().next())
        })
        .collect();
    if hits.len() != 1 {
        return Err(hits.len());
    }
    let i = hits[0];
    Ok(format!(
        "{}{}{}",
        &text[..i],
        with,
        &text[i + needle.len()..]
    ))
}

/// Set a top-level `key = "…"` in TOML, editing only the value.
fn toml_set(text: &str, key: &str, value: &str) -> Result<String, String> {
    let mut hits = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with('[') {
            break; // top-level keys only
        }
        if let Some(rest) = t.strip_prefix(key)
            && rest.trim_start().starts_with('=')
        {
            hits.push((offset, line));
        }
        offset += line.len();
    }
    if hits.len() != 1 {
        return Err(format!(
            "`{key}` is set {} times at the top level",
            hits.len()
        ));
    }
    let (start, line) = hits[0];
    let eq = line.find('=').ok_or("no `=`")?;
    let after_eq = &line[eq + 1..];
    let v_start = eq + 1 + (after_eq.len() - after_eq.trim_start().len());
    let quote = line[v_start..]
        .chars()
        .next()
        .filter(|c| *c == '"' || *c == '\'')
        .ok_or("the value is not a string")?;
    let v_end = line[v_start + 1..]
        .find(quote)
        .ok_or("unterminated string")?
        + v_start
        + 2;
    let s = start + v_start;
    let e = start + v_end;
    Ok(format!("{}\"{}\"{}", &text[..s], value, &text[e..]))
}

/// The edit as a tiny diff: only the changed token or element, never the rest
/// of the line (which can hold a secret), with values redacted.
fn minimal_diff(path: &str, before: &str, after: &str) -> (String, String) {
    let is_boundary = |c: char| "\"' ,[]{}:=\n\r\t".contains(c);
    let shortest = before.len().min(after.len());
    let mut p = before
        .char_indices()
        .zip(after.chars())
        .find(|((_, a), b)| a != b)
        .map_or(shortest, |((i, _), _)| i);
    let mut s = 0;
    for (a, b) in before.chars().rev().zip(after.chars().rev()) {
        if a != b || s + a.len_utf8() > shortest - p {
            break;
        }
        s += a.len_utf8();
    }
    // Widen to whole tokens, so `"pkg"` -> `"pkg@1.0"` reads as such.
    while let Some(c) = before[..p].chars().next_back() {
        if is_boundary(c) {
            break;
        }
        p -= c.len_utf8();
    }
    while let Some(c) = before[before.len() - s..].chars().next() {
        if s == 0 || is_boundary(c) {
            break;
        }
        s -= c.len_utf8();
    }
    let old = redact(&before[p..before.len() - s]);
    let new = redact(&after[p..after.len() - s]);
    let line = before[..p].matches('\n').count() + 1;
    let mut diff = format!("--- a/{path}\n+++ b/{path}\n@@ line {line} @@\n");
    for l in old.lines().filter(|l| !l.trim().is_empty()) {
        diff.push_str(&format!("-{l}\n"));
    }
    for l in new.lines().filter(|l| !l.trim().is_empty()) {
        diff.push_str(&format!("+{l}\n"));
    }
    let one = |t: &str| {
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if t.chars().count() > 80 {
            format!("{}…", t.chars().take(80).collect::<String>())
        } else {
            t
        }
    };
    let change = match (old.trim().is_empty(), new.trim().is_empty()) {
        (false, false) => format!("`{}` -> `{}`", one(&old), one(&new)),
        (false, true) => format!("removed `{}`", one(&old)),
        _ => format!("added `{}`", one(&new)),
    };
    (diff, change)
}

fn verify(root: &Path, reg: &Registry, fix: &Fix, old: &[Finding]) -> Result<(), String> {
    let (rec, new) = match crate::scan::scan_file(root, &fix.path, reg) {
        Ok(Some(x)) => x,
        _ => return Err("the edited file no longer parses".into()),
    };
    if new.iter().any(|f| f.rule == "parse-error") {
        return Err("the edited file no longer parses".into());
    }
    match &fix.target {
        Target::Spec(spec) => {
            if crate::unpinned::unpinned_refs(&rec.entries)
                .iter()
                .any(|r| &r.spec == spec)
            {
                return Err(format!("`{spec}` is still unpinned after the edit"));
            }
            if crate::unpinned::check_entries(&fix.path, &rec.entries).len()
                >= old
                    .iter()
                    .filter(|f| f.rule == crate::unpinned::RULE)
                    .count()
            {
                return Err("the package is still reported as unpinned after the edit".into());
            }
        }
        Target::Finding { rule, message } => {
            if new.iter().any(|f| &f.rule == rule && &f.message == message) {
                return Err(format!("{rule} is still reported after the edit"));
            }
        }
        Target::Lock | Target::Nothing => {}
    }
    let serious = |f: &&Finding| f.severity >= Severity::Medium;
    if let Some(n) = new.iter().filter(serious).find(|n| {
        !old.iter()
            .any(|o| o.rule == n.rule && o.message == n.message)
    }) {
        return Err(format!("the edit introduced a new finding ({})", n.rule));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_must_be_whole_and_unique() {
        assert_eq!(
            replace_token("[\"a\", \"ab\"]", "a", "a@1"),
            Ok("[\"a@1\", \"ab\"]".into())
        );
        assert_eq!(replace_token("x a a", "a", "b"), Err(2));
        assert_eq!(replace_token("x @a/b", "a", "c"), Err(0));
        assert_eq!(
            replace_token("[\"-y\", \"--package=a\", \"a-server\"]", "a", "a@1"),
            Ok("[\"-y\", \"--package=a@1\", \"a-server\"]".into())
        );
    }

    #[test]
    fn toml_set_edits_only_the_value() {
        let t = "approval_policy = \"never\" # keep\n[x]\napproval_policy = \"never\"\n";
        assert_eq!(
            toml_set(t, "approval_policy", "on-request").unwrap(),
            t.replacen("\"never\"", "\"on-request\"", 1)
        );
        assert!(toml_set("[x]\napproval_policy = 'never'\n", "approval_policy", "y").is_err());
    }
}
