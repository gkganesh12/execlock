//! Compare the current scan against `agent.lock`.

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;

use crate::lockfile::Lockfile;
use crate::model::{ExecEntry, FileRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DriftKind {
    Added,
    Removed,
    Changed,
}

impl DriftKind {
    pub fn label(self) -> &'static str {
        match self {
            DriftKind::Added => "added",
            DriftKind::Removed => "removed",
            DriftKind::Changed => "changed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Drift {
    pub path: String,
    pub surface: String,
    pub kind: DriftKind,
    pub trigger: String,
    pub detail: String,
}

fn drift(path: &str, surface: &str, kind: DriftKind, e: &ExecEntry) -> Drift {
    Drift {
        path: path.to_string(),
        surface: surface.to_string(),
        kind,
        trigger: e.trigger.clone(),
        detail: e.describe(),
    }
}

/// Drift for one path. A file that is new or deleted but has no executable entries
/// is not drift: only entries matter.
pub fn diff_file(
    path: &str,
    locked: Option<&FileRecord>,
    current: Option<&FileRecord>,
) -> Vec<Drift> {
    let none: Vec<ExecEntry> = Vec::new();
    let l = locked.map_or(&none, |f| &f.entries);
    let c = current.map_or(&none, |f| &f.entries);
    let surface = current.or(locked).map(|f| f.surface.as_str()).unwrap_or("");
    let key = |e: &ExecEntry| (e.trigger.clone(), e.sha256.clone());
    let lset: BTreeSet<_> = l.iter().map(key).collect();
    let cset: BTreeSet<_> = c.iter().map(key).collect();
    let mut added: Vec<&ExecEntry> = c.iter().filter(|e| !lset.contains(&key(e))).collect();
    let mut removed: Vec<&ExecEntry> = l.iter().filter(|e| !cset.contains(&key(e))).collect();

    let mut out = Vec::new();
    let mut i = 0;
    while i < added.len() {
        if let Some(j) = removed.iter().position(|r| r.trigger == added[i].trigger) {
            let a = added.remove(i);
            removed.remove(j);
            out.push(drift(path, surface, DriftKind::Changed, a));
        } else {
            i += 1;
        }
    }
    out.extend(
        added
            .into_iter()
            .map(|e| drift(path, surface, DriftKind::Added, e)),
    );
    out.extend(
        removed
            .into_iter()
            .map(|e| drift(path, surface, DriftKind::Removed, e)),
    );
    out
}

pub fn diff(lock: &Lockfile, current: &[FileRecord]) -> Vec<Drift> {
    let cur: HashMap<&str, &FileRecord> = current.iter().map(|f| (f.path.as_str(), f)).collect();
    let locked: HashMap<&str, &FileRecord> =
        lock.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let paths: BTreeSet<&str> = cur.keys().chain(locked.keys()).copied().collect();
    paths
        .into_iter()
        .flat_map(|p| diff_file(p, locked.get(p).copied(), cur.get(p).copied()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rec(entries: Vec<ExecEntry>) -> FileRecord {
        FileRecord {
            path: "p".into(),
            surface: "s".into(),
            file_sha256: "x".into(),
            entries,
        }
    }
    fn e(trigger: &str, v: &str) -> ExecEntry {
        ExecEntry::structured(trigger, Some(v.into()), vec![], vec![], &json!(v))
    }

    #[test]
    fn classifies_added_removed_changed() {
        let locked = rec(vec![e("a", "1"), e("b", "1")]);
        let current = rec(vec![e("a", "2"), e("c", "1")]);
        let kinds: Vec<_> = diff_file("p", Some(&locked), Some(&current))
            .into_iter()
            .map(|d| (d.kind, d.trigger))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (DriftKind::Changed, "a".into()),
                (DriftKind::Added, "c".into()),
                (DriftKind::Removed, "b".into())
            ]
        );
    }

    #[test]
    fn new_file_without_entries_is_not_drift() {
        assert!(diff_file("p", None, Some(&rec(vec![]))).is_empty());
    }
}
