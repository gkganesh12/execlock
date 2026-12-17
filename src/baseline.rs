//! Baselines (accepted findings) and `--since` (only files changed since a git ref),
//! so an existing project can adopt `scan --fail-on` without fixing everything first.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;
use crate::model::Finding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub findings: Vec<BaselineItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineItem {
    pub path: String,
    pub rule: String,
    pub fingerprint: String,
}

/// Identifies a finding across edits that only move it: path, rule and message,
/// without the line number.
pub fn fingerprint(f: &Finding) -> String {
    sha256_hex(format!("{}\0{}\0{}", f.path, f.rule, f.message).as_bytes())
}

impl Baseline {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut items: Vec<BaselineItem> = findings
            .iter()
            .map(|f| BaselineItem {
                path: f.path.clone(),
                rule: f.rule.clone(),
                fingerprint: fingerprint(f),
            })
            .collect();
        items.sort_by(|a, b| {
            (&a.path, &a.rule, &a.fingerprint).cmp(&(&b.path, &b.rule, &b.fingerprint))
        });
        items.dedup();
        Self {
            version: 1,
            findings: items,
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let b: Baseline = serde_json::from_str(text).context("baseline is not valid JSON")?;
        if b.version != 1 {
            bail!(
                "baseline version {} is not supported (expected 1)",
                b.version
            );
        }
        Ok(b)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("baseline serializes") + "\n"
    }
}

/// Drop findings recorded in the baseline. Returns the rest and how many were dropped.
pub fn filter(findings: Vec<Finding>, b: &Baseline) -> (Vec<Finding>, usize) {
    let known: HashSet<&str> = b.findings.iter().map(|i| i.fingerprint.as_str()).collect();
    let before = findings.len();
    let kept: Vec<Finding> = findings
        .into_iter()
        .filter(|f| !known.contains(fingerprint(f).as_str()))
        .collect();
    let dropped = before - kept.len();
    (kept, dropped)
}

fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .context("running git (is it installed?)")?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Root-relative paths changed since `git_ref`: committed, staged, unstaged and
/// untracked (not ignored).
pub fn changed_paths(root: &Path, git_ref: &str) -> Result<Vec<String>> {
    if git_ref.starts_with('-') {
        bail!("--since takes a git ref, not an option: {git_ref}");
    }
    git(root, &["rev-parse", "--is-inside-work-tree"])
        .with_context(|| format!("--since needs a git repository at {}", root.display()))?;
    let prefix = git(root, &["rev-parse", "--show-prefix"])?
        .trim()
        .to_string();
    let mut out: Vec<String> = Vec::new();
    for line in git(root, &["diff", "--name-only", "--relative", git_ref, "--"])?
        .lines()
        .chain(git(root, &["ls-files", "--others", "--exclude-standard"])?.lines())
    {
        let l = line.trim();
        if !l.is_empty() {
            out.push(l.strip_prefix(&prefix).unwrap_or(l).to_string());
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn f(path: &str, rule: &str, line: Option<usize>, msg: &str) -> Finding {
        Finding {
            path: path.into(),
            line,
            rule: rule.into(),
            severity: Severity::High,
            message: msg.into(),
        }
    }

    #[test]
    fn fingerprint_ignores_line_numbers() {
        assert_eq!(
            fingerprint(&f("a", "r", Some(3), "m")),
            fingerprint(&f("a", "r", Some(40), "m"))
        );
        assert_ne!(
            fingerprint(&f("a", "r", None, "m")),
            fingerprint(&f("b", "r", None, "m"))
        );
    }

    #[test]
    fn filter_suppresses_only_matching_items() {
        let old = f("a", "r", Some(1), "old");
        let b = Baseline::from_findings(std::slice::from_ref(&old));
        let new = f("a", "r", Some(1), "new");
        let (kept, dropped) = filter(vec![old, new.clone()], &b);
        assert_eq!(kept, [new]);
        assert_eq!(dropped, 1);
    }

    #[test]
    fn unknown_baseline_version_is_an_error() {
        let err = Baseline::parse(r#"{"version":2,"findings":[]}"#).unwrap_err();
        assert!(err.to_string().contains("version 2"));
        let b = Baseline::from_findings(&[f("a", "r", None, "m")]);
        assert_eq!(Baseline::parse(&b.to_json()).unwrap(), b);
    }
}
