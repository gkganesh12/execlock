//! `execlock score`: a 0-100 number for the agent attack surface, made only of
//! listed deductions, each with the command that removes it.

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::registry::Registry;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Deduction {
    pub points: u32,
    pub what: String,
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Score {
    pub value: u32,
    pub deductions: Vec<Deduction>,
    pub notes: Vec<String>,
    pub weights_version: u32,
}

/// What to score: a repository (lock, drift and CI count) or user-level config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Repo,
    Home,
}

#[derive(Debug, Deserialize)]
struct Each {
    each: u32,
    cap: u32,
}

#[derive(Debug, Deserialize)]
struct PerFinding {
    high: Each,
    suspicious_medium: Each,
    broad_permission: Each,
    literal_secret: Each,
    remote_insecure: Each,
    other_medium: Each,
    unpinned_package: Each,
    committed_secret: Each,
    dep_high: Each,
    dep_medium: Each,
}

#[derive(Debug, Deserialize)]
struct Weights {
    version: u32,
    no_lock: u32,
    drift: u32,
    no_ci_verify: u32,
    project_autostart: u32,
    per_finding: PerFinding,
}

fn weights() -> Weights {
    toml::from_str(include_str!("score.toml")).expect("built-in score.toml parses")
}

fn counted(n: usize, w: &Each) -> u32 {
    (n as u32).saturating_mul(w.each).min(w.cap)
}

/// Results only `execlock audit` has: dependency advisories need the network
/// (or a downloaded database), so plain `score` leaves them out and says so.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extra<'a> {
    pub deps: Option<&'a [crate::deps::osv::DepFinding]>,
}

pub fn score(root: &Path, reg: &Registry, scope: Scope) -> Result<Score> {
    score_with_lock(root, reg, scope, &root.join("agent.lock"))
}

/// `score` with the lockfile at `lock_path` (`--lockfile`).
pub fn score_with_lock(
    root: &Path,
    reg: &Registry,
    scope: Scope,
    lock_path: &Path,
) -> Result<Score> {
    score_full(root, reg, scope, lock_path, Extra::default())
}

/// The score with everything `extra` adds. Committed secrets are found here
/// (offline) for a repository.
pub fn score_full(
    root: &Path,
    reg: &Registry,
    scope: Scope,
    lock_path: &Path,
    extra: Extra,
) -> Result<Score> {
    use crate::checks::{BROAD_PERMISSION, LITERAL_SECRET, PROJECT_AUTOSTART, REMOTE_INSECURE};
    use crate::model::Severity;

    let w = weights();
    let res = crate::scan::scan(root, reg)?;
    let mut d: Vec<Deduction> = Vec::new();
    let mut push = |points: u32, what: String, fix: &str| {
        if points > 0 {
            d.push(Deduction {
                points,
                what,
                fix: Some(fix.to_string()),
            });
        }
    };
    let f = &res.findings;
    let count =
        |pred: &dyn Fn(&crate::model::Finding) -> bool| f.iter().filter(|x| pred(x)).count();
    let pf = &w.per_finding;

    let high = count(&|x| x.severity == Severity::High);
    push(
        counted(high, &pf.high),
        format!("{high} high-severity finding(s) in auto-run files"),
        "execlock scan; then execlock fix",
    );
    let sus = count(&|x| {
        x.severity == Severity::Medium
            && x.rule.starts_with("suspicious/")
            && x.rule != crate::unpinned::RULE
    });
    push(
        counted(sus, &pf.suspicious_medium),
        format!("{sus} suspicious command(s) of medium severity"),
        "execlock scan",
    );
    let broad = count(&|x| x.rule == BROAD_PERMISSION);
    push(
        counted(broad, &pf.broad_permission),
        format!("{broad} broad permission setting(s): agents run commands without asking"),
        "execlock fix",
    );
    let secrets = count(&|x| x.rule == LITERAL_SECRET);
    push(
        counted(secrets, &pf.literal_secret),
        format!("{secrets} literal secret(s) in MCP config"),
        "execlock fix (manual steps)",
    );
    let insecure = count(&|x| x.rule == REMOTE_INSECURE);
    push(
        counted(insecure, &pf.remote_insecure),
        format!("{insecure} MCP server(s) reached over plain HTTP"),
        "use an https:// URL",
    );
    let other = count(&|x| {
        x.severity == Severity::Medium
            && !x.rule.starts_with("suspicious/")
            && ![BROAD_PERMISSION, LITERAL_SECRET, REMOTE_INSECURE].contains(&x.rule.as_str())
    });
    push(
        counted(other, &pf.other_medium),
        format!("{other} other medium-severity finding(s)"),
        "execlock scan",
    );
    let unpinned = count(&|x| x.rule == crate::unpinned::RULE);
    push(
        counted(unpinned, &pf.unpinned_package),
        format!("{unpinned} package(s) fetched without an exact version"),
        "execlock fix --all",
    );
    if f.iter().any(|x| x.rule == PROJECT_AUTOSTART) {
        push(
            w.project_autostart,
            "project MCP servers start without a prompt".into(),
            "execlock fix",
        );
    }

    if scope == Scope::Repo && !res.files.is_empty() {
        if !lock_path.exists() {
            push(
                w.no_lock,
                "no agent.lock: nothing is pinned, so changes go unnoticed".into(),
                "execlock lock",
            );
        } else if let Ok(lock) = crate::lockfile::Lockfile::read(lock_path) {
            let drift = crate::diff::diff(&lock, &res.files);
            if !drift.is_empty() {
                push(
                    w.drift,
                    format!("{} file(s) differ from agent.lock", drift.len()),
                    "execlock review",
                );
            }
        }
        if !ci_verifies(root) {
            push(
                w.no_ci_verify,
                "no CI job runs `execlock verify`".into(),
                "execlock ci init",
            );
        }
    }

    let mut notes = Vec::new();
    if scope == Scope::Repo {
        match crate::secrets::sources::scan_tree(root) {
            Ok(found) => {
                // A literal secret in an MCP config is already counted above.
                let mcp_secret_paths: std::collections::HashSet<&str> = f
                    .iter()
                    .filter(|x| x.rule == LITERAL_SECRET)
                    .map(|x| x.path.as_str())
                    .collect();
                let n = found
                    .iter()
                    .filter(|x| {
                        x.severity >= Severity::Medium
                            && !mcp_secret_paths.contains(x.path.as_str())
                    })
                    .count();
                push(
                    counted(n, &pf.committed_secret),
                    format!("{n} secret(s) committed in the working tree"),
                    "execlock secrets; rotate each, then remove it",
                );
            }
            Err(e) => notes.push(format!("secrets not checked: {e}")),
        }
    }
    match extra.deps {
        Some(deps) => {
            let n = |sev: Severity| {
                deps.iter()
                    .flat_map(|d| &d.advisories)
                    .filter(|a| a.severity == sev)
                    .count()
            };
            let (high, medium) = (n(Severity::High), n(Severity::Medium));
            push(
                counted(high, &pf.dep_high),
                format!("{high} high-severity dependency advisory(ies)"),
                "execlock deps; upgrade to the fixed version",
            );
            push(
                counted(medium, &pf.dep_medium),
                format!("{medium} medium-severity dependency advisory(ies)"),
                "execlock deps; upgrade to the fixed version",
            );
        }
        None => notes.push(
            "dependency advisories are not scored here; `execlock audit` includes them".into(),
        ),
    }
    if res.files.is_empty() {
        notes
            .push("nothing runs automatically here: no agent, IDE or hook config was found".into());
    }
    let lost: u32 = d.iter().map(|x| x.points).sum();
    Ok(Score {
        value: 100u32.saturating_sub(lost),
        deductions: d,
        notes,
        weights_version: w.version,
    })
}

/// A workflow (GitHub Actions or GitLab CI) that runs `execlock verify`, `execlock
/// audit` (which includes it) or the action.
fn ci_verifies(root: &Path) -> bool {
    let mut files: Vec<std::path::PathBuf> = vec![root.join(".gitlab-ci.yml")];
    if let Ok(rd) = std::fs::read_dir(root.join(".github/workflows")) {
        files.extend(
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml")),
        );
    }
    files.iter().any(|p| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            && std::fs::read_to_string(p).is_ok_and(|t| {
                t.contains("execlock") && (t.contains("verify") || t.contains("audit"))
            })
    })
}

/// shields.io endpoint JSON.
pub fn badge_json(s: &Score) -> serde_json::Value {
    let color = match s.value {
        90.. => "green",
        70..=89 => "yellow",
        50..=69 => "orange",
        _ => "red",
    };
    serde_json::json!({
        "schemaVersion": 1,
        "label": "agent surface",
        "message": format!("{}/100", s.value),
        "color": color,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (p, t) in files {
            let abs = d.path().join(p);
            fs::create_dir_all(abs.parent().unwrap()).unwrap();
            fs::write(abs, t).unwrap();
        }
        d
    }

    fn reg() -> Registry {
        Registry::builtin()
    }

    #[test]
    fn empty_folder_scores_100_with_note() {
        let d = repo(&[]);
        let s = score(d.path(), &reg(), Scope::Repo).unwrap();
        assert_eq!(s.value, 100);
        assert!(s.deductions.is_empty());
        assert!(
            s.notes
                .iter()
                .any(|n| n.contains("nothing runs automatically here")),
            "{:?}",
            s.notes
        );
    }

    #[test]
    fn deductions_sum_and_caps() {
        let servers: String = (0..7)
            .map(|i| format!("\"s{i}\": {{\"command\": \"npx\", \"args\": [\"-y\", \"pkg{i}\"]}}"))
            .collect::<Vec<_>>()
            .join(",");
        let d = repo(&[
            (".mcp.json", &format!("{{\"mcpServers\": {{{servers}}}}}")),
            (
                ".claude/settings.json",
                r#"{"permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash", "Bash(*)"]}, "enableAllProjectMcpServers": true}"#,
            ),
        ]);
        let s = score(d.path(), &reg(), Scope::Repo).unwrap();
        let pts = |w: &str| {
            s.deductions
                .iter()
                .find(|x| x.what.contains(w))
                .map(|x| x.points)
        };
        assert_eq!(pts("no agent.lock"), Some(10));
        assert_eq!(pts("without an exact version"), Some(10)); // 7 × 2, capped at 10
        assert_eq!(pts("broad permission"), Some(10)); // 3 × 5, capped
        assert_eq!(pts("start without a prompt"), Some(3));
        assert_eq!(pts("CI"), Some(3));
        let total: u32 = s.deductions.iter().map(|x| x.points).sum();
        assert_eq!(s.value, 100 - total);
        assert!(s.deductions.iter().all(|x| x.fix.is_some()));
        assert!(
            s.notes
                .iter()
                .any(|n| n.contains("dependency advisories are not scored"))
        );
    }

    #[test]
    fn score_v2_counts_secrets_and_deps() {
        use crate::deps::osv::{Advisory, DepFinding};
        use crate::deps::{Ecosystem, Package};
        use crate::model::Severity;
        let tok = |c: char| format!("ghp_R7mK2pQ9xV4tL8wN3zB6R7mK2pQ9xV4tL8w{c}");
        let env: String = "ABCD"
            .chars()
            .map(|c| format!("T{c}={}\n", tok(c)))
            .collect();
        let d = repo(&[
            ("config/app.env", &env),
            // Also a literal MCP secret: counted once, by the MCP rule, not again here.
            (
                ".mcp.json",
                &format!(
                    r#"{{"mcpServers": {{"x": {{"command": "srv", "env": {{"GITHUB_TOKEN": "{}"}}}}}}}}"#,
                    tok('Z')
                ),
            ),
        ]);
        let s = score(d.path(), &reg(), Scope::Repo).unwrap();
        assert_eq!(s.weights_version, 2);
        let pts = |s: &Score, w: &str| {
            s.deductions
                .iter()
                .find(|x| x.what.contains(w))
                .map(|x| x.points)
        };
        assert_eq!(
            pts(&s, "secret(s) committed"),
            Some(30),
            "{:?}",
            s.deductions
        ); // 4 × 10, capped at 30
        assert_eq!(pts(&s, "literal secret(s) in MCP config"), Some(8));
        assert!(
            s.notes
                .iter()
                .any(|n| n.contains("dependency advisories are not scored")),
            "{:?}",
            s.notes
        );
        let adv = |id: &str, sev| Advisory {
            id: id.into(),
            aliases: vec![],
            summary: String::new(),
            severity: sev,
            fixed: None,
        };
        let p = Package {
            ecosystem: Ecosystem::Npm,
            name: "x".into(),
            version: "1.0.0".into(),
            source: "package-lock.json".into(),
        };
        let mut advisories: Vec<Advisory> = (0..4)
            .map(|i| adv(&format!("H{i}"), Severity::High))
            .collect();
        advisories.extend((0..5).map(|i| adv(&format!("M{i}"), Severity::Medium)));
        advisories.push(adv("L0", Severity::Low));
        let deps = [DepFinding {
            package: p,
            advisories,
        }];
        let s2 = score_full(
            d.path(),
            &reg(),
            Scope::Repo,
            &d.path().join("agent.lock"),
            Extra { deps: Some(&deps) },
        )
        .unwrap();
        assert_eq!(pts(&s2, "high-severity dependency advisor"), Some(24)); // 4 × 8 capped
        assert_eq!(pts(&s2, "medium-severity dependency advisor"), Some(12)); // 5 × 3 capped
        assert!(
            !s2.notes
                .iter()
                .any(|n| n.contains("dependency advisories are not scored"))
        );
        assert_eq!(s2.value, s.value - 36);
    }

    #[test]
    fn ci_detection() {
        let d = repo(&[
            (".mcp.json", r#"{"mcpServers": {"x": {"command": "srv"}}}"#),
            (
                ".github/workflows/execlock.yml",
                "steps:\n  - run: execlock verify --frozen\n",
            ),
        ]);
        let s = score(d.path(), &reg(), Scope::Repo).unwrap();
        assert!(
            !s.deductions.iter().any(|x| x.what.contains("CI")),
            "{:?}",
            s.deductions
        );
        let home = score(d.path(), &reg(), Scope::Home).unwrap();
        assert!(
            !home
                .deductions
                .iter()
                .any(|x| x.what.contains("agent.lock") || x.what.contains("CI"))
        );
        let a = repo(&[
            (".mcp.json", r#"{"mcpServers": {"x": {"command": "srv"}}}"#),
            (
                ".github/workflows/sec.yml",
                "steps:\n  - run: execlock audit .\n",
            ),
        ]);
        let s = score(a.path(), &reg(), Scope::Repo).unwrap();
        assert!(
            !s.deductions.iter().any(|x| x.what.contains("CI")),
            "{:?}",
            s.deductions
        );
    }

    #[test]
    fn weights_file_parses_and_is_versioned() {
        let d = repo(&[]);
        assert_eq!(
            score(d.path(), &reg(), Scope::Repo)
                .unwrap()
                .weights_version,
            2
        );
    }

    #[test]
    fn badge_colors() {
        let mk = |v| Score {
            value: v,
            deductions: vec![],
            notes: vec![],
            weights_version: 1,
        };
        let b = badge_json(&mk(74));
        assert_eq!(b["schemaVersion"], 1);
        assert_eq!(b["label"], "agent surface");
        assert_eq!(b["message"], "74/100");
        assert_eq!(b["color"], "yellow");
        assert_eq!(badge_json(&mk(95))["color"], "green");
        assert_eq!(badge_json(&mk(70))["color"], "yellow");
        assert_eq!(badge_json(&mk(49))["color"], "red");
        assert_eq!(badge_json(&mk(55))["color"], "orange");
        assert_eq!(badge_json(&mk(10))["color"], "red");
    }
}
