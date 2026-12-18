//! `execlock ci init`: write a CI check that fails on unapproved auto-exec changes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

/// Commit of the execlock GitHub Action the workflow pins (the v0.4.0 tag). The
/// action only installs a release and runs `verify`; `version:` picks the binary,
/// so this can trail the current release. Update it in the release checklist.
pub const ACTION_SHA: &str = "da095f4a11353bce7087066fa314d5670b8f2f1e";
pub const ACTION_TAG: &str = "v0.4.0";
const CHECKOUT: &str = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1";
const UPLOAD_SARIF: &str =
    "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7";

pub const WORKFLOW_PATH: &str = ".github/workflows/execlock.yml";

/// The release tag of this binary, e.g. `v0.4.0`.
pub fn current_tag() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

pub fn github_workflow(version_tag: &str, action_sha: &str) -> String {
    format!(
        r#"# Fails when a hook, MCP server, folder-open task or git hook changes without an
# approved agent.lock, or when a config holds a high-severity finding.
# Written by `execlock ci init`. Docs: https://github.com/gkganesh12/execlock/blob/main/docs/ci.md
name: execlock
on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  execlock:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # SARIF upload to code scanning
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - name: Verify agent.lock
        uses: gkganesh12/execlock@{action_sha} # {ACTION_TAG}
        with:
          version: {version_tag}
      - name: Scan for high-severity findings
        if: always()
        run: '"$RUNNER_TEMP/execlock-bin/execlock" scan --fail-on high .'
      - uses: {UPLOAD_SARIF}
        if: always() && hashFiles('execlock.sarif') != ''
        with:
          sarif_file: execlock.sarif
"#
    )
}

pub fn gitlab_job(version_tag: &str) -> String {
    format!(
        r#"execlock:
  image: alpine:3
  script:
    - apk add --no-cache curl
    - curl -fsSL https://raw.githubusercontent.com/gkganesh12/execlock/{ACTION_SHA}/install.sh | EXECLOCK_VERSION={version_tag} EXECLOCK_INSTALL_DIR="$PWD/.bin" sh
    - ./.bin/execlock verify --frozen
    - ./.bin/execlock scan --fail-on high .
"#
    )
}

/// Write the GitHub workflow under `root`. Refuses to overwrite unless `force`.
pub fn write_workflow(root: &Path, force: bool) -> Result<PathBuf> {
    let path = root.join(WORKFLOW_PATH);
    if path.exists() && !force {
        bail!("{WORKFLOW_PATH} already exists; pass --force to replace it");
    }
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(&path, github_workflow(&current_tag(), ACTION_SHA))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Append the GitLab job to `.gitlab-ci.yml`, unless an `execlock:` job is there.
pub fn write_gitlab(root: &Path) -> Result<PathBuf> {
    let path = root.join(".gitlab-ci.yml");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    if existing.lines().any(|l| l.trim_end() == "execlock:") {
        bail!(".gitlab-ci.yml already has an `execlock:` job");
    }
    let sep = if existing.is_empty() || existing.ends_with("\n\n") {
        ""
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    fs::write(
        &path,
        format!("{existing}{sep}{}", gitlab_job(&current_tag())),
    )?;
    Ok(path)
}

fn manual_steps(files: &[String]) -> String {
    format!(
        "git switch -c execlock-ci\n  git add {}\n  git commit -m \"Add execlock CI check\"\n  git push -u origin execlock-ci\n  gh pr create --fill",
        files.join(" ")
    )
}

fn run(root: &Path, prog: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(prog)
        .current_dir(root)
        .args(args)
        .output()
        .with_context(|| format!("running {prog}"))?;
    if !out.status.success() {
        bail!(
            "{prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Commit `files` on a new branch, push it and open a pull request with `gh`.
/// Returns the pull request URL.
pub fn open_pr(root: &Path, files: &[String]) -> Result<String> {
    let manual = manual_steps(files);
    let gh_ok = Command::new("gh")
        .args(["auth", "status"])
        .current_dir(root)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !gh_ok {
        bail!("--pr needs the GitHub CLI (gh), installed and signed in. Or run:\n  {manual}");
    }
    let steps = || -> Result<String> {
        run(root, "git", &["switch", "-c", "execlock-ci"])?;
        let mut add = vec!["add", "--"];
        add.extend(files.iter().map(String::as_str));
        run(root, "git", &add)?;
        run(root, "git", &["commit", "-m", "Add execlock CI check"])?;
        run(root, "git", &["push", "-u", "origin", "execlock-ci"])?;
        run(
            root,
            "gh",
            &[
                "pr",
                "create",
                "--title",
                "Add execlock CI check",
                "--body",
                "Fails CI when a hook, MCP server, folder-open task or git hook changes without an approved `agent.lock`.\n\nCreated by `execlock ci init --pr`.",
            ],
        )
    };
    steps().map_err(|e| anyhow::anyhow!("{e:#}\nTo finish by hand:\n  {manual}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_pins_actions_by_sha() {
        let w = github_workflow("v9.9.9", ACTION_SHA);
        let uses: Vec<&str> = w.lines().filter(|l| l.contains("uses:")).collect();
        assert_eq!(uses.len(), 3);
        let re = regex::Regex::new(r"uses: [\w./-]+@[0-9a-f]{40} # v").unwrap();
        for u in uses {
            assert!(re.is_match(u), "{u}");
        }
        assert!(w.contains("version: v9.9.9"));
    }

    #[test]
    fn workflow_has_minimal_permissions() {
        let w = github_workflow("v1.0.0", ACTION_SHA);
        assert!(w.contains("permissions:\n  contents: read\n"));
        assert!(!w.contains("write-all"));
        assert!(w.contains("persist-credentials: false"));
        let writes: Vec<&str> = w.lines().filter(|l| l.contains(": write")).collect();
        assert_eq!(writes.len(), 1, "{writes:?}");
    }

    #[test]
    fn existing_workflow_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(WORKFLOW_PATH);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "mine").unwrap();
        assert!(write_workflow(dir.path(), false).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "mine");
        write_workflow(dir.path(), true).unwrap();
        assert!(
            fs::read_to_string(&p)
                .unwrap()
                .contains("gkganesh12/execlock@")
        );
    }

    #[test]
    fn gitlab_job_is_appended_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".gitlab-ci.yml"), "test:\n  script: [make]").unwrap();
        write_gitlab(dir.path()).unwrap();
        let t = fs::read_to_string(dir.path().join(".gitlab-ci.yml")).unwrap();
        assert!(
            t.starts_with("test:\n  script: [make]\n\nexeclock:\n"),
            "{t}"
        );
        assert!(t.contains(ACTION_SHA));
        assert!(write_gitlab(dir.path()).is_err());
    }
}
