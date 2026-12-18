//! Where secrets are looked for: the working tree, staged changes, git history.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use super::{SecretFinding, scan_text};

const MAX_FILE: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".execlock"];

/// `git` with settings a repository's own config could otherwise use to run a
/// program (fsmonitor, external diff, textconv, `gpg.program` through
/// `log.showSignature`) turned off. Read-only commands only.
fn git(root: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.external=",
            "-c",
            "log.showSignature=false",
            "-c",
            "gpg.program=false",
        ])
        .stdin(Stdio::null());
    c
}

fn in_git(root: &Path) -> bool {
    git(root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"true"))
}

/// Text of a file worth scanning: regular, at most 2 MiB, no NUL in the first 8 KiB.
fn read_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Every secret in the working tree: tracked and untracked-but-not-ignored files
/// in a git repository, otherwise every file under `root`.
pub fn scan_tree(root: &Path) -> Result<Vec<SecretFinding>> {
    let mut rels: Vec<String> = Vec::new();
    if in_git(root) {
        let out = git(root)
            .args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ])
            .output()
            .context("running git ls-files")?;
        if !out.status.success() {
            bail!(
                "git ls-files failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        rels.extend(
            out.stdout
                .split(|b| *b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .filter(|p| !p.split('/').any(|seg| SKIP_DIRS.contains(&seg))),
        );
        rels.sort();
        rels.dedup();
    } else {
        let walker = walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !(e.file_type().is_dir()
                        && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
            });
        for e in walker.flatten() {
            if e.file_type().is_file()
                && let Ok(rel) = e.path().strip_prefix(root)
            {
                rels.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        rels.sort();
    }
    let mut out = Vec::new();
    for rel in rels {
        if let Some(text) = read_text(&root.join(&rel)) {
            out.extend(scan_text(&rel, &text));
        }
    }
    Ok(out)
}

/// Secrets in lines added by the staged changes.
pub fn scan_staged(root: &Path) -> Result<Vec<SecretFinding>> {
    if !in_git(root) {
        bail!("--staged needs a git repository");
    }
    let mut child = git(root)
        .args([
            "diff",
            "--cached",
            "--relative",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running git diff")?;
    let out = parse_patch(BufReader::new(child.stdout.take().expect("piped")), |_| {})?;
    if !child.wait()?.success() {
        bail!("git diff --cached failed");
    }
    Ok(out)
}

/// Secrets ever added in history (since `since`, if given), each reported once
/// with the oldest commit that added it. `git log -p` is streamed, not buffered.
pub fn scan_history(root: &Path, since: Option<&str>) -> Result<Vec<SecretFinding>> {
    if !in_git(root) {
        bail!("--history needs a git repository");
    }
    let mut cmd = git(root);
    cmd.args([
        "log",
        "-p",
        "--relative",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-show-signature",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--format=commit %H",
    ]);
    if let Some(r) = since {
        if r.starts_with('-') {
            bail!("--since must name a commit or ref");
        }
        cmd.arg(format!("{r}..HEAD"));
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running git log")?;
    let mut oldest: HashMap<String, SecretFinding> = HashMap::new();
    // Newest first: a later (older) sighting replaces an earlier one.
    parse_patch(BufReader::new(child.stdout.take().expect("piped")), |f| {
        oldest.insert(f.fingerprint.clone(), f);
    })?;
    if !child.wait()?.success() {
        bail!("git log failed (is --since a valid ref?)");
    }
    let mut out: Vec<SecretFinding> = oldest.into_values().collect();
    out.sort_by(|a, b| (&a.path, a.line, &a.rule).cmp(&(&b.path, b.line, &b.rule)));
    Ok(out)
}

/// Read a unified diff (`-U0`) and scan each run of added lines. Findings are
/// passed to `each` (history) or returned (staged).
fn parse_patch<R: BufRead>(
    reader: R,
    mut each: impl FnMut(SecretFinding),
) -> Result<Vec<SecretFinding>> {
    let mut collected = Vec::new();
    let mut commit: Option<String> = None;
    let mut path: Option<String> = None;
    let mut block = String::new();
    let mut block_start = 0usize;
    let mut next_line = 0usize;
    let flush = |path: &Option<String>,
                 commit: &Option<String>,
                 block: &mut String,
                 start: usize,
                 out: &mut Vec<SecretFinding>| {
        if let Some(p) = path
            && !block.is_empty()
        {
            for mut f in scan_text(p, block) {
                f.line += start - 1;
                f.commit = commit.clone();
                out.push(f);
            }
        }
        block.clear();
    };
    let mut found = Vec::new();
    for line in reader.split(b'\n') {
        let line = String::from_utf8_lossy(&line?).into_owned();
        if let Some(sha) = line.strip_prefix("commit ") {
            flush(&path, &commit, &mut block, block_start, &mut found);
            commit = Some(sha.trim().to_string());
            path = None;
        } else if line.starts_with("diff --git ") {
            flush(&path, &commit, &mut block, block_start, &mut found);
            path = None;
        } else if let Some(p) = line.strip_prefix("+++ ") {
            flush(&path, &commit, &mut block, block_start, &mut found);
            path = (p != "/dev/null").then(|| {
                let p = p.trim_matches('"');
                p.strip_prefix("b/").unwrap_or(p).to_string()
            });
        } else if line.starts_with("--- ") && block.is_empty() {
            // Old-file header.
        } else if let Some(h) = line.strip_prefix("@@ ") {
            flush(&path, &commit, &mut block, block_start, &mut found);
            // `@@ -a,b +c,d @@`: added lines start at c.
            next_line = h
                .split_whitespace()
                .find_map(|t| t.strip_prefix('+'))
                .and_then(|t| t.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(1);
            block_start = next_line;
        } else if let Some(added) = line.strip_prefix('+') {
            if block.is_empty() {
                block_start = next_line;
            }
            block.push_str(added);
            block.push('\n');
            next_line += 1;
        } else {
            flush(&path, &commit, &mut block, block_start, &mut found);
        }
        for f in found.drain(..) {
            each(f.clone());
            collected.push(f);
        }
    }
    flush(&path, &commit, &mut block, block_start, &mut found);
    for f in found.drain(..) {
        each(f.clone());
        collected.push(f);
    }
    Ok(collected)
}
