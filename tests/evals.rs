//! Runs the labelled cases in `evals/` against the real binary.
//!
//! - `evals/detect/<case>/`: `case.toml` and a `repo/` tree. `scan --json` must report
//!   exactly the medium and high rules listed in `expect` (benign cases: none).
//! - `evals/drift/<case>/`: `before/` is approved with `lock`, `after/` is laid on top
//!   (and `remove` deleted), then `verify --frozen` must report exactly the drift
//!   kinds in `expect` (an empty list means the edit must not count as drift).
//!
//! A path component named `_git` is copied as `.git`, since git cannot track one.
//! Set `EXECLOCK_EVAL_REPORT=<file>` to also write a Markdown results table.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct DetectCase {
    description: String,
    kind: String,
    expect: Vec<String>,
}

#[derive(Deserialize)]
struct DriftCase {
    description: String,
    expect: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

fn evals_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("evals")
}

fn cases(sub: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(evals_dir().join(sub))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("case.toml").is_file())
        .collect();
    v.sort();
    v
}

fn copy_tree(from: &Path, to: &Path) {
    assert!(
        from.is_dir(),
        "{} is missing: is it committed? A global gitignore can hide config files",
        from.display()
    );
    for entry in walkdir::WalkDir::new(from) {
        let entry = entry.unwrap();
        let rel = entry.path().strip_prefix(from).unwrap();
        let rel: PathBuf = rel
            .components()
            .map(|c| match c.as_os_str().to_str() {
                Some("_git") => ".git".into(),
                _ => c.as_os_str().to_owned(),
            })
            .collect();
        let dest = to.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dest).unwrap();
        } else {
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::copy(entry.path(), &dest).unwrap();
        }
    }
}

fn execlock() -> Command {
    Command::cargo_bin("execlock").unwrap()
}

fn name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

struct Row {
    name: String,
    description: String,
    label: String,
    expected: Vec<String>,
    got: Vec<String>,
    low: Vec<String>,
}

impl Row {
    fn pass(&self) -> bool {
        self.expected == self.got
    }
}

fn run_detect() -> Vec<Row> {
    cases("detect")
        .into_iter()
        .map(|dir| {
            let case: DetectCase =
                toml::from_str(&fs::read_to_string(dir.join("case.toml")).unwrap()).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            copy_tree(&dir.join("repo"), tmp.path());
            let out = execlock()
                .args(["scan", "--json"])
                .arg(tmp.path())
                .output()
                .unwrap();
            let report: Value = serde_json::from_slice(&out.stdout)
                .unwrap_or_else(|e| panic!("{}: bad JSON: {e}", name(&dir)));
            let mut got = Vec::new();
            let mut low = Vec::new();
            for f in report["findings"].as_array().unwrap() {
                let rule = f["rule"].as_str().unwrap().to_string();
                match f["severity"].as_str().unwrap() {
                    "low" => low.push(rule),
                    _ => got.push(rule),
                }
            }
            let mut expected = case.expect;
            for v in [&mut expected, &mut got, &mut low] {
                v.sort();
                v.dedup();
            }
            Row {
                name: name(&dir),
                description: case.description,
                label: case.kind,
                expected,
                got,
                low,
            }
        })
        .collect()
}

fn run_drift() -> Vec<Row> {
    cases("drift")
        .into_iter()
        .map(|dir| {
            let case: DriftCase =
                toml::from_str(&fs::read_to_string(dir.join("case.toml")).unwrap()).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("repo");
            fs::create_dir(&root).unwrap();
            copy_tree(&dir.join("before"), &root);
            execlock().arg("lock").arg(&root).assert().success();
            if dir.join("after").is_dir() {
                copy_tree(&dir.join("after"), &root);
            }
            for r in &case.remove {
                fs::remove_file(root.join(r)).unwrap();
            }
            let sarif = tmp.path().join("out.sarif");
            let out = execlock()
                .args(["verify", "--frozen", "--sarif"])
                .arg(&sarif)
                .arg(&root)
                .output()
                .unwrap();
            let doc: Value = serde_json::from_slice(&fs::read(&sarif).unwrap()).unwrap();
            let mut got: Vec<String> = doc["runs"][0]["results"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|r| r["ruleId"].as_str())
                .filter_map(|id| id.strip_prefix("execlock/"))
                .filter(|k| matches!(*k, "added" | "removed" | "changed"))
                .map(String::from)
                .collect();
            got.sort();
            let code = out.status.code();
            assert_eq!(
                code,
                Some(if got.is_empty() { 0 } else { 1 }),
                "{}: exit code does not match the drift reported",
                name(&dir)
            );
            let mut expected = case.expect;
            expected.sort();
            Row {
                name: name(&dir),
                description: case.description,
                label: if expected.is_empty() {
                    "no drift".into()
                } else {
                    "drift".into()
                },
                expected,
                got,
                low: Vec::new(),
            }
        })
        .collect()
}

fn list(v: &[String]) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        v.iter()
            .map(|s| format!("`{s}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn report(detect: &[Row], drift: &[Row]) -> String {
    let count = |rows: &[Row], label: &str| {
        let of: Vec<&Row> = rows.iter().filter(|r| r.label == label).collect();
        (of.iter().filter(|r| r.pass()).count(), of.len())
    };
    let (mal_ok, mal) = count(detect, "malicious");
    let (ben_ok, ben) = count(detect, "benign");
    let ben_low = detect
        .iter()
        .filter(|r| r.label == "benign" && !r.low.is_empty())
        .count();
    let known_fp = detect
        .iter()
        .filter(|r| r.label == "known-false-positive")
        .count();
    let (d_ok, d) = count(drift, "drift");
    let (n_ok, n) = count(drift, "no drift");

    let mut s = String::new();
    writeln!(s, "<!-- Generated by `EXECLOCK_EVAL_REPORT=evals/RESULTS.md cargo test --test evals`. Do not edit. -->\n").unwrap();
    writeln!(s, "# Eval results\n").unwrap();
    writeln!(
        s,
        "execlock {}. Method and limits: [evals/README.md](README.md).\n",
        env!("CARGO_PKG_VERSION")
    )
    .unwrap();
    writeln!(s, "| Suite | Cases | Correct |\n|---|---:|---:|").unwrap();
    writeln!(
        s,
        "| Malicious configs flagged with exactly the expected rule | {mal} | {mal_ok} |"
    )
    .unwrap();
    writeln!(
        s,
        "| Benign configs with no medium or high finding | {ben} | {ben_ok} |"
    )
    .unwrap();
    writeln!(s, "| Edits that must be reported as drift | {d} | {d_ok} |").unwrap();
    writeln!(s, "| Edits that must not be reported (reformatting, rotated secrets, cosmetic settings) | {n} | {n_ok} |\n").unwrap();
    writeln!(s, "{known_fp} cases record known false positives found in the [real-world sample](realworld/README.md): their `expect` is today's (wrong) answer, so the suite notices if it changes.\n").unwrap();
    writeln!(s, "{ben_low} of {ben} benign cases carry a low-severity note (for example `npx -y` without a version), which `--fail-on medium` and above ignore.\n").unwrap();

    writeln!(s, "## Detection\n\n| Case | Label | Expected | Got (medium/high) | Low notes | |\n|---|---|---|---|---|---|").unwrap();
    for r in detect {
        writeln!(
            s,
            "| `{}`<br>{} | {} | {} | {} | {} | {} |",
            r.name,
            r.description,
            r.label,
            list(&r.expected),
            list(&r.got),
            list(&r.low),
            if r.pass() { "pass" } else { "**FAIL**" }
        )
        .unwrap();
    }
    writeln!(
        s,
        "\n## Drift\n\n| Case | Expected | Got | |\n|---|---|---|---|"
    )
    .unwrap();
    for r in drift {
        writeln!(
            s,
            "| `{}`<br>{} | {} | {} | {} |",
            r.name,
            r.description,
            list(&r.expected),
            list(&r.got),
            if r.pass() { "pass" } else { "**FAIL**" }
        )
        .unwrap();
    }
    s
}

#[test]
fn eval_corpus() {
    let detect = run_detect();
    let drift = run_drift();
    if let Ok(path) = std::env::var("EXECLOCK_EVAL_REPORT") {
        fs::write(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(path),
            report(&detect, &drift),
        )
        .unwrap();
    }
    let failures: Vec<String> = detect
        .iter()
        .chain(&drift)
        .filter(|r| !r.pass())
        .map(|r| format!("{}: expected {:?}, got {:?}", r.name, r.expected, r.got))
        .collect();
    assert!(
        failures.is_empty(),
        "{} eval case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
