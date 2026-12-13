use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use execlock::diff::diff;
use execlock::lockfile::Lockfile;
use execlock::model::Finding;
use execlock::registry::Registry;
use execlock::scan::{ScanResult, scan};
use execlock::store::Store;
use execlock::{sarif, watch};

/// Pin and guard the files AI coding agents and IDEs execute automatically.
#[derive(Parser)]
#[command(name = "execlock", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args)]
struct Target {
    /// Directory to scan [default: current directory]
    path: Option<PathBuf>,
    /// Use your home directory as the root (finds every repo under it)
    #[arg(long, conflicts_with = "path")]
    home: bool,
    /// Lockfile path [default: <root>/agent.lock, or ~/.config/execlock/agent.lock with --home]
    #[arg(long)]
    lockfile: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// List every auto-exec entry (hooks, folder-open tasks, MCP servers, git hooks...)
    Scan {
        #[command(flatten)]
        target: Target,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Approve the current state: write agent.lock and snapshot files for revert
    Lock {
        #[command(flatten)]
        target: Target,
    },
    /// Compare against agent.lock and report unapproved changes
    Verify {
        #[command(flatten)]
        target: Target,
        /// Exit 1 if anything differs from agent.lock (use in CI and pre-commit)
        #[arg(long)]
        frozen: bool,
        /// Also write results as SARIF 2.1.0 to this file
        #[arg(long)]
        sarif: Option<PathBuf>,
    },
    /// Watch surfaces and alert on unapproved changes as they happen
    Watch {
        #[command(flatten)]
        target: Target,
        /// Restore the approved copy (quarantining the changed one) instead of only alerting
        #[arg(long)]
        revert: bool,
    },
}

struct Ctx {
    root: PathBuf,
    lock_path: PathBuf,
}

fn resolve(t: &Target) -> Result<Ctx> {
    let (root, home) = if t.home {
        (
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?),
            true,
        )
    } else {
        (t.path.clone().unwrap_or_else(|| PathBuf::from(".")), false)
    };
    let root =
        fs::canonicalize(&root).with_context(|| format!("cannot open {}", root.display()))?;
    let lock_path = match &t.lockfile {
        Some(p) => p.clone(),
        None if home => root.join(".config/execlock/agent.lock"),
        None => root.join("agent.lock"),
    };
    Ok(Ctx { root, lock_path })
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("execlock: error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let reg = Registry::builtin();
    match cli.cmd {
        Cmd::Scan { target, json } => {
            let ctx = resolve(&target)?;
            let res = scan(&ctx.root, &reg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                print_scan(&res);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Lock { target } => {
            let ctx = resolve(&target)?;
            let res = scan(&ctx.root, &reg)?;
            let store = Store::open(&ctx.root)?;
            for f in &res.files {
                if let Ok(bytes) = fs::read(ctx.root.join(&f.path)) {
                    store.put(&bytes)?;
                }
            }
            print_findings(&res.findings);
            let entries = res.entry_count();
            let files = res.files.len();
            Lockfile::new(res.files).write(&ctx.lock_path)?;
            println!(
                "Locked {entries} auto-exec entries across {files} files -> {}",
                ctx.lock_path.display()
            );
            println!(
                "Review it, then commit it. Local snapshots for revert are in .execlock/ (git-ignored)."
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            target,
            frozen,
            sarif: sarif_out,
        } => {
            let ctx = resolve(&target)?;
            if !ctx.lock_path.exists() {
                eprintln!(
                    "execlock: no lockfile at {}; run `execlock lock` first",
                    ctx.lock_path.display()
                );
                return Ok(ExitCode::from(2));
            }
            let lock = Lockfile::read(&ctx.lock_path)?;
            let res = scan(&ctx.root, &reg)?;
            let drifts = diff(&lock, &res.files);
            if let Some(path) = sarif_out {
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&sarif::render(&drifts, &res.findings))?,
                )
                .with_context(|| format!("writing {}", path.display()))?;
            }
            print_findings(&res.findings);
            if drifts.is_empty() {
                println!(
                    "OK: matches {} ({} entries)",
                    display_rel(&ctx.root, &ctx.lock_path),
                    lock.entry_count()
                );
                return Ok(ExitCode::SUCCESS);
            }
            for d in &drifts {
                println!(
                    "DRIFT {:<8} {}  {}  {}",
                    d.kind.label(),
                    d.path,
                    d.trigger,
                    d.detail
                );
            }
            println!(
                "\n{} unapproved change(s). If intended, run `execlock lock` and commit agent.lock.",
                drifts.len()
            );
            Ok(if frozen {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Watch { target, revert } => {
            let ctx = resolve(&target)?;
            if !ctx.lock_path.exists() {
                eprintln!(
                    "execlock: no lockfile at {}; run `execlock lock` first",
                    ctx.lock_path.display()
                );
                return Ok(ExitCode::from(2));
            }
            let lock = Lockfile::read(&ctx.lock_path)?;
            let store = Store::open(&ctx.root)?;
            watch::run(&ctx.root, &reg, &lock, &ctx.lock_path, &store, revert)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn display_rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).display().to_string()
}

fn print_scan(res: &ScanResult) {
    let mut shown = 0;
    for f in res.files.iter().filter(|f| !f.entries.is_empty()) {
        shown += 1;
        println!("{}  [{}]", f.path, f.surface);
        for e in &f.entries {
            println!("    {:<34} {}", e.trigger, e.describe());
        }
    }
    if shown > 0 {
        println!();
    }
    print_findings(&res.findings);
    println!(
        "{} auto-exec entries in {} files.",
        res.entry_count(),
        shown
    );
    if res.unreadable > 0 {
        println!("note: {} paths could not be read.", res.unreadable);
    }
}

fn print_findings(findings: &[Finding]) {
    for f in findings {
        let loc = f.line.map(|l| format!(":{l}")).unwrap_or_default();
        eprintln!("warning: {}{} [{}] {}", f.path, loc, f.rule, f.message);
    }
}
