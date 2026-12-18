use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use execlock::diff::diff;
use execlock::lockfile::Lockfile;
use execlock::model::{Finding, Severity};
use execlock::registry::Registry;
use execlock::scan::{ScanResult, scan};
use execlock::store::Store;
use execlock::watch::WatchOptions;
use execlock::{
    attribution, baseline, ci_init, fsutil, guard, mcp, mcp_pin, notify, protect, review, sarif,
    signatures, signing, watch,
};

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

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Low,
    Medium,
    High,
}

impl From<Level> for Severity {
    fn from(l: Level) -> Self {
        match l {
            Level::Low => Severity::Low,
            Level::Medium => Severity::Medium,
            Level::High => Severity::High,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// List every auto-exec entry and flag suspicious ones
    Scan {
        #[command(flatten)]
        target: Target,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Exit 1 if any finding is at least this severe
        #[arg(long, value_enum)]
        fail_on: Option<Level>,
        /// Only report findings in files changed since this git ref (e.g. origin/main)
        #[arg(long, value_name = "REF")]
        since: Option<String>,
        /// Hide findings recorded in this baseline file
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// Record every current finding in this baseline file and exit 0
        #[arg(long, value_name = "FILE", conflicts_with_all = ["baseline", "fail_on"])]
        write_baseline: Option<PathBuf>,
    },
    /// Approve the current state: write agent.lock and snapshot files for revert
    Lock {
        #[command(flatten)]
        target: Target,
        /// Sign agent.lock with this SSH private key (writes agent.lock.sig)
        #[arg(long, value_name = "KEY")]
        sign: Option<PathBuf>,
        /// Start each approved MCP server to read its tools (may download packages and contact remote servers)
        #[arg(long)]
        mcp_tools: bool,
        /// Seconds to wait for each MCP server with --mcp-tools
        #[arg(long, value_name = "SECS", default_value_t = 10)]
        mcp_timeout: u64,
    },
    /// Fix what can be fixed: pin packages, narrow permissions, remove bad hooks (each edit checked; originals kept in .execlock/)
    Fix {
        #[command(flatten)]
        target: Target,
        /// Apply every fix that is safe to apply without asking
        #[arg(long, conflicts_with = "id")]
        all: bool,
        /// Apply one fix by its id (from the list)
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Show the diff of each fix and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Look up versions and digests in the package registries (npm, PyPI, Docker Hub, GHCR); uses the network
        #[arg(long)]
        online: bool,
        /// Seconds to wait for each registry request with --online
        #[arg(long, value_name = "SECS", default_value_t = 10)]
        timeout: u64,
        /// Apply a fix that needs approval without asking (with --id)
        #[arg(long)]
        yes: bool,
        /// List the fixes as JSON
        #[arg(long)]
        json: bool,
    },
    /// Score the agent attack surface from 0 to 100, with every point lost and how to win it back
    Score {
        #[command(flatten)]
        target: Target,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Also write a shields.io endpoint badge to this file
        #[arg(long, value_name = "FILE")]
        badge: Option<PathBuf>,
    },
    /// Find committed secrets: tokens, keys and passwords in the working tree, staged changes or git history (offline)
    Secrets {
        /// Folder to scan (default: current)
        path: Option<PathBuf>,
        /// Only lines added by the staged changes (for a pre-commit hook)
        #[arg(long, conflicts_with = "history")]
        staged: bool,
        /// Every commit's added lines, each secret reported once with the commit that added it
        #[arg(long)]
        history: bool,
        /// With --history: only commits after this ref
        #[arg(long, value_name = "REF", requires = "history")]
        since: Option<String>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Write SARIF 2.1.0 to this file
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,
        /// Hide secrets recorded in this baseline file
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// Record every current secret (fingerprints only) in this baseline file and exit 0
        #[arg(long, value_name = "FILE", conflicts_with_all = ["baseline", "fail_on"])]
        write_baseline: Option<PathBuf>,
        /// Exit 1 if any secret is at least this severe
        #[arg(long, value_enum, default_value = "medium")]
        fail_on: Level,
    },
    /// Check the project's lockfiles and the packages its agents run against known advisories (OSV)
    #[command(args_conflicts_with_subcommands = true)]
    Deps {
        #[command(subcommand)]
        cmd: Option<DepsCmd>,
        #[command(flatten)]
        args: DepsArgs,
    },
    /// Everything at once: auto-run files, agent.lock drift, committed secrets, dependency advisories and the score
    Audit {
        /// Folder to audit (default: current)
        path: Option<PathBuf>,
        /// Check dependencies against the local advisory database (no network)
        #[arg(long)]
        offline: bool,
        /// Local advisory database folder (default: the user cache folder)
        #[arg(long, value_name = "DIR")]
        db: Option<PathBuf>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Write SARIF 2.1.0 (one run per part) to this file
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,
        /// Exit 1 if any finding, secret or advisory is at least this severe (drift always fails)
        #[arg(long, value_enum, default_value = "medium")]
        fail_on: Level,
    },
    /// Write a CycloneDX 1.6 SBOM: packages, MCP servers and auto-run hooks and tasks (offline)
    Sbom {
        /// Folder to describe (default: current)
        path: Option<PathBuf>,
        /// Write to this file instead of stdout
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Set up execlock in CI
    Ci {
        #[command(subcommand)]
        cmd: CiCmd,
    },
    /// Walk through unapproved changes and approve or reject each one
    Review {
        #[command(flatten)]
        target: Target,
        /// Print the pending changes as JSON instead of prompting
        #[arg(long)]
        json: bool,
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
        /// Require agent.lock to be signed by a key in this OpenSSH allowed_signers file
        #[arg(long, value_name = "FILE")]
        allowed_signers: Option<PathBuf>,
        /// Start each approved MCP server to read its tools (may download packages and contact remote servers)
        #[arg(long)]
        mcp_tools: bool,
        /// Seconds to wait for each MCP server with --mcp-tools
        #[arg(long, value_name = "SECS", default_value_t = 10)]
        mcp_timeout: u64,
    },
    /// Watch surfaces and alert on unapproved changes as they happen
    Watch {
        #[command(flatten)]
        target: Target,
        /// Restore the approved copy (quarantining the changed one) instead of only alerting
        #[arg(long)]
        revert: bool,
        /// Also show a desktop notification for each alert
        #[arg(long)]
        notify: bool,
        /// Require agent.lock to be signed by a key in this allowed_signers file before watching
        #[arg(long, value_name = "FILE")]
        allowed_signers: Option<PathBuf>,
    },
    /// Watch every locked folder on this machine from a background service
    Guard {
        #[command(subcommand)]
        cmd: GuardCmd,
    },
    /// Make approved surface files and agent.lock immutable, blocking writes before they happen
    Protect {
        #[command(flatten)]
        target: Target,
    },
    /// Remove the immutable flag set by `protect`
    Unprotect {
        #[command(flatten)]
        target: Target,
    },
    /// Show which capabilities work on this machine
    Doctor,
    /// Serve read-only scan/verify/check tools to AI agents (MCP over stdio)
    Mcp {
        /// Directory that relative paths resolve against [default: current directory]
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(Args)]
struct DepsArgs {
    /// Folder to check (default: current)
    path: Option<PathBuf>,
    /// Use the local advisory database instead of the OSV API (no network)
    #[arg(long)]
    offline: bool,
    /// Local advisory database folder (default: the user cache folder)
    #[arg(long, value_name = "DIR")]
    db: Option<PathBuf>,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Write SARIF 2.1.0 to this file
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,
    /// Exit 1 if any advisory is at least this severe
    #[arg(long, value_enum, default_value = "medium")]
    fail_on: Level,
}

#[derive(Subcommand)]
enum DepsCmd {
    /// Download OSV's advisory exports for offline use with `deps --offline`
    UpdateDb {
        /// Ecosystems to download (repeatable; default: all six)
        #[arg(long, value_name = "NAME")]
        ecosystem: Vec<execlock::deps::Ecosystem>,
        /// Database folder (default: the user cache folder)
        #[arg(long, value_name = "DIR")]
        db: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CiCmd {
    /// Write a GitHub Actions workflow (or GitLab job) that runs verify and scan
    Init {
        /// Repository root [default: current directory]
        path: Option<PathBuf>,
        /// Print a GitLab CI job instead of writing a GitHub workflow
        #[arg(long)]
        gitlab: bool,
        /// With --gitlab, append the job to .gitlab-ci.yml
        #[arg(long, requires = "gitlab")]
        write: bool,
        /// Replace an existing .github/workflows/execlock.yml
        #[arg(long)]
        force: bool,
        /// Commit on a new branch, push, and open a pull request with gh (uses the network)
        #[arg(long, conflicts_with = "gitlab")]
        pr: bool,
    },
}

#[derive(Subcommand)]
enum GuardCmd {
    /// Add a folder with an agent.lock [default: current directory]
    Add {
        path: Option<PathBuf>,
        /// Also add every folder under your home directory that has an agent.lock
        #[arg(long)]
        discover: bool,
    },
    /// Stop guarding a folder
    Remove { path: PathBuf },
    /// List guarded folders
    List,
    /// Show unapproved changes and the last event for each guarded folder
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Start the guard at login (LaunchAgent, systemd user unit, or Task Scheduler)
    Install {
        /// Restore approved copies instead of only alerting
        #[arg(long)]
        revert: bool,
    },
    /// Stop the guard and remove it from login
    Uninstall,
    /// Run the guard in the foreground (what the service runs)
    Run,
}

struct Ctx {
    root: PathBuf,
    lock_path: PathBuf,
}

fn resolve(t: &Target) -> Result<Ctx> {
    let (root, home) = if t.home {
        (
            home_dir().context("cannot find your home directory (HOME / USERPROFILE)")?,
            true,
        )
    } else {
        (t.path.clone().unwrap_or_else(|| PathBuf::from(".")), false)
    };
    // dunce: plain paths on Windows (no \\?\ prefix), so watcher events match the root.
    let root =
        dunce::canonicalize(&root).with_context(|| format!("cannot open {}", root.display()))?;
    let lock_path = match &t.lockfile {
        Some(p) => p.clone(),
        None if home => root.join(".config/execlock/agent.lock"),
        None => root.join("agent.lock"),
    };
    Ok(Ctx { root, lock_path })
}

/// Scan, snapshot every surface file for revert, and write agent.lock.
fn write_lock(ctx: &Ctx, reg: &Registry, mcp_timeout: Option<Duration>) -> Result<()> {
    if ctx.lock_path.exists() && protect::is_protected(&ctx.lock_path).unwrap_or(false) {
        bail!(
            "{} is protected; run `execlock unprotect` first",
            ctx.lock_path.display()
        );
    }
    let res = scan(&ctx.root, reg)?;
    let store = Store::open(&ctx.root)?;
    for f in &res.files {
        if let Ok(bytes) = execlock::scan::record_bytes(&ctx.root, &ctx.root.join(&f.path)) {
            store.put(&bytes)?;
        }
    }
    print_findings(&res.findings);
    let entries = res.entry_count();
    let files = res.files.len();
    let mut lock = Lockfile::new(res.files);
    match mcp_timeout {
        Some(t) => {
            let (sets, skipped) =
                mcp_pin::probe_files(&ctx.root, reg, &lock.files, None, t, &mut |s| {
                    eprintln!("execlock: starting MCP server {s}")
                });
            print_skipped(&skipped);
            println!(
                "Pinned {} from {}.",
                plural(sets.iter().map(|s| s.tools.len()).sum(), "tool", "tools"),
                plural(sets.len(), "MCP server", "MCP servers")
            );
            let mut sets = sets;
            // A server that could not be reached this time keeps its old pin, as
            // long as its config is unchanged: a timeout must not erase a pin.
            if let Ok(old) = Lockfile::read(&ctx.lock_path) {
                let kept: Vec<_> = mcp_pin::carry_forward(&old, &lock.files)
                    .into_iter()
                    .filter(|t| {
                        skipped
                            .iter()
                            .any(|s| s.path == t.path && s.trigger == t.trigger)
                    })
                    .collect();
                if !kept.is_empty() {
                    println!(
                        "Kept the previous pins for {} that could not be checked.",
                        plural(kept.len(), "MCP server", "MCP servers")
                    );
                    sets.extend(kept);
                }
            }
            lock.mcp_tools = sets;
        }
        None => {
            if let Ok(old) = Lockfile::read(&ctx.lock_path) {
                lock.mcp_tools = mcp_pin::carry_forward(&old, &lock.files);
                let dropped = old.mcp_tools.len() - lock.mcp_tools.len();
                if dropped > 0 {
                    println!(
                        "Dropped tool pins for {} whose config changed; re-pin with `execlock lock --mcp-tools`.",
                        plural(dropped, "MCP server", "MCP servers")
                    );
                }
            }
        }
    }
    lock.write(&ctx.lock_path)?;
    println!(
        "Locked {} across {} -> {}",
        plural(entries, "auto-exec entry", "auto-exec entries"),
        plural(files, "file", "files"),
        ctx.lock_path.display()
    );
    guard_hint(&ctx.root);
    Ok(())
}

/// A running guard loaded the old agent.lock and never reloads it (so malware
/// cannot approve itself). Tell the user how to hand it the new one.
fn guard_hint(root: &Path) {
    let Ok(cfg_path) = guard::config_path() else {
        return;
    };
    let Ok(cfg) = guard::GuardConfig::load(&cfg_path) else {
        return;
    };
    let here = dunce::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if cfg.repos.contains(&here) {
        println!(
            "This folder is guarded: run `execlock guard install` to restart the guard with the new agent.lock."
        );
    }
}

fn guard_cmd(cmd: GuardCmd, reg: &Registry) -> Result<ExitCode> {
    let cfg_path = guard::config_path()?;
    let mut cfg = guard::GuardConfig::load(&cfg_path)?;
    let service = guard::service::ServiceKind::current();
    match cmd {
        GuardCmd::Add { path, discover } => {
            let mut added = Vec::new();
            if discover {
                let home = home_dir().context("cannot find your home directory")?;
                for p in guard::discover(&home) {
                    if guard::add(&mut cfg, &p)? {
                        added.push(p);
                    }
                }
            }
            if path.is_some() || !discover {
                let p = path.unwrap_or_else(|| PathBuf::from("."));
                if guard::add(&mut cfg, &p)? {
                    added.push(dunce::canonicalize(&p)?);
                }
            }
            cfg.save(&cfg_path)?;
            for p in &added {
                println!("Guarding {}", p.display());
            }
            if added.is_empty() {
                println!("Nothing new to guard.");
            }
            if service
                .is_some_and(|k| home_dir().is_some_and(|h| guard::service::is_installed(k, &h)))
            {
                println!("Restart the guard to pick this up: execlock guard install");
            } else {
                println!("Start it at login with: execlock guard install");
            }
        }
        GuardCmd::Remove { path } => {
            if !guard::remove(&mut cfg, &path) {
                bail!("{} is not guarded", path.display());
            }
            cfg.save(&cfg_path)?;
            println!("Stopped guarding {}", path.display());
        }
        GuardCmd::List => {
            if cfg.repos.is_empty() {
                println!("No folders are guarded. Add one with: execlock guard add <path>");
            }
            for r in &cfg.repos {
                println!("{}", r.display());
            }
        }
        GuardCmd::Status { json } => {
            let st = guard::status(&cfg, reg);
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
                return Ok(ExitCode::SUCCESS);
            }
            match (service, home_dir()) {
                (Some(k), Some(h)) => println!(
                    "Service: {} ({})",
                    if guard::service::is_installed(k, &h) {
                        "installed"
                    } else {
                        "not installed"
                    },
                    k.name()
                ),
                _ => println!("Service: not supported on this OS"),
            }
            if st.is_empty() {
                println!("No folders are guarded.");
            }
            for r in st {
                let drift = match (r.drift, &r.error) {
                    (Some(0), _) => "clean".to_string(),
                    (Some(n), _) => format!(
                        "{n} unapproved {}",
                        if n == 1 { "change" } else { "changes" }
                    ),
                    (None, Some(e)) => format!("error: {e}"),
                    (None, None) => "unknown".into(),
                };
                let last = r
                    .last_event
                    .map(|e| format!(", last event: {} {}", e.event, e.path.unwrap_or_default()))
                    .unwrap_or_default();
                println!("{}  {drift}{last}", r.path.display());
            }
        }
        GuardCmd::Install { revert } => {
            let kind = service.context("guard install is not supported on this OS")?;
            if cfg.repos.is_empty() {
                bail!("no folders are guarded yet; run `execlock guard add <path>` first");
            }
            cfg.revert = revert;
            cfg.save(&cfg_path)?;
            let home = home_dir().context("cannot find your home directory")?;
            let exe = guard::service::stable_exe(&std::env::current_exe()?);
            let path = guard::service::install(kind, &exe, &home)?;
            println!(
                "Installed {} at {} (revert {}). It starts at login and is running now.",
                kind.name(),
                path.display(),
                if revert { "on" } else { "off" }
            );
        }
        GuardCmd::Uninstall => {
            let kind = service.context("guard is not supported on this OS")?;
            let home = home_dir().context("cannot find your home directory")?;
            let path = guard::service::uninstall(kind, &home)?;
            println!("Removed {}", path.display());
        }
        GuardCmd::Run => {
            if cfg.repos.is_empty() {
                // Exit cleanly: a service manager restarts only failures.
                eprintln!("execlock: no folders are guarded; run `execlock guard add <path>`");
                return Ok(ExitCode::SUCCESS);
            }
            let (roots, warnings) = guard::load_roots(&cfg);
            for w in warnings {
                eprintln!("execlock: skipping {w}");
            }
            if roots.is_empty() {
                eprintln!("execlock: no guarded folder could be loaded");
                return Ok(ExitCode::from(2));
            }
            watch::watch_roots(
                roots,
                reg,
                WatchOptions {
                    revert: cfg.revert,
                    notify: true,
                },
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn require_lock(ctx: &Ctx) -> Result<Option<Lockfile>> {
    Ok(require_lock_bytes(ctx)?.map(|(lock, _)| lock))
}

/// The lockfile and the exact bytes it was parsed from, so a signature check
/// covers what is enforced (no window to swap the file between check and parse).
fn require_lock_bytes(ctx: &Ctx) -> Result<Option<(Lockfile, Vec<u8>)>> {
    if !ctx.lock_path.exists() {
        eprintln!(
            "execlock: no lockfile at {}; run `execlock lock` first",
            ctx.lock_path.display()
        );
        return Ok(None);
    }
    let bytes =
        fs::read(&ctx.lock_path).with_context(|| format!("reading {}", ctx.lock_path.display()))?;
    let lock =
        Lockfile::parse(&bytes).with_context(|| format!("parsing {}", ctx.lock_path.display()))?;
    Ok(Some((lock, bytes)))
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
        Cmd::Scan {
            target,
            json,
            fail_on,
            since,
            baseline,
            write_baseline,
        } => {
            let ctx = resolve(&target)?;
            let mut res = scan(&ctx.root, &reg)?;
            if let Some(r) = &since {
                let changed: std::collections::HashSet<String> =
                    baseline::changed_paths(&ctx.root, r)?.into_iter().collect();
                res.findings.retain(|f| changed.contains(&f.path));
            }
            if let Some(out) = &write_baseline {
                let b = baseline::Baseline::from_findings(&res.findings);
                fsutil::atomic_write(out, b.to_json().as_bytes(), false)
                    .with_context(|| format!("writing {}", out.display()))?;
                println!(
                    "Recorded {} in {}",
                    plural(b.findings.len(), "finding", "findings"),
                    out.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            let mut suppressed = 0;
            if let Some(path) = &baseline {
                let text = fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let b = baseline::Baseline::parse(&text)
                    .with_context(|| format!("parsing {}", path.display()))?;
                let (kept, n) = baseline::filter(std::mem::take(&mut res.findings), &b);
                res.findings = kept;
                suppressed = n;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                print_scan(&res);
                if suppressed > 0 {
                    println!(
                        "{} suppressed by baseline.",
                        plural(suppressed, "finding", "findings")
                    );
                }
            }
            let failed = fail_on.is_some_and(|lvl| {
                let min: Severity = lvl.into();
                res.findings.iter().any(|f| f.severity >= min)
            });
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Ci {
            cmd:
                CiCmd::Init {
                    path,
                    gitlab,
                    write,
                    force,
                    pr,
                },
        } => {
            let ctx = resolve(&Target {
                path,
                home: false,
                lockfile: None,
            })?;
            let mut files = Vec::new();
            if !ctx.lock_path.exists() {
                write_lock(&ctx, &reg, None)?;
                files.push("agent.lock".to_string());
            }
            if gitlab {
                if write {
                    let p = ci_init::write_gitlab(&ctx.root)?;
                    println!("Added the execlock job to {}", display_rel(&ctx.root, &p));
                    files.push(".gitlab-ci.yml".into());
                } else {
                    print!("{}", ci_init::gitlab_job(&ci_init::current_tag()));
                    return Ok(ExitCode::SUCCESS);
                }
            } else {
                let p = ci_init::write_workflow(&ctx.root, force)?;
                println!("Wrote {}", display_rel(&ctx.root, &p));
                files.push(ci_init::WORKFLOW_PATH.into());
            }
            if pr {
                let url = ci_init::open_pr(&ctx.root, &files)?;
                println!("Opened {url}");
            } else {
                println!(
                    "Next: review agent.lock, then commit:\n  git add {}\n  git commit -m \"Add execlock CI check\"",
                    files.join(" ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Lock {
            target,
            sign,
            mcp_tools,
            mcp_timeout,
        } => {
            let ctx = resolve(&target)?;
            write_lock(
                &ctx,
                &reg,
                mcp_tools.then(|| Duration::from_secs(mcp_timeout)),
            )?;
            match sign {
                Some(key) => {
                    let sig = signing::sign(&ctx.lock_path, &key)?;
                    println!("Signed -> {}", sig.display());
                }
                None => {
                    // An old signature no longer matches the new lockfile.
                    let sig = signing::sig_path(&ctx.lock_path);
                    if sig.exists() {
                        fs::remove_file(&sig)?;
                        println!(
                            "Removed stale {}; re-run with --sign to sign.",
                            sig.display()
                        );
                    }
                }
            }
            println!(
                "Review it, then commit it. Local snapshots for revert are in .execlock/ (git-ignored)."
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Fix {
            target,
            all,
            id,
            dry_run,
            online,
            timeout,
            yes,
            json,
        } => {
            let ctx = resolve(&target)?;
            fix_cmd(
                &ctx,
                &reg,
                FixArgs {
                    all,
                    id,
                    dry_run,
                    online,
                    timeout,
                    yes,
                    json,
                },
            )
        }
        Cmd::Score {
            target,
            json,
            badge,
        } => {
            let ctx = resolve(&target)?;
            let scope = if target.home {
                execlock::score::Scope::Home
            } else {
                execlock::score::Scope::Repo
            };
            let s = execlock::score::score_with_lock(&ctx.root, &reg, scope, &ctx.lock_path)?;
            if let Some(path) = &badge {
                let text = serde_json::to_string_pretty(&execlock::score::badge_json(&s))? + "\n";
                std::fs::write(path, text)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!("Agent surface score: {}/100", s.value);
                for d in &s.deductions {
                    let fix = d
                        .fix
                        .as_deref()
                        .map(|f| format!("  → {f}"))
                        .unwrap_or_default();
                    println!("  -{:<3} {}{fix}", d.points, d.what);
                }
                for n in &s.notes {
                    println!("  note: {n}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Secrets {
            path,
            staged,
            history,
            since,
            json,
            sarif,
            baseline,
            write_baseline,
            fail_on,
        } => secrets_cmd(
            path.unwrap_or_else(|| PathBuf::from(".")),
            staged,
            history,
            since.as_deref(),
            json,
            sarif,
            baseline,
            write_baseline,
            fail_on.into(),
        ),
        Cmd::Deps {
            cmd: Some(DepsCmd::UpdateDb { ecosystem, db }),
            ..
        } => {
            let db = db_dir(db)?;
            let ecos = if ecosystem.is_empty() {
                execlock::deps::Ecosystem::ALL.to_vec()
            } else {
                ecosystem
            };
            let base = std::env::var("EXECLOCK_OSV_DB_URL")
                .unwrap_or_else(|_| execlock::deps::osv::DEFAULT_DB_URL.into());
            for (eco, n) in execlock::deps::osv::update_db(
                &db,
                &ecos,
                &base,
                std::time::Duration::from_secs(600),
            )? {
                println!("{:<10} {n} advisories", eco.osv_name());
            }
            println!("Saved in {}", db.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Deps { cmd: None, args } => deps_cmd(args, &reg),
        Cmd::Audit {
            path,
            offline,
            db,
            json,
            sarif,
            fail_on,
        } => audit_cmd(path, offline, db, json, sarif, fail_on.into(), &reg),
        Cmd::Sbom { path, output } => {
            let root = path.unwrap_or_else(|| PathBuf::from("."));
            let root = dunce::canonicalize(&root)
                .with_context(|| format!("cannot open {}", root.display()))?;
            let (mut pkgs, skipped) = execlock::deps::discover(&root);
            pkgs.extend(execlock::deps::agent_packages(&root, &reg));
            let lock_path = root.join("agent.lock");
            let lock = if lock_path.exists() {
                Some(Lockfile::read(&lock_path)?)
            } else {
                None
            };
            let bom = execlock::sbom::render(&root, &reg, &pkgs, lock.as_ref());
            let text = serde_json::to_string_pretty(&bom)? + "\n";
            match output {
                Some(p) => {
                    fs::write(&p, text).with_context(|| format!("writing {}", p.display()))?;
                    let n = |k: &str| bom[k].as_array().map_or(0, Vec::len);
                    eprintln!(
                        "Wrote {} ({} components, {} services).",
                        p.display(),
                        n("components"),
                        n("services")
                    );
                }
                None => print!("{text}"),
            }
            for s in &skipped {
                eprintln!("skipped {}: {}", s.path, s.reason);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Review { target, json } => {
            let ctx = resolve(&target)?;
            let Some(mut lock) = require_lock(&ctx)? else {
                return Ok(ExitCode::from(2));
            };
            let pending = review::pending(&ctx.root, &reg, &lock)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pending)?);
                return Ok(ExitCode::SUCCESS);
            }
            if pending.is_empty() {
                println!("Nothing to review: everything matches agent.lock.");
                return Ok(ExitCode::SUCCESS);
            }
            use std::io::IsTerminal;
            if !std::io::stdin().is_terminal() {
                eprintln!(
                    "execlock: review needs a terminal; use `execlock verify` or `execlock lock`"
                );
                return Ok(ExitCode::from(2));
            }
            if protect::is_protected(&ctx.lock_path).unwrap_or(false) {
                bail!(
                    "{} is protected; run `execlock unprotect` first",
                    ctx.lock_path.display()
                );
            }
            let store = Store::open(&ctx.root)?;
            let stdin = std::io::stdin();
            let summary = review::run_interactive(
                &mut stdin.lock(),
                &mut std::io::stdout(),
                &ctx.root,
                &mut lock,
                &ctx.lock_path,
                &store,
                &pending,
            )?;
            if summary.lock_changed() {
                lock.write(&ctx.lock_path)?;
                let sig = signing::sig_path(&ctx.lock_path);
                if sig.exists() {
                    fs::remove_file(&sig)?;
                    println!(
                        "Removed stale {}; re-sign with `execlock lock --sign`.",
                        sig.display()
                    );
                }
                guard_hint(&ctx.root);
            }
            println!(
                "Approved {}, restored {}, quarantined {}, skipped {}, left for hand edits {}, not changed {}.",
                summary.approved,
                summary.restored,
                summary.quarantined,
                summary.skipped,
                summary.mixed,
                summary.refused
            );
            if summary.lock_changed() {
                println!("agent.lock updated. Review the diff, then commit it.");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            target,
            frozen,
            sarif: sarif_out,
            allowed_signers,
            mcp_tools,
            mcp_timeout,
        } => {
            let ctx = resolve(&target)?;
            let Some((lock, lock_bytes)) = require_lock_bytes(&ctx)? else {
                return Ok(ExitCode::from(2));
            };
            if let Some(allowed) = allowed_signers {
                match signing::verify(&ctx.lock_path, &lock_bytes, &allowed) {
                    Ok(who) => println!("Signature OK: agent.lock approved by {who}"),
                    Err(e) => {
                        println!("SIGNATURE FAILED: {e:#}");
                        return Ok(ExitCode::from(1));
                    }
                }
            }
            let res = scan(&ctx.root, &reg)?;
            let mut drifts = diff(&lock, &res.files);
            let mut unchecked = 0;
            if mcp_tools {
                if lock.mcp_tools.is_empty() {
                    println!(
                        "note: agent.lock has no MCP tool pins; create them with `execlock lock --mcp-tools`."
                    );
                } else {
                    let (sets, skipped) = mcp_pin::probe_files(
                        &ctx.root,
                        &reg,
                        &res.files,
                        Some(&lock),
                        Duration::from_secs(mcp_timeout),
                        &mut |s| eprintln!("execlock: starting MCP server {s}"),
                    );
                    print_skipped(&skipped);
                    unchecked = skipped.len();
                    // A pinned server that was skipped is not compared: keep its
                    // pin out of the diff so it is not reported as removed tools.
                    let compared: Vec<_> = lock
                        .mcp_tools
                        .iter()
                        .filter(|t| {
                            !skipped
                                .iter()
                                .any(|s| s.path == t.path && s.trigger == t.trigger)
                        })
                        .cloned()
                        .collect();
                    drifts.extend(mcp_pin::diff_tools(&compared, &sets));
                }
            }
            if let Some(path) = sarif_out {
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&sarif::render(&drifts, &res.findings))?,
                )
                .with_context(|| format!("writing {}", path.display()))?;
            }
            print_findings(&res.findings);
            let not_checked = if unchecked > 0 {
                format!(
                    "; {} not checked",
                    plural(unchecked, "MCP server", "MCP servers")
                )
            } else {
                String::new()
            };
            if drifts.is_empty() {
                println!(
                    "OK: matches {} ({}{not_checked})",
                    display_rel(&ctx.root, &ctx.lock_path),
                    plural(lock.entry_count(), "entry", "entries")
                );
                return Ok(ExitCode::SUCCESS);
            }
            if unchecked > 0 {
                println!("{}", not_checked.trim_start_matches("; "));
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
                "\n{}. If intended, run `execlock lock` and commit agent.lock.",
                plural(drifts.len(), "unapproved change", "unapproved changes")
            );
            Ok(if frozen {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Watch {
            target,
            revert,
            notify,
            allowed_signers,
        } => {
            let ctx = resolve(&target)?;
            let Some((lock, lock_bytes)) = require_lock_bytes(&ctx)? else {
                return Ok(ExitCode::from(2));
            };
            if let Some(allowed) = allowed_signers {
                let who = signing::verify(&ctx.lock_path, &lock_bytes, &allowed)
                    .context("refusing to watch with an untrusted lockfile")?;
                eprintln!("execlock: agent.lock approved by {who}");
            }
            let store = Store::open(&ctx.root)?;
            watch::run(
                &ctx.root,
                &reg,
                &lock,
                &ctx.lock_path,
                store,
                WatchOptions { revert, notify },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Guard { cmd } => guard_cmd(cmd, &reg),
        Cmd::Protect { target } => set_protection(&target, true),
        Cmd::Unprotect { target } => set_protection(&target, false),
        Cmd::Doctor => {
            doctor();
            if let Ok(here) = std::env::current_dir()
                && let Ok(s) = execlock::score::score(&here, &reg, execlock::score::Scope::Repo)
            {
                println!(
                    "  agent surface score here: {}/100 (`execlock score` for details)",
                    s.value
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Mcp { root } => {
            let cwd = match root {
                Some(r) => r,
                None => std::env::current_dir().context("reading the current directory")?,
            };
            let cwd = dunce::canonicalize(&cwd)
                .with_context(|| format!("cannot open {}", cwd.display()))?;
            let stdin = std::io::stdin();
            mcp::serve(stdin.lock(), std::io::stdout().lock(), cwd)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Protect: every locked file that has executable entries, plus agent.lock and its
/// signature. Unprotect: every locked file, plus agent.lock and its signature.
fn set_protection(target: &Target, on: bool) -> Result<ExitCode> {
    if let Err(why) = protect::availability() {
        eprintln!("execlock: protect mode unavailable: {why}");
        return Ok(ExitCode::from(2));
    }
    let ctx = resolve(target)?;
    let Some(lock) = require_lock(&ctx)? else {
        return Ok(ExitCode::from(2));
    };
    let mut paths: Vec<PathBuf> = lock
        .files
        .iter()
        .filter(|f| !on || !f.entries.is_empty())
        .map(|f| ctx.root.join(&f.path))
        .collect();
    paths.push(ctx.lock_path.clone());
    paths.push(signing::sig_path(&ctx.lock_path));

    let mut changed = 0;
    let mut failed = 0;
    for p in &paths {
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue; // not there: nothing to protect
        };
        // The flag would land on the link, not the file it points to, so a write
        // through the link would still succeed. Refuse rather than report success.
        if meta.file_type().is_symlink() {
            failed += 1;
            eprintln!(
                "execlock: {} is a symlink; not protected (protect its target directly)",
                display_rel(&ctx.root, p)
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        // Lockfile paths are validated on read; also refuse anything that resolves
        // outside the root through a symlinked directory.
        let is_lock_file = *p == ctx.lock_path || *p == signing::sig_path(&ctx.lock_path);
        if !is_lock_file && !dunce::canonicalize(p).is_ok_and(|c| c.starts_with(&ctx.root)) {
            failed += 1;
            eprintln!(
                "execlock: {} resolves outside {}; not protected",
                display_rel(&ctx.root, p),
                ctx.root.display()
            );
            continue;
        }
        match protect::set(p, on) {
            Ok(true) => {
                changed += 1;
                println!(
                    "{}  {}",
                    if on { "protected  " } else { "unprotected" },
                    display_rel(&ctx.root, p)
                );
            }
            Ok(false) => {}
            Err(e) => {
                failed += 1;
                eprintln!("execlock: {e:#}");
            }
        }
    }
    if on {
        println!(
            "\n{} now immutable. Tools that edit them will fail until you run `execlock unprotect`.",
            plural(changed, "file is", "files are")
        );
    } else {
        println!("\n{} unprotected.", plural(changed, "file", "files"));
    }
    Ok(if failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn doctor() {
    let line = |ok: bool, name: &str, detail: &str| {
        println!(
            "  [{}] {:<24} {}",
            if ok { "ok" } else { "--" },
            name,
            detail
        );
    };
    println!(
        "execlock {} ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    line(true, "scan / lock / verify", "available");
    line(true, "watch", "available (filesystem events)");
    match attribution::availability() {
        Ok(()) => line(true, "process attribution", "available (fanotify)"),
        Err(why) => line(false, "process attribution", &why),
    }
    match protect::availability() {
        Ok(()) => line(true, "protect mode", "available"),
        Err(why) => line(false, "protect mode", &why),
    }
    match notify::availability() {
        Ok(prog) => line(true, "desktop notifications", &format!("via {prog}")),
        Err(why) => line(false, "desktop notifications", &why),
    }
    match (guard::service::ServiceKind::current(), home_dir()) {
        (Some(k), Some(h)) if guard::service::is_installed(k, &h) => {
            line(true, "guard service", &format!("installed ({})", k.name()))
        }
        (Some(k), _) => line(
            false,
            "guard service",
            &format!("not installed ({}; `execlock guard install`)", k.name()),
        ),
        _ => line(false, "guard service", "not supported on this OS"),
    }
    match ssh_version() {
        Some((v, true)) => line(true, "lockfile signing", &format!("ssh-keygen ({v})")),
        Some((v, false)) => line(
            false,
            "lockfile signing",
            &format!("{v} is older than OpenSSH 8.0"),
        ),
        None => line(false, "lockfile signing", "ssh-keygen not found"),
    }
    if let Ok(n) = fs::read_to_string("/proc/sys/fs/inotify/max_user_watches") {
        line(
            true,
            "inotify watch limit",
            &format!(
                "{} (raise fs.inotify.max_user_watches for large --home trees)",
                n.trim()
            ),
        );
    }
    println!(
        "  {} suspicious-pattern signatures loaded",
        signatures::builtin().all().len()
    );
}

/// `ssh -V` prints e.g. "OpenSSH_9.8p1, LibreSSL 3.3.6" to stderr. Returns the version
/// string and whether it is at least 8.0 (needed for `ssh-keygen -Y`).
fn ssh_version() -> Option<(String, bool)> {
    let out = Command::new("ssh").arg("-V").output().ok()?;
    let text =
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    let v = text
        .split([',', ' '])
        .find(|t| t.contains("OpenSSH_"))?
        .trim()
        .to_string();
    let num = v.split('_').nth(1)?;
    let major: u32 = num.split('.').next()?.parse().ok()?;
    Some((v, major >= 8))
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
        "{} in {}.",
        plural(res.entry_count(), "auto-exec entry", "auto-exec entries"),
        plural(shown, "file", "files")
    );
    let suspicious = res
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .count();
    if suspicious > 0 {
        println!(
            "{} at medium or high severity: review {} above.",
            plural(suspicious, "finding", "findings"),
            if suspicious == 1 { "it" } else { "them" }
        );
    }
    if res.unreadable > 0 {
        println!("note: {} paths could not be read.", res.unreadable);
    }
}

fn print_skipped(skipped: &[mcp_pin::Skipped]) {
    for s in skipped {
        println!("SKIPPED  {}  {}  {}", s.path, s.trigger, s.reason);
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn print_findings(findings: &[Finding]) {
    // Most severe first; the sort is stable, so file order holds within a level.
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in sorted {
        let loc = f.line.map(|l| format!(":{l}")).unwrap_or_default();
        eprintln!(
            "{}: {}{} [{}] {}",
            f.severity.label(),
            f.path,
            loc,
            f.rule,
            f.message
        );
    }
}

struct FixArgs {
    all: bool,
    id: Option<String>,
    dry_run: bool,
    online: bool,
    timeout: u64,
    yes: bool,
    json: bool,
}

/// Registries for `fix --online`; each can be pointed at a mirror with an
/// `EXECLOCK_REGISTRY_*` variable (HTTPS, or plain HTTP to this machine).
fn registries() -> Result<execlock::fix::resolve::Registries> {
    let mut r = execlock::fix::resolve::Registries::default();
    for (var, slot) in [
        ("EXECLOCK_REGISTRY_NPM", &mut r.npm),
        ("EXECLOCK_REGISTRY_PYPI", &mut r.pypi),
        ("EXECLOCK_REGISTRY_DOCKER_AUTH", &mut r.docker_auth),
        ("EXECLOCK_REGISTRY_DOCKER", &mut r.docker),
        ("EXECLOCK_REGISTRY_GHCR", &mut r.ghcr),
    ] {
        if let Ok(v) = std::env::var(var) {
            if !execlock::net::allowed_url(&v) {
                bail!("{var} must be an https:// URL (or http:// to localhost)");
            }
            *slot = v.trim_end_matches('/').to_string();
        }
    }
    Ok(r)
}

fn fix_cmd(ctx: &Ctx, reg: &Registry, a: FixArgs) -> Result<ExitCode> {
    use execlock::fix::catalogue::{Action, Tier, catalogue};
    use execlock::fix::engine::{ApplyOpts, Outcome, apply};
    use std::io::IsTerminal;

    let res = scan(&ctx.root, reg)?;
    let has_lock = ctx.lock_path.exists();
    let fixes = catalogue(&ctx.root, reg, &res, has_lock);
    if !a.all && a.id.is_none() {
        if a.json {
            let list: Vec<_> = fixes
                .iter()
                .map(|f| serde_json::json!({"id": f.id, "path": f.path, "rule": f.rule, "tier": f.tier, "title": f.title, "manual_steps": f.manual_steps}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&list)?);
            return Ok(ExitCode::SUCCESS);
        }
        if fixes.is_empty() {
            println!("Nothing to fix.");
            return Ok(ExitCode::SUCCESS);
        }
        for (tier, heading) in [
            (Tier::AutoSafe, "Safe to apply (fix --all):"),
            (Tier::Approval, "Needs your approval (fix --id <ID>):"),
            (Tier::Manual, "Do these by hand:"),
        ] {
            let group: Vec<_> = fixes.iter().filter(|f| f.tier == tier).collect();
            if group.is_empty() {
                continue;
            }
            println!("{heading}");
            for f in group {
                println!("  {}  {}", f.id, f.title);
                if let Some(steps) = &f.manual_steps {
                    println!("      {steps}");
                }
            }
            println!();
        }
        println!("Nothing was changed. Add --dry-run to see each diff first.");
        return Ok(ExitCode::SUCCESS);
    }

    let mut selected: Vec<_> = match &a.id {
        Some(id) => {
            let Some(f) = fixes.iter().find(|f| &f.id == id) else {
                eprintln!("execlock: no fix with id `{id}`; run `execlock fix` to list them");
                return Ok(ExitCode::from(2));
            };
            if f.tier == Tier::Approval && !a.yes && !a.dry_run {
                if !std::io::stdin().is_terminal() {
                    eprintln!(
                        "execlock: this fix needs your approval; rerun with --yes to apply it"
                    );
                    return Ok(ExitCode::from(2));
                }
                print!("{}\nApply it? [y/N] ", f.title);
                std::io::Write::flush(&mut std::io::stdout())?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if !matches!(answer.trim(), "y" | "Y" | "yes") {
                    println!("Not applied.");
                    return Ok(ExitCode::SUCCESS);
                }
            }
            vec![f.clone()]
        }
        None => fixes
            .iter()
            .filter(|f| f.tier == Tier::AutoSafe)
            .cloned()
            .collect(),
    };
    // Create agent.lock last, so it approves the fixed files.
    selected.sort_by_key(|f| matches!(f.action, Action::CreateLock));
    let opts = ApplyOpts {
        dry_run: a.dry_run,
        online: if a.online { Some(registries()?) } else { None },
        timeout: Duration::from_secs(a.timeout),
    };
    let (mut changed, mut failed) = (0, 0);
    for f in &selected {
        if f.action == Action::CreateLock {
            if a.dry_run {
                println!("WOULD FIX  {}  {}", f.id, f.title);
            } else {
                write_lock(ctx, reg, None)?;
                println!("FIXED      {}  {}", f.id, f.title);
            }
            continue;
        }
        match apply(&ctx.root, reg, f, &opts) {
            Outcome::Applied { change, .. } => {
                changed += 1;
                println!("FIXED      {}  {}  ({change})", f.id, f.title);
            }
            Outcome::WouldApply { diff, change } => {
                println!("WOULD FIX  {}  {}  ({change})", f.id, f.title);
                print!("{diff}");
            }
            Outcome::Refused(r) => {
                failed += 1;
                println!("REFUSED    {}  {r}", f.id);
            }
            Outcome::RolledBack(r) => {
                failed += 1;
                println!("ROLLED BACK {}  {r} (file restored)", f.id);
            }
            Outcome::RestoreFailed(r) => {
                failed += 1;
                println!("RESTORE FAILED {}  {r}", f.id);
            }
        }
    }
    if selected.is_empty() {
        println!("Nothing safe to apply automatically. Run `execlock fix` to see the rest.");
    }
    if changed > 0 && has_lock {
        println!("agent.lock now differs from these files; review with `execlock review`.");
        guard_hint(&ctx.root);
    }
    Ok(if failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[allow(clippy::too_many_arguments)]
fn secrets_cmd(
    root: PathBuf,
    staged: bool,
    history: bool,
    since: Option<&str>,
    json: bool,
    sarif: Option<PathBuf>,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    fail_on: Severity,
) -> Result<ExitCode> {
    use execlock::baseline::{Baseline, BaselineItem};
    use execlock::secrets::sources;

    let root =
        dunce::canonicalize(&root).with_context(|| format!("cannot open {}", root.display()))?;
    let found = if staged {
        sources::scan_staged(&root)?
    } else if history {
        sources::scan_history(&root, since)?
    } else {
        sources::scan_tree(&root)?
    };
    if let Some(path) = write_baseline {
        let mut items: Vec<BaselineItem> = found
            .iter()
            .map(|f| BaselineItem {
                path: f.path.clone(),
                rule: f.rule.clone(),
                fingerprint: f.fingerprint.clone(),
            })
            .collect();
        items.sort_by(|a, b| {
            (&a.path, &a.rule, &a.fingerprint).cmp(&(&b.path, &b.rule, &b.fingerprint))
        });
        items.dedup();
        let b = Baseline {
            version: 1,
            findings: items,
        };
        fs::write(&path, b.to_json()).with_context(|| format!("writing {}", path.display()))?;
        println!(
            "Recorded {} secret(s) in {} (fingerprints only).",
            b.findings.len(),
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let (found, hidden) = match &baseline {
        Some(p) => {
            let b = Baseline::parse(
                &fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
            )?;
            let known: std::collections::HashSet<&str> =
                b.findings.iter().map(|i| i.fingerprint.as_str()).collect();
            let before = found.len();
            let kept: Vec<_> = found
                .into_iter()
                .filter(|f| !known.contains(f.fingerprint.as_str()))
                .collect();
            let hidden = before - kept.len();
            (kept, hidden)
        }
        None => (found, 0),
    };
    if let Some(p) = &sarif {
        let text = serde_json::to_string_pretty(&execlock::sarif::render_secrets(&found))? + "\n";
        fs::write(p, text).with_context(|| format!("writing {}", p.display()))?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
    } else if found.is_empty() {
        println!("No secrets found.");
    } else {
        for f in &found {
            let commit = f
                .commit
                .as_deref()
                .map(|c| format!("  (commit {})", &c[..c.len().min(12)]))
                .unwrap_or_default();
            println!(
                "{}:{}  {:<6}  {}  {}{commit}",
                f.path,
                f.line,
                f.severity.label(),
                f.rule,
                f.preview
            );
        }
        println!(
            "\n{} possible secret(s). Rotate any real one: deleting it does not remove it from history.",
            found.len()
        );
    }
    if hidden > 0 && !json {
        println!("{hidden} known secret(s) hidden by the baseline.");
    }
    Ok(if found.iter().any(|f| f.severity >= fail_on) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn db_dir(db: Option<PathBuf>) -> Result<PathBuf> {
    db.or_else(execlock::deps::osv::default_db_dir)
        .context("no cache folder found; pass --db DIR")
}

fn deps_cmd(a: DepsArgs, reg: &Registry) -> Result<ExitCode> {
    use execlock::deps::{self, osv};
    let root = a.path.unwrap_or_else(|| PathBuf::from("."));
    let root =
        dunce::canonicalize(&root).with_context(|| format!("cannot open {}", root.display()))?;
    let (mut pkgs, skipped) = deps::discover(&root);
    pkgs.extend(deps::agent_packages(&root, reg));
    let mut findings = if pkgs.is_empty() {
        Vec::new()
    } else if a.offline {
        osv::query_offline(&pkgs, &db_dir(a.db)?)?
    } else {
        let base = std::env::var("EXECLOCK_OSV_URL").unwrap_or_else(|_| osv::DEFAULT_API.into());
        osv::query_online(&pkgs, &base, std::time::Duration::from_secs(60))?
    };
    // Most severe first (advisories within a package are already ordered).
    findings.sort_by(|x, y| {
        y.advisories[0]
            .severity
            .cmp(&x.advisories[0].severity)
            .then_with(|| x.package.cmp(&y.package))
    });
    if let Some(p) = &a.sarif {
        let text = serde_json::to_string_pretty(&execlock::sarif::render_deps(&findings))? + "\n";
        fs::write(p, text).with_context(|| format!("writing {}", p.display()))?;
    }
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "checked": pkgs.len(),
                "findings": findings,
                "skipped": skipped,
            }))?
        );
    } else {
        if pkgs.is_empty() {
            println!(
                "No packages to check: no readable lockfile and no exact-pinned agent package."
            );
        } else if findings.is_empty() {
            println!("{} package(s) checked: no known advisories.", pkgs.len());
        }
        for f in &findings {
            let p = &f.package;
            println!(
                "{}@{} ({}, {})",
                p.name,
                p.version,
                p.ecosystem.osv_name(),
                p.source
            );
            for adv in &f.advisories {
                let fix = adv
                    .fixed
                    .as_deref()
                    .map(|v| format!("  fixed in {v}"))
                    .unwrap_or_else(|| "  no fixed version".into());
                println!(
                    "  {:<6}  {}  {}{fix}",
                    adv.severity.label(),
                    adv.id,
                    adv.summary
                );
            }
        }
        if !findings.is_empty() {
            let n: usize = findings.iter().map(|f| f.advisories.len()).sum();
            println!(
                "\n{n} advisory(ies) in {} of {} package(s).",
                findings.len(),
                pkgs.len()
            );
        }
        for s in &skipped {
            println!("skipped {}: {}", s.path, s.reason);
        }
    }
    let fail_on: Severity = a.fail_on.into();
    Ok(
        if findings
            .iter()
            .flat_map(|f| &f.advisories)
            .any(|adv| adv.severity >= fail_on)
        {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        },
    )
}

fn section(title: &str) {
    println!("\n== {title} ==");
}

/// `execlock audit`: every offline check plus dependency advisories, one report.
/// A part that cannot run is reported as not checked and makes the exit code 2:
/// an incomplete audit is never a pass.
fn audit_cmd(
    path: Option<PathBuf>,
    offline: bool,
    db: Option<PathBuf>,
    json: bool,
    sarif_out: Option<PathBuf>,
    fail_on: Severity,
    reg: &Registry,
) -> Result<ExitCode> {
    use execlock::deps::{self, osv};
    let root = path.unwrap_or_else(|| PathBuf::from("."));
    let root =
        dunce::canonicalize(&root).with_context(|| format!("cannot open {}", root.display()))?;
    let lock_path = root.join("agent.lock");
    let mut incomplete: Vec<String> = Vec::new();

    let res = scan(&root, reg)?;
    let drifts = if lock_path.exists() {
        Some(diff(&Lockfile::read(&lock_path)?, &res.files))
    } else {
        None
    };
    let secrets = match execlock::secrets::sources::scan_tree(&root) {
        Ok(s) => Some(s),
        Err(e) => {
            incomplete.push(format!("secrets: {e:#}"));
            None
        }
    };
    let (mut pkgs, skipped) = deps::discover(&root);
    pkgs.extend(deps::agent_packages(&root, reg));
    let checked = pkgs.len();
    let dep_result = if pkgs.is_empty() {
        Ok(Vec::new())
    } else if offline {
        db_dir(db).and_then(|d| osv::query_offline(&pkgs, &d))
    } else {
        let base = std::env::var("EXECLOCK_OSV_URL").unwrap_or_else(|_| osv::DEFAULT_API.into());
        osv::query_online(&pkgs, &base, Duration::from_secs(60))
    };
    let dep_findings = match dep_result {
        Ok(mut f) => {
            f.sort_by(|x, y| {
                y.advisories[0]
                    .severity
                    .cmp(&x.advisories[0].severity)
                    .then_with(|| x.package.cmp(&y.package))
            });
            Some(f)
        }
        Err(e) => {
            incomplete.push(format!("dependencies: {e:#}"));
            None
        }
    };
    let score = execlock::score::score_full(
        &root,
        reg,
        execlock::score::Scope::Repo,
        &lock_path,
        execlock::score::Extra {
            deps: dep_findings.as_deref(),
        },
    )?;

    if let Some(p) = &sarif_out {
        let doc = sarif::render_audit(
            drifts.as_deref().unwrap_or(&[]),
            &res.findings,
            secrets.as_deref(),
            dep_findings.as_deref(),
        );
        fs::write(p, serde_json::to_string_pretty(&doc)? + "\n")
            .with_context(|| format!("writing {}", p.display()))?;
    }

    if json {
        let deps_json = match &dep_findings {
            Some(f) => serde_json::json!({ "checked": checked, "findings": f, "skipped": skipped }),
            None => {
                serde_json::json!({ "error": incomplete.iter().find(|m| m.starts_with("dependencies")) })
            }
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "scan": { "files": res.files.len(), "entries": res.entry_count(), "findings": res.findings },
                "verify": drifts,
                "secrets": secrets,
                "deps": deps_json,
                "score": score,
                "incomplete": incomplete,
            }))?
        );
    } else {
        section("Auto-run files");
        print_scan(&res);
        section("agent.lock");
        match &drifts {
            None => println!("no agent.lock: nothing is pinned yet (run `execlock lock`)."),
            Some(d) if d.is_empty() => println!("OK: matches agent.lock."),
            Some(d) => {
                for x in d {
                    println!(
                        "DRIFT {:<8} {}  {}  {}",
                        x.kind.label(),
                        x.path,
                        x.trigger,
                        x.detail
                    );
                }
                println!(
                    "{}. If intended, run `execlock lock`.",
                    plural(d.len(), "unapproved change", "unapproved changes")
                );
            }
        }
        section("Secrets");
        match &secrets {
            None => println!("not checked."),
            Some(s) if s.is_empty() => println!("No secrets found."),
            Some(s) => {
                for f in s {
                    println!(
                        "{}:{}  {:<6}  {}  {}",
                        f.path,
                        f.line,
                        f.severity.label(),
                        f.rule,
                        f.preview
                    );
                }
                println!("{} possible secret(s). Rotate any real one.", s.len());
            }
        }
        section("Dependencies");
        match &dep_findings {
            None => println!(
                "not checked: {}",
                incomplete
                    .iter()
                    .find(|m| m.starts_with("dependencies"))
                    .map_or("", |m| m.trim_start_matches("dependencies: "))
            ),
            Some(_) if checked == 0 => println!(
                "No packages to check: no readable lockfile and no exact-pinned agent package."
            ),
            Some(f) if f.is_empty() => {
                println!("{checked} package(s) checked: no known advisories.")
            }
            Some(f) => {
                for d in f {
                    let p = &d.package;
                    println!(
                        "{}@{} ({}, {})",
                        p.name,
                        p.version,
                        p.ecosystem.osv_name(),
                        p.source
                    );
                    for a in &d.advisories {
                        let fix = a
                            .fixed
                            .as_deref()
                            .map(|v| format!("  fixed in {v}"))
                            .unwrap_or_else(|| "  no fixed version".into());
                        println!("  {:<6}  {}  {}{fix}", a.severity.label(), a.id, a.summary);
                    }
                }
            }
        }
        for s in &skipped {
            println!("skipped {}: {}", s.path, s.reason);
        }
        section("Score");
        println!("Agent surface score: {}/100", score.value);
        for d in &score.deductions {
            let fix = d
                .fix
                .as_deref()
                .map(|f| format!("  → {f}"))
                .unwrap_or_default();
            println!("  -{:<3} {}{fix}", d.points, d.what);
        }
        for n in &score.notes {
            println!("  note: {n}");
        }
        if !incomplete.is_empty() {
            println!("\nIncomplete audit: {}", incomplete.join("; "));
        }
    }

    if !incomplete.is_empty() {
        return Ok(ExitCode::from(2));
    }
    let fails = drifts.as_ref().is_some_and(|d| !d.is_empty())
        || res.findings.iter().any(|f| f.severity >= fail_on)
        || secrets.iter().flatten().any(|f| f.severity >= fail_on)
        || dep_findings
            .iter()
            .flatten()
            .flat_map(|d| &d.advisories)
            .any(|a| a.severity >= fail_on);
    Ok(if fails {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
