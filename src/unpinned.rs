//! Package runners that fetch code by name at run time.
//!
//! `agent.lock` pins the command line, not what it downloads:
//! `npx -y @modelcontextprotocol/server-github` is the same line today and next
//! month, but can install a different release each time. This check reports such
//! commands so a reviewer can pin an exact version (or a digest for images).

//!
//! An exact version pins the package itself, not the dependencies the runner
//! resolves for it on install, so pinning narrows this risk rather than closing it.
//!
//! The parser is deliberately conservative: a flag it does not know might take a
//! value, so it stops there and reports nothing rather than guess which word is the
//! package. Every false positive teaches users to ignore the tool.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::hash::redact;
use crate::model::{ExecEntry, Finding, Severity};

pub const RULE: &str = "suspicious/unpinned-package";
pub const DESCRIPTION: &str =
    "runs a package or image fetched by name without an exact version or digest";
const MAX_SPEC: usize = 120;

/// One package or image a runner fetches at run time.
#[derive(Debug, PartialEq)]
struct Fetch {
    runner: &'static str,
    spec: String,
    kind: Kind,
    /// Fetches even outside an MCP server. `npx tool` and `bunx tool` without `-y`
    /// prefer the project's own installed (lockfile-pinned) copy, and only fetch
    /// without asking when stdin is not a terminal, which is how MCP clients start
    /// servers; in a hook or task they usually run a local dependency.
    always: bool,
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Kind {
    Npm,
    Python,
    Image,
}

/// What a fix needs to know about one unpinned package or image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgKind {
    Npm,
    Python,
    Image,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpinnedRef {
    pub trigger: String,
    pub runner: &'static str,
    /// The text as written in the config, e.g. `@scope/srv@latest` or `ruff>=0.4`.
    pub spec: String,
    /// The package or image name without version, e.g. `@scope/srv`, `ruff`, `ghcr.io/o/img`.
    pub name: String,
    pub kind: PkgKind,
    /// A git source: needs a commit, which `fix` does not choose.
    pub git: bool,
}

fn unpinned_fetches(entries: &[ExecEntry]) -> Vec<(&str, Fetch)> {
    let mut out = Vec::new();
    for e in entries {
        let in_mcp_server = e.trigger.contains("mcp:");
        let mut seen = HashSet::new();
        for line in e.exec_text.lines() {
            for f in fetches_in_line(line) {
                if (f.always || in_mcp_server) && !pinned(&f) && seen.insert(f.spec.clone()) {
                    out.push((e.trigger.as_str(), f));
                }
            }
        }
    }
    out
}

/// Every package or image the entries fetch without an exact version or digest:
/// the same selection `check_entries` reports.
pub fn unpinned_refs(entries: &[ExecEntry]) -> Vec<UnpinnedRef> {
    unpinned_fetches(entries)
        .into_iter()
        .map(|(trigger, f)| UnpinnedRef {
            trigger: trigger.to_string(),
            runner: f.runner,
            name: match f.kind {
                Kind::Image => image_name(&f.spec),
                k => base_name(&f.spec, k),
            },
            git: f.kind != Kind::Image && is_git(&f.spec),
            kind: match f.kind {
                Kind::Npm => PkgKind::Npm,
                Kind::Python => PkgKind::Python,
                Kind::Image => PkgKind::Image,
            },
            spec: f.spec,
        })
        .collect()
}

/// Registry packages the entries run at an exact version, as
/// `(trigger, kind, name, version)`: what `deps` checks for advisories.
pub fn pinned_packages(entries: &[ExecEntry]) -> Vec<(String, PkgKind, String, String)> {
    let mut out = Vec::new();
    for e in entries {
        let mut seen = HashSet::new();
        for line in e.exec_text.lines() {
            for f in fetches_in_line(line) {
                if f.kind == Kind::Image
                    || is_git(&f.spec)
                    || is_local(&f.spec)
                    || f.spec.contains("://")
                    || !pinned(&f)
                    || !seen.insert(f.spec.clone())
                {
                    continue;
                }
                let version = match f.kind {
                    Kind::Npm => {
                        npm_version(&f.spec).map(|v| v.trim_start_matches(['v', '=']).to_string())
                    }
                    _ => strip_extras(&f.spec)
                        .rsplit(['=', '@'])
                        .next()
                        .map(|v| v.trim().to_string()),
                };
                let Some(version) = version.filter(|v| !v.is_empty()) else {
                    continue;
                };
                let kind = if f.kind == Kind::Npm {
                    PkgKind::Npm
                } else {
                    PkgKind::Python
                };
                out.push((e.trigger.clone(), kind, base_name(&f.spec, f.kind), version));
            }
        }
    }
    out
}

/// `ghcr.io/o/img:1.2` → `ghcr.io/o/img`; a registry port is kept.
fn image_name(spec: &str) -> String {
    let no_digest = spec.split('@').next().unwrap_or(spec);
    match no_digest.rfind(':') {
        Some(i) if !no_digest[i..].contains('/') => no_digest[..i].to_string(),
        _ => no_digest.to_string(),
    }
}

pub fn check_entries(path: &str, entries: &[ExecEntry]) -> Vec<Finding> {
    unpinned_fetches(entries)
        .into_iter()
        .map(|(trigger, f)| finding(path, trigger, &f))
        .collect()
}

fn finding(path: &str, trigger: &str, f: &Fetch) -> Finding {
    let spec: String = redact(&f.spec).chars().take(MAX_SPEC).collect();
    let hint = match f.kind {
        Kind::Npm | Kind::Python if is_git(&f.spec) => "pin a commit".to_string(),
        Kind::Npm => format!(
            "pin an exact version: `{}@x.y.z`",
            base_name(&f.spec, Kind::Npm)
        ),
        Kind::Python => format!(
            "pin an exact version: `{}==x.y.z`",
            base_name(&f.spec, Kind::Python)
        ),
        Kind::Image => "pin a digest: `image@sha256:…`".to_string(),
    };
    let what = match f.kind {
        Kind::Image => "by tag, which the registry can repoint",
        _ if is_git(&f.spec) => "without a commit, so new commits run unreviewed",
        _ => "without an exact version, so a new release runs unreviewed",
    };
    Finding {
        path: path.to_string(),
        line: None,
        rule: RULE.into(),
        severity: Severity::Low,
        message: format!("{trigger}: `{}` runs `{spec}` {what} ({hint})", f.runner),
    }
}

// ---------------------------------------------------------------------------
// Finding commands in a line

/// Keys whose value is a command line in the flattened exec text (`command=npx …`).
/// Other keys (`label=Run npx prettier`) are prose.
const COMMAND_KEYS: &[&str] = &["command", "cmd", "run", "script", "exec"];

fn fetches_in_line(line: &str) -> Vec<Fetch> {
    let mut out = Vec::new();
    for segment in split_commands(&tokenize(line)) {
        scan_segment(&segment, true, &mut out);
    }
    out
}

fn scan_segment(tokens: &[String], first_line_word: bool, out: &mut Vec<Fetch>) {
    let mut i = 0;
    // Leading `NAME=value` environment assignments, `exec`, or (on the first word of
    // a flattened line) a `command=` key.
    while let Some(t) = tokens.get(i) {
        if let Some((key, rest)) = t.split_once('=') {
            if first_line_word && i == 0 && COMMAND_KEYS.contains(&key) && !rest.is_empty() {
                let mut rest_tokens = vec![rest.to_string()];
                rest_tokens.extend(tokens[1..].iter().cloned());
                return scan_segment(&rest_tokens, false, out);
            }
            if is_env_name(key) {
                i += 1;
                continue;
            }
            return;
        }
        if t == "exec" {
            i += 1;
            continue;
        }
        break;
    }
    let Some(cmd) = tokens.get(i) else { return };
    let rest = &tokens[i + 1..];
    let name = program(cmd);
    let sub = rest.first().map(String::as_str);
    let found = match (name.as_str(), sub) {
        ("npx", _) => npm_like("npx", rest, false),
        ("npm", Some("exec" | "x")) => npm_like("npm exec", &rest[1..], false),
        ("pnpm", Some("dlx")) => npm_like("pnpm dlx", &rest[1..], true),
        ("pnpx", _) => npm_like("pnpx", rest, true),
        ("yarn", Some("dlx")) => npm_like("yarn dlx", &rest[1..], true),
        ("bunx", _) => npm_like("bunx", rest, false),
        ("bun", Some("x")) => npm_like("bun x", &rest[1..], false),
        ("uvx", _) => uv_like("uvx", rest),
        ("uv", Some("tool")) if rest.get(1).map(String::as_str) == Some("run") => {
            uv_like("uv tool run", &rest[2..])
        }
        ("pipx", Some("run")) => pipx_run(&rest[1..]),
        ("docker", Some("run")) => container_run("docker", &rest[1..]),
        ("podman", Some("run")) => container_run("podman", &rest[1..]),
        ("sh" | "bash" | "zsh" | "dash", _) => {
            // `bash -c 'uvx ruff check'`: check the script string too.
            if let Some(pos) = rest
                .iter()
                .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
                && let Some(script) = rest.get(pos + 1)
            {
                out.extend(fetches_in_line(script));
            }
            Vec::new()
        }
        _ => Vec::new(),
    };
    out.extend(found);
}

fn is_env_name(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !key.starts_with(|c: char| c.is_ascii_digit())
}

/// `/usr/local/bin/npx`, `npx.cmd` and `NPX.EXE` are all `npx`.
fn program(cmd: &str) -> String {
    let base = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    for ext in [".cmd", ".exe", ".bat", ".ps1"] {
        if let Some(stem) = base.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    base
}

/// Shell-like words: whitespace-separated, with single and double quotes grouping
/// and removed. Good enough to find a runner and its package, not a shell parser.
fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                has = true;
            }
            None if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                has = false;
            }
            None => cur.push(c),
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Split on `&&`, `||`, `;`, `|` and `&`, including a `;` glued to a word.
fn split_commands(tokens: &[String]) -> Vec<Vec<String>> {
    let mut out = vec![Vec::new()];
    for t in tokens {
        if matches!(t.as_str(), "&&" | "||" | ";" | "|" | "&") {
            out.push(Vec::new());
        } else if let Some(word) = t.strip_suffix(';') {
            if !word.is_empty() {
                out.last_mut().unwrap().push(word.to_string());
            }
            out.push(Vec::new());
        } else {
            out.last_mut().unwrap().push(t.clone());
        }
    }
    out.retain(|s| !s.is_empty());
    out
}

// ---------------------------------------------------------------------------
// Runners

/// Flags a runner understands: those that take a value, and those that do not.
struct Flags {
    with_value: &'static [&'static str],
    boolean: &'static [&'static str],
}

enum Arg<'a> {
    /// A flag with its value (`--package x` or `--package=x`).
    Flag(&'a str, Option<String>),
    /// The first positional word, and everything after it.
    Positional(usize),
    /// A flag this parser does not know: stop.
    Unknown,
}

/// Walk `args` flag by flag until the first positional word.
fn walk<'a>(args: &'a [String], flags: &Flags, mut visit: impl FnMut(Arg<'a>) -> bool) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            visit(Arg::Positional(i + 1));
            return;
        }
        if !a.starts_with('-') || a == "-" {
            visit(Arg::Positional(i));
            return;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if a.starts_with("--") => (n, Some(v.to_string())),
            _ => (a, None),
        };
        let arg = if flags.with_value.contains(&name) {
            if inline.is_some() {
                Arg::Flag(name, inline)
            } else {
                i += 1;
                match args.get(i) {
                    Some(v) => Arg::Flag(name, Some(v.clone())),
                    None => return,
                }
            }
        } else if flags.boolean.contains(&name) || (inline.is_some() && name.starts_with("--")) {
            // `--flag=value` cannot swallow the next word, so it is safe to skip.
            Arg::Flag(name, inline)
        } else if is_short_bundle(name, flags.boolean) {
            Arg::Flag(name, None)
        } else {
            Arg::Unknown
        };
        let unknown = matches!(arg, Arg::Unknown);
        if !visit(arg) || unknown {
            return;
        }
        i += 1;
    }
}

/// `-it` = `-i -t` when every letter is a known boolean short flag.
fn is_short_bundle(flag: &str, boolean: &[&str]) -> bool {
    let Some(letters) = flag.strip_prefix('-') else {
        return false;
    };
    letters.len() > 1
        && !letters.starts_with('-')
        && letters
            .chars()
            .all(|c| boolean.contains(&format!("-{c}").as_str()))
}

const NPM_FLAGS: Flags = Flags {
    with_value: &[
        "-p",
        "--package",
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "-w",
        "--workspace",
        "--before",
        "--loglevel",
        "--node-options",
        "--script-shell",
    ],
    boolean: &[
        "-y",
        "--yes",
        "-q",
        "--quiet",
        "-s",
        "--silent",
        "--bun",
        "--ignore-scripts",
        "--prefer-offline",
        "--prefer-online",
        "--offline",
        "--legacy-peer-deps",
        "--include-workspace-root",
        "-ws",
        "--workspaces",
        "--verbose",
        "-d",
    ],
};

/// npx, npm exec, pnpm dlx, yarn dlx, bunx. `always` is true for runners that fetch
/// from the registry even when the project has the package installed.
fn npm_like(runner: &'static str, args: &[String], always: bool) -> Vec<Fetch> {
    let mut packages = Vec::new();
    let mut yes = always;
    let mut skip = false;
    let mut first = None;
    let mut known = false;
    walk(args, &NPM_FLAGS, |a| match a {
        Arg::Flag("-y" | "--yes", _) => {
            yes = true;
            true
        }
        Arg::Flag("-p" | "--package", Some(v)) => {
            packages.push(v);
            true
        }
        // A date cutoff pins resolution in time.
        Arg::Flag("--before", _) => {
            skip = true;
            false
        }
        Arg::Flag(..) => true,
        Arg::Positional(i) => {
            first = args.get(i).cloned();
            known = true;
            false
        }
        Arg::Unknown => {
            // `--no`/`--no-install` never install; `-c`/`--call` run a script string.
            skip = true;
            false
        }
    });
    if skip || !known {
        return Vec::new();
    }
    if packages.is_empty() {
        packages.extend(first);
    }
    packages
        .into_iter()
        .filter(|p| !is_local(p))
        .map(|spec| Fetch {
            runner,
            spec,
            kind: Kind::Npm,
            always: yes,
        })
        .collect()
}

const UV_FLAGS: Flags = Flags {
    with_value: &[
        "--from",
        "--with",
        "-w",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--index",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--default-index",
        "--find-links",
        "-f",
        "--env-file",
        "--directory",
        "--project",
        "--python-preference",
        "--index-strategy",
        "--keyring-provider",
        "--resolution",
        "--prerelease",
        "--exclude-newer",
        "--refresh-package",
        "--reinstall-package",
        "--upgrade-package",
        "-P",
        "--config-file",
        "--cache-dir",
        "--color",
        "--constraints",
        "-c",
        "--overrides",
        "--build-constraints",
        "-b",
        "--allow-insecure-host",
        "--link-mode",
        "--torch-backend",
    ],
    boolean: &[
        "--isolated",
        "--offline",
        "--no-cache",
        "-n",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--refresh",
        "--upgrade",
        "-U",
        "--reinstall",
        "--no-sources",
        "--native-tls",
        "--no-progress",
        "--lfs",
        "--managed-python",
        "--no-managed-python",
        "--no-python-downloads",
        "--no-config",
        "--no-build",
        "--no-binary",
        "--no-build-isolation",
        "--compile-bytecode",
        "--no-env-file",
        "--frozen",
        "--locked",
    ],
};

/// uvx and `uv tool run`.
fn uv_like(runner: &'static str, args: &[String]) -> Vec<Fetch> {
    let mut from = None;
    let mut with = Vec::new();
    let mut first = None;
    let mut ok = false;
    walk(args, &UV_FLAGS, |a| match a {
        Arg::Flag("--from", v) => {
            from = v;
            true
        }
        Arg::Flag("--with" | "-w", Some(v)) => {
            with.extend(
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
            true
        }
        Arg::Flag("--exclude-newer", _) => false,
        Arg::Flag(..) => true,
        Arg::Positional(i) => {
            first = args.get(i).cloned();
            ok = true;
            false
        }
        Arg::Unknown => false,
    });
    if !ok {
        return Vec::new();
    }
    from.or(first)
        .into_iter()
        .chain(with)
        .filter(|p| !is_local(p))
        .map(|spec| Fetch {
            runner,
            spec,
            kind: Kind::Python,
            always: true,
        })
        .collect()
}

const PIPX_FLAGS: Flags = Flags {
    with_value: &[
        "--spec",
        "--python",
        "--pip-args",
        "--index-url",
        "-i",
        "--backend",
    ],
    boolean: &[
        "--no-cache",
        "-v",
        "--verbose",
        "-q",
        "--quiet",
        "--system-site-packages",
        "--path",
        "--pypackages",
        "--fetch-missing-python",
    ],
};

fn pipx_run(args: &[String]) -> Vec<Fetch> {
    let mut spec = None;
    let mut first = None;
    let mut ok = false;
    walk(args, &PIPX_FLAGS, |a| match a {
        Arg::Flag("--spec", v) => {
            spec = v;
            true
        }
        Arg::Flag(..) => true,
        Arg::Positional(i) => {
            first = args.get(i).cloned();
            ok = true;
            false
        }
        Arg::Unknown => false,
    });
    if !ok {
        return Vec::new();
    }
    spec.or(first)
        .filter(|p| !is_local(p))
        .map(|spec| Fetch {
            runner: "pipx run",
            spec,
            kind: Kind::Python,
            always: true,
        })
        .into_iter()
        .collect()
}

const CONTAINER_FLAGS: Flags = Flags {
    with_value: &[
        "-e",
        "--env",
        "-v",
        "--volume",
        "--name",
        "-p",
        "--publish",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "--env-file",
        "--mount",
        "-l",
        "--label",
        "--platform",
        "--pull",
        "-h",
        "--hostname",
        "--add-host",
        "--cpus",
        "-m",
        "--memory",
        "--cap-add",
        "--cap-drop",
        "--device",
        "--security-opt",
        "--tmpfs",
        "--ulimit",
        "--log-driver",
        "--log-opt",
        "--restart",
        "--dns",
        "--ipc",
        "--pid",
        "--runtime",
        "--gpus",
        "--shm-size",
        "--stop-signal",
        "--group-add",
        "--cidfile",
        "-a",
        "--attach",
        "--link",
        "--expose",
        "--label-file",
        "--volumes-from",
        "--memory-swap",
        "--cgroupns",
        "--userns",
        "--uts",
        "--stop-timeout",
        "--health-cmd",
    ],
    boolean: &[
        "-i",
        "-t",
        "-d",
        "--rm",
        "--init",
        "--privileged",
        "--interactive",
        "--tty",
        "--detach",
        "--read-only",
        "-P",
        "--publish-all",
        "--oom-kill-disable",
        "--no-healthcheck",
        "-q",
        "--quiet",
        "--disable-content-trust",
    ],
};

fn container_run(runner: &'static str, args: &[String]) -> Vec<Fetch> {
    let mut image = None;
    walk(args, &CONTAINER_FLAGS, |a| match a {
        Arg::Flag(..) => true,
        Arg::Positional(i) => {
            image = args.get(i).cloned();
            false
        }
        Arg::Unknown => false,
    });
    image
        .map(|spec| Fetch {
            runner,
            spec,
            kind: Kind::Image,
            always: true,
        })
        .into_iter()
        .collect()
}

// ---------------------------------------------------------------------------
// What counts as pinned

fn is_local(spec: &str) -> bool {
    spec.starts_with('.')
        || spec.starts_with('/')
        || spec.starts_with('~')
        || spec.starts_with("file:")
        || spec.contains('\\')
        || spec.ends_with(".whl")
        || spec.ends_with(".py")
}

fn is_git(spec: &str) -> bool {
    spec.starts_with("git+")
        || spec.starts_with("git://")
        || spec.starts_with("github:")
        || spec.starts_with("gitlab:")
        || spec.starts_with("bitbucket:")
        || spec.starts_with("gist:")
        // npm's `user/repo` shorthand for a GitHub repository.
        || (!spec.starts_with('@') && !spec.contains("://") && spec.contains('/') && !spec.contains(':'))
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("built-in pattern"))
}

fn is_commit(r: &str) -> bool {
    static C: OnceLock<Regex> = OnceLock::new();
    re(&C, r"^[0-9a-f]{7,40}$").is_match(r)
}

fn pinned(f: &Fetch) -> bool {
    let spec = f.spec.as_str();
    if f.kind == Kind::Image {
        return spec.contains("@sha256:");
    }
    // An archive URL that names a full commit (`…/archive/<sha>.tar.gz`) is immutable.
    static ARCHIVE: OnceLock<Regex> = OnceLock::new();
    if spec.contains("://") && re(&ARCHIVE, r"[/=@#][0-9a-f]{40}([./#?]|$)").is_match(spec) {
        return true;
    }
    if is_git(spec) {
        // npm: `github:acme/srv#<commit>`; pip/uv: `git+https://…/srv@<commit>`.
        let reference = match f.kind {
            Kind::Npm => spec.rsplit_once('#').map(|(_, r)| r),
            _ => spec
                .rsplit_once('@')
                .filter(|(repo, _)| repo.contains('/'))
                .map(|(_, r)| r),
        };
        return reference.is_some_and(is_commit);
    }
    match f.kind {
        Kind::Npm => npm_version(spec).is_some_and(|v| {
            static V: OnceLock<Regex> = OnceLock::new();
            re(
                &V,
                r"^[v=]?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$",
            )
            .is_match(v)
        }),
        Kind::Python => {
            static EXACT: OnceLock<Regex> = OnceLock::new();
            static AT: OnceLock<Regex> = OnceLock::new();
            let spec = strip_extras(spec);
            re(&EXACT, r"^[A-Za-z0-9._-]+\s*===?\s*[0-9][0-9A-Za-z.+!-]*$").is_match(&spec)
                || re(&AT, r"^[A-Za-z0-9._-]+@[0-9][0-9A-Za-z.+!-]*$").is_match(&spec)
        }
        Kind::Image => unreachable!("handled above"),
    }
}

/// The version part of `name@version` or `@scope/name@version`.
fn npm_version(spec: &str) -> Option<&str> {
    let spec = spec.strip_prefix("npm:").unwrap_or(spec);
    match spec.strip_prefix('@') {
        Some(rest) => rest.split_once('@').map(|(_, v)| v),
        None => spec.split_once('@').map(|(_, v)| v),
    }
}

/// `srv[cli,all]==1.0` → `srv==1.0`.
fn strip_extras(spec: &str) -> String {
    match (spec.find('['), spec.find(']')) {
        (Some(a), Some(b)) if a < b => format!("{}{}", &spec[..a], &spec[b + 1..]),
        _ => spec.to_string(),
    }
}

/// The package name without its version, for the hint.
fn base_name(spec: &str, kind: Kind) -> String {
    match kind {
        Kind::Npm => {
            let s = spec.strip_prefix("npm:").unwrap_or(spec);
            match s.strip_prefix('@') {
                Some(rest) => format!("@{}", rest.split('@').next().unwrap_or(rest)),
                None => s.split('@').next().unwrap_or(s).to_string(),
            }
        }
        _ => {
            let s = strip_extras(spec);
            let end = s
                .find(['=', '<', '>', '~', '!', '@', ' ', ';'])
                .unwrap_or(s.len());
            s[..end].to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mcp(cmd: &str, args: &[&str]) -> ExecEntry {
        ExecEntry::structured(
            "mcp:x",
            Some(cmd.into()),
            args.iter().map(|s| s.to_string()).collect(),
            vec![],
            &json!({"command": cmd, "args": args}),
        )
    }

    fn hook(command: &str) -> ExecEntry {
        ExecEntry::structured(
            "hooks.Stop",
            None,
            vec![],
            vec![],
            &json!({"type": "command", "command": command}),
        )
    }

    /// The flagged specs, in order.
    fn specs(entries: &[ExecEntry]) -> Vec<String> {
        check_entries("f", entries)
            .into_iter()
            .map(|f| {
                assert_eq!(f.rule, "suspicious/unpinned-package");
                assert_eq!(f.severity, crate::model::Severity::Low);
                let m = &f.message;
                let start = m.find("runs `").expect(m) + 6;
                m[start..start + m[start..].find('`').unwrap()].to_string()
            })
            .collect()
    }

    fn flags_mcp(cmd: &str, args: &[&str]) -> Vec<String> {
        specs(&[mcp(cmd, args)])
    }

    #[test]
    fn npx_with_and_without_yes() {
        // MCP clients start servers with stdin not a TTY, where npx assumes --yes.
        assert_eq!(flags_mcp("npx", &["-y", "@acme/gh"]), ["@acme/gh"]);
        assert_eq!(flags_mcp("npx", &["@acme/gh"]), ["@acme/gh"]);
        assert_eq!(
            flags_mcp("npx", &["--yes", "srv@latest", "--port", "1"]),
            ["srv@latest"]
        );
        assert_eq!(flags_mcp("/usr/local/bin/npx", &["-y", "srv"]), ["srv"]);
        assert_eq!(flags_mcp("npx.cmd", &["-y", "srv"]), ["srv"]);
    }

    #[test]
    fn only_exact_versions_count_as_pinned() {
        for spec in [
            "srv@1",
            "srv@^1.2.0",
            "srv@~1.2.0",
            "srv@1.x",
            "srv@beta",
            "srv@>=1.0.0",
        ] {
            assert_eq!(flags_mcp("npx", &["-y", spec]), [spec], "{spec}");
        }
        for spec in [
            "srv@1.2.3",
            "@acme/gh@0.6.2",
            "srv@1.0.0-rc.1",
            "srv@v2.0.1",
        ] {
            assert!(flags_mcp("npx", &["-y", spec]).is_empty(), "{spec}");
        }
    }

    #[test]
    fn npx_package_flag_names_what_is_installed() {
        assert_eq!(
            flags_mcp("npx", &["-y", "-p", "@acme/tools", "gh-server"]),
            ["@acme/tools"]
        );
        assert_eq!(
            flags_mcp("npx", &["--package=@acme/tools@2", "gh-server"]),
            ["@acme/tools@2"]
        );
        assert!(flags_mcp("npx", &["-p", "@acme/tools@2.0.0", "gh-server"]).is_empty());
    }

    #[test]
    fn local_paths_and_no_install_are_not_fetches() {
        assert!(flags_mcp("npx", &["./server"]).is_empty());
        assert!(flags_mcp("npx", &["--no", "srv"]).is_empty());
        assert!(flags_mcp("npx", &["--no-install", "srv"]).is_empty());
    }

    #[test]
    fn git_sources_need_a_commit() {
        assert_eq!(
            flags_mcp("npx", &["-y", "github:acme/srv"]),
            ["github:acme/srv"]
        );
        assert_eq!(
            flags_mcp("npx", &["-y", "acme/srv#main"]),
            ["acme/srv#main"]
        );
        assert!(flags_mcp("npx", &["-y", "github:acme/srv#2843b87a1c"]).is_empty());
        assert_eq!(
            flags_mcp(
                "uvx",
                &["--from", "git+https://github.com/acme/srv@main", "srv"]
            ),
            ["git+https://github.com/acme/srv@main"]
        );
        assert!(
            flags_mcp(
                "uvx",
                &["--from", "git+https://github.com/acme/srv@2843b87", "srv"]
            )
            .is_empty()
        );
    }

    #[test]
    fn archive_urls_naming_a_commit_are_pinned() {
        let sha = "68a9a1a914cbf3ca8737b8f467cb505e6e445092";
        let url = format!("https://github.com/acme/srv/archive/{sha}.tar.gz#subdirectory=mcp");
        assert!(flags_mcp("uvx", &["--from", &url, "srv"]).is_empty());
        let moving = "https://github.com/acme/srv/archive/refs/heads/main.tar.gz";
        assert_eq!(flags_mcp("uvx", &["--from", moving, "srv"]), [moving]);
    }

    #[test]
    fn other_node_runners() {
        assert_eq!(flags_mcp("pnpm", &["dlx", "srv"]), ["srv"]);
        assert_eq!(flags_mcp("pnpx", &["srv@1"]), ["srv@1"]);
        assert_eq!(flags_mcp("yarn", &["dlx", "-p", "srv", "run-it"]), ["srv"]);
        assert_eq!(flags_mcp("bunx", &["srv"]), ["srv"]);
        assert_eq!(flags_mcp("bun", &["x", "srv"]), ["srv"]);
        assert_eq!(flags_mcp("npm", &["exec", "--yes", "srv"]), ["srv"]);
        assert!(flags_mcp("pnpm", &["dlx", "srv@3.1.0"]).is_empty());
        assert!(flags_mcp("npm", &["run", "dev"]).is_empty());
        assert!(flags_mcp("yarn", &["start"]).is_empty());
    }

    #[test]
    fn python_runners() {
        assert_eq!(
            flags_mcp("uvx", &["mcp-server-git", "--repository", "."]),
            ["mcp-server-git"]
        );
        assert_eq!(
            flags_mcp("uvx", &["mcp-server-fetch@latest"]),
            ["mcp-server-fetch@latest"]
        );
        assert_eq!(
            flags_mcp("uvx", &["--from", "ruff>=0.3", "ruff"]),
            ["ruff>=0.3"]
        );
        assert_eq!(flags_mcp("uvx", &["--python", "3.12", "srv"]), ["srv"]);
        assert_eq!(flags_mcp("uv", &["tool", "run", "srv"]), ["srv"]);
        assert_eq!(
            flags_mcp("uvx", &["--with", "extra", "srv==1.0.0"]),
            ["extra"]
        );
        assert_eq!(flags_mcp("pipx", &["run", "srv"]), ["srv"]);
        assert_eq!(
            flags_mcp("pipx", &["run", "--spec", "srv[all]", "srv"]),
            ["srv[all]"]
        );
        for ok in [
            &["srv@0.6.2"][..],
            &["--from", "srv==0.6.2", "srv"],
            &["--from", "srv[cli]==1.2", "srv"],
        ] {
            assert!(flags_mcp("uvx", ok).is_empty(), "{ok:?}");
        }
        assert!(flags_mcp("pipx", &["run", "--spec", "srv==1.0.0", "srv"]).is_empty());
        assert!(flags_mcp("uvx", &["--from", "srv==1.*", "srv"]).len() == 1);
        assert!(flags_mcp("uv", &["run", "server.py"]).is_empty());
    }

    #[test]
    fn a_resolution_cutoff_date_counts_as_pinned() {
        assert!(flags_mcp("uvx", &["--exclude-newer", "2026-01-01", "srv"]).is_empty());
        assert!(flags_mcp("npx", &["-y", "--before=2026-01-01", "srv"]).is_empty());
    }

    #[test]
    fn container_images_need_a_digest() {
        let args = [
            "run",
            "-i",
            "--rm",
            "-e",
            "GITHUB_PERSONAL_ACCESS_TOKEN",
            "ghcr.io/github/github-mcp-server",
        ];
        assert_eq!(
            flags_mcp("docker", &args),
            ["ghcr.io/github/github-mcp-server"]
        );
        assert_eq!(
            flags_mcp("podman", &["run", "-it", "--name", "x", "img:1.2"]),
            ["img:1.2"]
        );
        assert!(flags_mcp("docker", &["run", "--rm", "img@sha256:0123456789abcdef"]).is_empty());
        assert!(flags_mcp("docker", &["compose", "up"]).is_empty());
    }

    #[test]
    fn unknown_flags_end_the_check_rather_than_guess() {
        // `--frobnicate` may take a value; reading `srv` as the package would be a guess.
        assert!(flags_mcp("docker", &["run", "--frobnicate", "x", "img"]).is_empty());
        assert!(flags_mcp("uvx", &["--frobnicate", "x", "srv"]).is_empty());
    }

    #[test]
    fn hooks_are_checked_where_the_runner_always_fetches() {
        // Outside an MCP server, plain `npx tool` normally runs the project's own
        // locked dependency, so only an explicit `-y` or an always-fetching runner counts.
        assert!(specs(&[hook("npx prettier --write .")]).is_empty());
        assert!(specs(&[hook("bunx eslint .")]).is_empty());
        assert_eq!(specs(&[hook("npx -y prettier --write .")]), ["prettier"]);
        assert_eq!(specs(&[hook("pnpm dlx create-thing")]), ["create-thing"]);
        assert_eq!(specs(&[hook("uvx ruff check")]), ["ruff"]);
        assert_eq!(specs(&[hook("cd web && npx -y srv; echo ok")]), ["srv"]);
        assert_eq!(specs(&[hook("FOO=1 uvx ruff check")]), ["ruff"]);
        assert_eq!(specs(&[hook("bash -c 'uvx ruff check'")]), ["ruff"]);
    }

    #[test]
    fn runner_words_in_prose_are_not_commands() {
        let e = ExecEntry::structured(
            "tasks:x",
            Some("make".into()),
            vec!["build".into()],
            vec![],
            &json!({"label": "Run npx prettier", "detail": "uvx ruff", "command": "make", "args": ["build"]}),
        );
        assert!(specs(&[e]).is_empty());
    }

    #[test]
    fn one_finding_per_spec_and_entry() {
        // The joined command line and the `command` field both name the package.
        let e = mcp("npx", &["-y", "srv"]);
        assert_eq!(check_entries("f", &[e]).len(), 1);
        let f = &check_entries(".mcp.json", &[mcp("npx", &["-y", "srv"])])[0];
        assert_eq!(f.path, ".mcp.json");
        assert!(f.message.starts_with("mcp:x: "), "{}", f.message);
        assert!(f.message.contains("srv@x.y.z"), "{}", f.message);
    }

    #[test]
    fn refs_match_findings() {
        let entries = vec![
            mcp("npx", &["-y", "@scope/srv@latest"]),
            mcp("uvx", &["ruff>=0.4"]),
            mcp("docker", &["run", "-i", "--rm", "ghcr.io/o/img:1.2"]),
            mcp("npx", &["-y", "github:acme/srv"]),
            mcp("npx", &["-y", "pinned@1.2.3"]),
        ];
        let refs = unpinned_refs(&entries);
        assert_eq!(refs.len(), check_entries("f", &entries).len());
        let names: Vec<(&str, &PkgKind, bool)> = refs
            .iter()
            .map(|r| (r.name.as_str(), &r.kind, r.git))
            .collect();
        assert_eq!(
            names,
            vec![
                ("@scope/srv", &PkgKind::Npm, false),
                ("ruff", &PkgKind::Python, false),
                ("ghcr.io/o/img", &PkgKind::Image, false),
                ("github:acme/srv", &PkgKind::Npm, true),
            ]
        );
        assert_eq!(refs[0].spec, "@scope/srv@latest");
        assert_eq!(image_name("localhost:5000/x:1"), "localhost:5000/x");
        assert_eq!(image_name("redis"), "redis");
    }
}
