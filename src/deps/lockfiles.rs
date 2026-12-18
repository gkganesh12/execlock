//! One parser per lockfile format. Files are parsed, never executed.

use std::path::Path;

use serde::Serialize;

use crate::registry::Registry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Ecosystem {
    Npm,
    PyPI,
    CratesIo,
    Go,
    RubyGems,
    Packagist,
}

impl std::str::FromStr for Ecosystem {
    type Err = String;
    /// The OSV name, case-insensitive (`npm`, `pypi`, `crates.io`, `go`, `rubygems`, `packagist`).
    fn from_str(s: &str) -> Result<Self, String> {
        Ecosystem::ALL
            .into_iter()
            .find(|e| e.osv_name().eq_ignore_ascii_case(s) || (s.eq_ignore_ascii_case("crates") && *e == Ecosystem::CratesIo))
            .ok_or_else(|| format!("unknown ecosystem `{s}` (one of: npm, PyPI, crates.io, Go, RubyGems, Packagist)"))
    }
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 6] = [
        Ecosystem::Npm,
        Ecosystem::PyPI,
        Ecosystem::CratesIo,
        Ecosystem::Go,
        Ecosystem::RubyGems,
        Ecosystem::Packagist,
    ];

    /// The ecosystem name OSV uses.
    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Go => "Go",
            Ecosystem::RubyGems => "RubyGems",
            Ecosystem::Packagist => "Packagist",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// The lockfile path, or `agent:<path>#<trigger>` for a package an agent runs.
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "vendor",
    ".execlock",
];
const MAX_LOCKFILE: u64 = 64 * 1024 * 1024;

type Parsed = Result<Vec<(Ecosystem, String, String)>, String>;

/// The parser for a lockfile name, if it is one.
fn parser_for(name: &str) -> Option<fn(&str) -> Parsed> {
    Some(match name {
        "package-lock.json" | "npm-shrinkwrap.json" => package_lock,
        "pnpm-lock.yaml" => pnpm_lock,
        "yarn.lock" => yarn_lock,
        "bun.lock" => bun_lock,
        "Cargo.lock" => cargo_lock,
        "uv.lock" => uv_lock,
        "poetry.lock" => poetry_lock,
        "go.mod" => go_mod,
        "go.sum" => go_sum,
        "Gemfile.lock" => gemfile_lock,
        "composer.lock" => composer_lock,
        n if n.starts_with("requirements") && n.ends_with(".txt") => requirements_txt,
        _ => return None,
    })
}

/// Every package pinned by a lockfile under `root`, and the lockfiles that could
/// not be read (with why). Nothing is dropped silently.
pub fn discover(root: &Path) -> (Vec<Package>, Vec<Skipped>) {
    let mut packages = std::collections::BTreeSet::new();
    let mut skipped = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.depth() == 0
                || !(e.file_type().is_dir()
                    && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        });
    for e in walker.flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let file_name = e.file_name().to_string_lossy();
        let Some(parse) = parser_for(&file_name) else {
            continue;
        };
        // go.sum also keeps versions the build no longer uses: go.mod decides.
        if file_name == "go.sum" && e.path().with_file_name("go.mod").is_file() {
            continue;
        }
        let rel = e
            .path()
            .strip_prefix(root)
            .unwrap_or(e.path())
            .to_string_lossy()
            .replace('\\', "/");
        let text = match e.metadata() {
            Ok(m) if m.len() > MAX_LOCKFILE => Err("larger than 64 MiB".to_string()),
            _ => std::fs::read(e.path())
                .map_err(|err| format!("cannot read it: {err}"))
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
        };
        match text.and_then(|t| parse(&t)) {
            Ok(list) => {
                packages.extend(list.into_iter().map(|(ecosystem, name, version)| Package {
                    ecosystem,
                    name,
                    version,
                    source: rel.clone(),
                }))
            }
            Err(reason) => skipped.push(Skipped { path: rel, reason }),
        }
    }
    (packages.into_iter().collect(), skipped)
}

/// Packages that agents run at an exact version (`npx pkg@1.2.3`, `uvx pkg==1.2.3`).
pub fn agent_packages(root: &Path, reg: &Registry) -> Vec<Package> {
    let Ok(res) = crate::scan::scan(root, reg) else {
        return Vec::new();
    };
    let mut out = std::collections::BTreeSet::new();
    for file in &res.files {
        for (trigger, kind, name, version) in crate::unpinned::pinned_packages(&file.entries) {
            let ecosystem = match kind {
                crate::unpinned::PkgKind::Npm => Ecosystem::Npm,
                crate::unpinned::PkgKind::Python => Ecosystem::PyPI,
                crate::unpinned::PkgKind::Image => continue,
            };
            out.insert(Package {
                ecosystem,
                name,
                version,
                source: format!("agent:{}#{trigger}", file.path),
            });
        }
    }
    out.into_iter().collect()
}

/// A registry release, not a path, URL, alias or workspace link.
fn plain_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit())
        && !v.contains(':')
        && !v.contains('/')
        && v.len() <= 128
}

fn json(text: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(text).map_err(|e| format!("not valid JSON: {e}"))
}

fn npm_name_after_node_modules(key: &str) -> Option<&str> {
    key.rfind("node_modules/")
        .map(|i| &key[i + "node_modules/".len()..])
}

fn package_lock(text: &str) -> Parsed {
    let v = json(text)?;
    let lv = v
        .get("lockfileVersion")
        .and_then(|x| x.as_u64())
        .ok_or("no lockfileVersion")?;
    let mut out = Vec::new();
    match lv {
        2 | 3 => {
            let pk = v
                .get("packages")
                .and_then(|x| x.as_object())
                .ok_or("no `packages` map")?;
            for (key, entry) in pk {
                let Some(name) = npm_name_after_node_modules(key) else {
                    continue;
                };
                if entry.get("link").and_then(|x| x.as_bool()) == Some(true) {
                    continue;
                }
                let name = entry.get("name").and_then(|x| x.as_str()).unwrap_or(name);
                if let Some(ver) = entry
                    .get("version")
                    .and_then(|x| x.as_str())
                    .filter(|x| plain_version(x))
                {
                    out.push((Ecosystem::Npm, name.to_string(), ver.to_string()));
                }
            }
        }
        1 => {
            fn walk(
                deps: &serde_json::Map<String, serde_json::Value>,
                out: &mut Vec<(Ecosystem, String, String)>,
            ) {
                for (name, entry) in deps {
                    if let Some(ver) = entry
                        .get("version")
                        .and_then(|x| x.as_str())
                        .filter(|x| plain_version(x))
                    {
                        out.push((Ecosystem::Npm, name.clone(), ver.to_string()));
                    }
                    if let Some(inner) = entry.get("dependencies").and_then(|x| x.as_object()) {
                        walk(inner, out);
                    }
                }
            }
            if let Some(d) = v.get("dependencies").and_then(|x| x.as_object()) {
                walk(d, &mut out);
            }
        }
        n => return Err(format!("unsupported lockfileVersion {n}")),
    }
    Ok(out)
}

/// `name@1.2.3`, `@scope/name@1.2.3`: split at the last `@` after the first character.
fn split_at_version(s: &str) -> Option<(&str, &str)> {
    let i = s[1..].rfind('@')? + 1;
    Some((&s[..i], &s[i + 1..]))
}

fn pnpm_lock(text: &str) -> Parsed {
    let lv = text
        .lines()
        .find_map(|l| l.strip_prefix("lockfileVersion:"))
        .map(|v| v.trim().trim_matches(['\'', '"']).to_string())
        .ok_or("no lockfileVersion")?;
    let major: u32 = lv
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .ok_or(format!("unreadable lockfileVersion {lv}"))?;
    if !(5..=9).contains(&major) {
        return Err(format!("unsupported lockfileVersion {lv}"));
    }
    let mut out = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            in_section = matches!(line.trim_end(), "packages:" | "snapshots:");
            continue;
        }
        // Keys sit at two spaces: `  /name@1.2.3:` or `  'name@1.2.3(peer)': {}`.
        if !in_section || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let key = line.trim();
        let Some(colon) = key.rfind(':') else {
            continue;
        };
        let key = key[..colon].trim().trim_matches(['\'', '"']);
        let key = key.split('(').next().unwrap_or(key);
        let key = key.strip_prefix('/').unwrap_or(key);
        let (name, version) = if major == 5 {
            // `name/1.2.3` or `@scope/name/1.2.3_peer@x`.
            let Some(i) = key.rfind('/') else { continue };
            let ver = &key[i + 1..];
            (&key[..i], ver.split('_').next().unwrap_or(ver))
        } else {
            let Some(x) = split_at_version(key) else {
                continue;
            };
            x
        };
        if plain_version(version) && !name.is_empty() {
            out.push((Ecosystem::Npm, name.to_string(), version.to_string()));
        }
    }
    Ok(out)
}

fn yarn_lock(text: &str) -> Parsed {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            name = None;
            let header = line.trim_end().trim_end_matches(':');
            if header == "__metadata" {
                continue;
            }
            let first = header
                .split(", ")
                .next()
                .unwrap_or(header)
                .trim_matches('"');
            let Some((n, spec)) = split_at_version(first) else {
                continue;
            };
            // berry: `name@npm:^1`; skip workspaces, links, patches, git and files.
            let n = n.strip_suffix("@npm").unwrap_or(n);
            let local = [
                "workspace:",
                "link:",
                "portal:",
                "file:",
                "patch:",
                "git",
                "http",
                "exec:",
            ]
            .iter()
            .any(|p| spec.starts_with(p) || first.contains(&format!("@{p}")));
            if !local {
                name = Some(n.to_string());
            }
            continue;
        }
        let t = line.trim();
        if let Some(n) = &name
            && let Some(v) = t
                .strip_prefix("version ")
                .or_else(|| t.strip_prefix("version: "))
        {
            let v = v.trim().trim_matches('"');
            if plain_version(v) {
                out.push((Ecosystem::Npm, n.clone(), v.to_string()));
            }
            name = None;
        }
    }
    if out.is_empty()
        && !text.contains("yarn lockfile")
        && !text.contains("__metadata")
        && !text.trim().is_empty()
    {
        return Err("not a yarn lockfile".into());
    }
    Ok(out)
}

fn bun_lock(text: &str) -> Parsed {
    let v = crate::jsonc::parse(text).map_err(|e| format!("not valid JSONC: {e}"))?;
    if v.get("lockfileVersion").is_none() {
        return Err("no lockfileVersion".into());
    }
    let pk = v
        .get("packages")
        .and_then(|x| x.as_object())
        .ok_or("no `packages` map")?;
    let mut out = Vec::new();
    for entry in pk.values() {
        let Some(id) = entry.get(0).and_then(|x| x.as_str()) else {
            continue;
        };
        if let Some((name, ver)) = split_at_version(id)
            && plain_version(ver)
        {
            out.push((Ecosystem::Npm, name.to_string(), ver.to_string()));
        }
    }
    Ok(out)
}

fn toml_doc(text: &str) -> Result<toml::Value, String> {
    toml::from_str(text).map_err(|e| format!("not valid TOML: {}", e.message()))
}

/// The `[[package]]` entries; `required` when a valid lockfile always has at
/// least one (Cargo and uv list the project itself).
fn toml_packages(doc: &toml::Value, required: bool) -> Result<Vec<toml::Value>, String> {
    match doc.get("package") {
        Some(p) => p
            .as_array()
            .cloned()
            .ok_or_else(|| "`package` is not a list of tables".to_string()),
        None if required => Err("no [[package]] entries".into()),
        None => Ok(Vec::new()),
    }
}

/// The top-level `version` number, checked against the ones this reader knows.
fn known_version(doc: &toml::Value, known: &[i64], what: &str) -> Result<(), String> {
    match doc.get("version").map(|v| v.as_integer()) {
        None => Ok(()),
        Some(Some(v)) if known.contains(&v) => Ok(()),
        Some(Some(v)) => Err(format!("unsupported {what} version {v}")),
        Some(None) => Err(format!("{what} `version` is not a number")),
    }
}

fn str_of<'a>(p: &'a toml::Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(|x| x.as_str())
}

fn cargo_lock(text: &str) -> Parsed {
    let doc = toml_doc(text)?;
    // Versions 1 and 2 have no `version` key.
    known_version(&doc, &[3, 4], "Cargo.lock")?;
    Ok(toml_packages(&doc, true)?
        .iter()
        .filter(|p| {
            str_of(p, "source")
                .is_some_and(|s| s.starts_with("registry+") || s.starts_with("sparse+"))
        })
        .filter_map(|p| {
            Some((
                Ecosystem::CratesIo,
                str_of(p, "name")?.to_string(),
                str_of(p, "version")?.to_string(),
            ))
        })
        .collect())
}

fn uv_lock(text: &str) -> Parsed {
    let doc = toml_doc(text)?;
    if doc.get("version").is_none() {
        return Err("no `version` key".into());
    }
    known_version(&doc, &[1], "uv.lock")?;
    Ok(toml_packages(&doc, true)?
        .iter()
        .filter(|p| p.get("source").and_then(|s| s.get("registry")).is_some())
        .filter_map(|p| {
            Some((
                Ecosystem::PyPI,
                str_of(p, "name")?.to_string(),
                str_of(p, "version")?.to_string(),
            ))
        })
        .collect())
}

fn poetry_lock(text: &str) -> Parsed {
    let doc = toml_doc(text)?;
    if doc
        .get("metadata")
        .and_then(|m| m.get("lock-version"))
        .is_none()
    {
        return Err("no [metadata] lock-version".into());
    }
    Ok(toml_packages(&doc, false)?
        .iter()
        .filter(|p| {
            p.get("source")
                .and_then(|s| s.get("type"))
                .and_then(|t| t.as_str())
                .is_none_or(|t| t == "legacy")
        })
        .filter_map(|p| {
            Some((
                Ecosystem::PyPI,
                str_of(p, "name")?.to_string(),
                str_of(p, "version")?.to_string(),
            ))
        })
        .collect())
}

fn requirements_txt(text: &str) -> Parsed {
    static PIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([0-9][^\s;#\\,]*)\s*(?:[;#\\].*)?$").unwrap()
    });
    Ok(text
        .lines()
        .filter_map(|l| PIN.captures(l.trim()))
        .map(|c| (Ecosystem::PyPI, c[1].to_string(), c[2].to_string()))
        .collect())
}

/// `require` lines of a go.mod (Go 1.17+ lists every module in the build),
/// with `replace` applied; modules replaced by a local path are left out.
fn go_mod(text: &str) -> Parsed {
    let mut required: Vec<(String, String)> = Vec::new();
    // (module, version it applies to, target module and version; None = local path)
    type Replace = (String, Option<String>, Option<(String, String)>);
    let mut replace: Vec<Replace> = Vec::new();
    let mut block: Option<&str> = None;
    let mut saw_module = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            block = None;
            continue;
        }
        let (directive, rest) = match block {
            Some(d) => (d, line),
            None => {
                let (d, r) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
                let r = r.trim();
                if r == "(" {
                    block = Some(match d {
                        "require" => "require",
                        "replace" => "replace",
                        _ => "other",
                    });
                    continue;
                }
                (d, r)
            }
        };
        match directive {
            "module" => saw_module = true,
            "require" => {
                let f: Vec<&str> = rest.split_whitespace().collect();
                if let [m, v] = f[..] {
                    required.push((m.to_string(), v.to_string()));
                }
            }
            "replace" => {
                if let Some((from, to)) = rest.split_once("=>") {
                    let from: Vec<&str> = from.split_whitespace().collect();
                    let to: Vec<&str> = to.split_whitespace().collect();
                    let target = match to[..] {
                        [m, v] => Some((m.to_string(), v.to_string())),
                        _ => None, // a local directory
                    };
                    if let Some(m) = from.first() {
                        replace.push((m.to_string(), from.get(1).map(|v| v.to_string()), target));
                    }
                }
            }
            _ => {}
        }
    }
    if !saw_module {
        return Err("no `module` line".into());
    }
    let mut out = Vec::new();
    for (m, v) in required {
        let rule = replace
            .iter()
            .find(|(from, ver, _)| *from == m && ver.as_ref().is_none_or(|x| *x == v));
        match rule {
            Some((_, _, None)) => {}
            Some((_, _, Some((nm, nv)))) => out.push((Ecosystem::Go, nm.clone(), nv.clone())),
            None => out.push((Ecosystem::Go, m, v)),
        }
    }
    Ok(out)
}

fn go_sum(text: &str) -> Parsed {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [module, version, hash] = parts[..] else {
            return Err(format!("line {} is not `module version hash`", n + 1));
        };
        if !hash.starts_with("h1:") {
            return Err(format!("line {} has no h1: hash", n + 1));
        }
        if version.ends_with("/go.mod") || !version.starts_with('v') {
            continue;
        }
        out.push((Ecosystem::Go, module.to_string(), version.to_string()));
    }
    out.dedup();
    Ok(out)
}

fn gemfile_lock(text: &str) -> Parsed {
    let mut out = Vec::new();
    let mut section = "";
    let mut in_specs = false;
    let mut gem_specs = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            section = line.trim();
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            gem_specs |= section == "GEM";
            continue;
        }
        // Gems sit at four spaces; their dependencies at six.
        if section != "GEM" || !in_specs || !line.starts_with("    ") || line.starts_with("      ")
        {
            continue;
        }
        let t = line.trim();
        let (Some(open), Some(close)) = (t.find(" ("), t.rfind(')')) else {
            continue;
        };
        let name = &t[..open];
        let raw = &t[open + 2..close];
        // `1.15.4-x86_64-linux`: drop the platform.
        let version = match raw.find('-') {
            Some(i) if raw[i + 1..].chars().any(|c| c.is_ascii_alphabetic()) => &raw[..i],
            _ => raw,
        };
        if plain_version(version) {
            out.push((Ecosystem::RubyGems, name.to_string(), version.to_string()));
        }
    }
    if !gem_specs && !text.lines().any(|l| l == "PATH" || l == "GIT") {
        return Err("no GEM specs section".into());
    }
    Ok(out)
}

fn composer_lock(text: &str) -> Parsed {
    let v = json(text)?;
    for key in ["packages", "packages-dev"] {
        if v.get(key).is_some_and(|x| !x.is_array()) {
            return Err(format!("`{key}` is not a list"));
        }
    }
    if v.get("packages").is_none() {
        return Err("no `packages` list".into());
    }
    let mut out = Vec::new();
    for key in ["packages", "packages-dev"] {
        for p in v.get(key).and_then(|x| x.as_array()).into_iter().flatten() {
            let (Some(name), Some(ver)) = (
                p.get("name").and_then(|x| x.as_str()),
                p.get("version").and_then(|x| x.as_str()),
            ) else {
                continue;
            };
            let ver = ver.strip_prefix('v').unwrap_or(ver);
            if plain_version(ver) {
                out.push((Ecosystem::Packagist, name.to_string(), ver.to_string()));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    type Row = (Ecosystem, String, String, String);

    fn found(files: &[(&str, &str)]) -> (Vec<Row>, Vec<Skipped>) {
        let d = tempfile::tempdir().unwrap();
        for (p, t) in files {
            let abs = d.path().join(p);
            fs::create_dir_all(abs.parent().unwrap()).unwrap();
            fs::write(abs, t).unwrap();
        }
        let (mut pk, sk) = discover(d.path());
        pk.sort();
        (
            pk.into_iter()
                .map(|p| (p.ecosystem, p.name, p.version, p.source))
                .collect(),
            sk,
        )
    }

    fn one(path: &str, text: &str) -> Vec<(String, String)> {
        let (p, s) = found(&[(path, text)]);
        assert!(s.is_empty(), "{s:?}");
        let mut v: Vec<(String, String)> = p
            .into_iter()
            .map(|(_, n, v, src)| {
                assert_eq!(src, path);
                (n, v)
            })
            .collect();
        v.sort();
        v
    }

    fn pairs(x: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = x
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn package_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion": 3, "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/@scope/x": {"version": "2.0.0"},
            "node_modules/a/node_modules/lodash": {"version": "3.10.1"},
            "node_modules/local": {"link": true, "resolved": "../local"},
            "node_modules/gitdep": {"version": "git+ssh://git@github.com/o/r.git#abc"}
        }}"#;
        assert_eq!(
            one("package-lock.json", v3),
            pairs(&[
                ("lodash", "4.17.20"),
                ("@scope/x", "2.0.0"),
                ("lodash", "3.10.1")
            ])
        );
        let v1 = r#"{"lockfileVersion": 1, "dependencies": {
            "minimist": {"version": "1.2.0", "dependencies": {"inner": {"version": "0.1.0"}}},
            "aliased": {"version": "npm:other@1.0.0"}
        }}"#;
        assert_eq!(
            one("web/package-lock.json", v1),
            pairs(&[("minimist", "1.2.0"), ("inner", "0.1.0")])
        );
    }

    #[test]
    fn pnpm_v5_v6_v9() {
        let v5 = "lockfileVersion: 5.4\n\npackages:\n\n  /left-pad/1.3.0:\n    resolution: {integrity: sha512-x}\n\n  /@babel/core/7.1.0_react@18.0.0:\n    dev: true\n";
        assert_eq!(
            one("pnpm-lock.yaml", v5),
            pairs(&[("left-pad", "1.3.0"), ("@babel/core", "7.1.0")])
        );
        let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n\n  /@types/node@20.1.0(typescript@5.0.0):\n    dev: true\n";
        assert_eq!(
            one("pnpm-lock.yaml", v6),
            pairs(&[("left-pad", "1.3.0"), ("@types/node", "20.1.0")])
        );
        let v9 = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: ^1\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-x}\n\n  '@scope/x@2.0.0':\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  left-pad@1.3.0: {}\n\n  '@scope/x@2.0.0(peer@1.0.0)': {}\n";
        assert_eq!(
            one("pnpm-lock.yaml", v9),
            pairs(&[("left-pad", "1.3.0"), ("@scope/x", "2.0.0")])
        );
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn lockfile v1\n\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.13\"\n  resolved \"https://registry.yarnpkg.com/x\"\n\nlodash@^4.17.0:\n  version \"4.17.21\"\n";
        assert_eq!(
            one("yarn.lock", v1),
            pairs(&[("@babel/code-frame", "7.12.13"), ("lodash", "4.17.21")])
        );
        let berry = "__metadata:\n  version: 6\n  cacheKey: 8\n\n\"@babel/core@npm:^7.0.0\":\n  version: 7.22.5\n  resolution: \"@babel/core@npm:7.22.5\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n\n\"lodash@npm:^4.17.0, lodash@npm:^4.17.20\":\n  version: 4.17.21\n";
        assert_eq!(
            one("yarn.lock", berry),
            pairs(&[("@babel/core", "7.22.5"), ("lodash", "4.17.21")])
        );
    }

    #[test]
    fn bun_lock() {
        let t = "{\n  // bun\n  \"lockfileVersion\": 1,\n  \"workspaces\": {\"\": {\"name\": \"app\"}},\n  \"packages\": {\n    \"left-pad\": [\"left-pad@1.3.0\", \"\", {}, \"sha512-x\"],\n    \"@scope/x\": [\"@scope/x@2.0.0\", \"\", {}, \"sha512-y\"],\n    \"app\": [\"app@workspace:.\"],\n  },\n}\n";
        assert_eq!(
            one("bun.lock", t),
            pairs(&[("left-pad", "1.3.0"), ("@scope/x", "2.0.0")])
        );
    }

    #[test]
    fn cargo_uv_poetry_requirements() {
        let cargo = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"gitdep\"\nversion = \"0.2.0\"\nsource = \"git+https://github.com/o/r#abc\"\n";
        assert_eq!(one("Cargo.lock", cargo), pairs(&[("serde", "1.0.100")]));
        let uv = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(one("uv.lock", uv), pairs(&[("requests", "2.31.0")]));
        let poetry = "[[package]]\nname = \"django\"\nversion = \"3.2.0\"\n\n[[package]]\nname = \"mylib\"\nversion = \"0.1.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/o/r\"\n\n[metadata]\nlock-version = \"2.0\"\n";
        assert_eq!(one("poetry.lock", poetry), pairs(&[("django", "3.2.0")]));
        let req = "# comment\nrequests==2.31.0 \\\n    --hash=sha256:abc\nuvicorn[standard]==0.23.2 ; python_version >= \"3.8\"\nflask>=2.0\n-e .\nDjango == 4.2.1\n";
        assert_eq!(
            one("requirements-dev.txt", req),
            pairs(&[
                ("requests", "2.31.0"),
                ("uvicorn", "0.23.2"),
                ("Django", "4.2.1")
            ])
        );
    }

    #[test]
    fn go_gems_composer() {
        let gosum = "github.com/pkg/errors v0.9.1 h1:abc=\ngithub.com/pkg/errors v0.9.1/go.mod h1:def=\ngolang.org/x/text v0.3.7 h1:ghi=\n";
        assert_eq!(
            one("go.sum", gosum),
            pairs(&[
                ("github.com/pkg/errors", "v0.9.1"),
                ("golang.org/x/text", "v0.3.7")
            ])
        );
        let gems = "GIT\n  remote: https://github.com/o/r\n  specs:\n    fromgit (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (7.0.4)\n      rack (~> 2.0)\n    nokogiri (1.15.4-x86_64-linux)\n    rack (2.2.8)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(
            one("Gemfile.lock", gems),
            pairs(&[
                ("actionpack", "7.0.4"),
                ("nokogiri", "1.15.4"),
                ("rack", "2.2.8")
            ])
        );
        let composer = r#"{"packages": [{"name": "monolog/monolog", "version": "2.9.1"}, {"name": "acme/dev-only", "version": "dev-main"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "v9.6.0"}]}"#;
        assert_eq!(
            one("composer.lock", composer),
            pairs(&[("monolog/monolog", "2.9.1"), ("phpunit/phpunit", "9.6.0")])
        );
    }

    #[test]
    fn ecosystems_and_skipped_dirs() {
        let (p, _) = found(&[
            (
                "Cargo.lock",
                "version = 4\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            ),
            (
                "node_modules/x/package-lock.json",
                r#"{"lockfileVersion": 3, "packages": {"node_modules/y": {"version": "1.0.0"}}}"#,
            ),
            ("target/debug/Cargo.lock", "version = 4\n"),
        ]);
        assert_eq!(
            p,
            [(
                Ecosystem::CratesIo,
                "serde".into(),
                "1.0.0".into(),
                "Cargo.lock".into()
            )]
        );
        assert_eq!(Ecosystem::CratesIo.osv_name(), "crates.io");
    }

    /// Files that parse but are not the lockfile they are named after, or are a
    /// version we do not know, are listed as skipped, never read as "no packages".
    #[test]
    fn unrecognised_lockfiles_are_skipped_not_empty() {
        let (pk, sk) = found(&[
            ("a/Cargo.lock", "version = 4\n"),
            (
                "b/Cargo.lock",
                "version = 9\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            ),
            ("c/uv.lock", "version = 1\n"),
            (
                "d/uv.lock",
                "version = 7\n[[package]]\nname = \"x\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            ("e/poetry.lock", "hello = 1\n"),
            ("f/composer.lock", r#"{"packages":"oops"}"#),
            ("g/Gemfile.lock", "this is not a gemfile lock\n"),
            ("h/go.sum", "not a go sum\n"),
        ]);
        assert!(pk.is_empty(), "{pk:?}");
        let paths: Vec<&str> = sk.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "a/Cargo.lock",
                "b/Cargo.lock",
                "c/uv.lock",
                "d/uv.lock",
                "e/poetry.lock",
                "f/composer.lock",
                "g/Gemfile.lock",
                "h/go.sum"
            ],
            "{sk:?}"
        );
        // Real empty lockfiles still read as empty, not skipped.
        let (_, ok) = found(&[
            (
                "p/poetry.lock",
                "package = []\n\n[metadata]\nlock-version = \"2.0\"\n",
            ),
            ("q/go.sum", ""),
            ("r/composer.lock", r#"{"packages":[],"packages-dev":[]}"#),
            (
                "s/Gemfile.lock",
                "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n",
            ),
        ]);
        assert!(ok.is_empty(), "{ok:?}");
    }

    /// `go.sum` keeps hashes of versions the build no longer uses; with a
    /// `go.mod` beside it, the versions come from `require` (after `replace`).
    #[test]
    fn go_versions_come_from_go_mod() {
        let sum = "golang.org/x/text v0.3.0 h1:AAAA=\ngolang.org/x/text v0.3.0/go.mod h1:BBBB=\ngolang.org/x/text v0.3.8 h1:CCCC=\nexample.com/old v1.0.0 h1:DDDD=\n";
        let module = "module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.8\n\nrequire (\n\tgithub.com/a/b v1.2.3 // indirect\n\texample.com/old v1.0.0\n\texample.com/local v0.1.0\n)\n\nreplace example.com/old => example.com/new v2.0.0\n\nreplace example.com/local => ../local\n";
        let (pk, sk) = found(&[("svc/go.sum", sum), ("svc/go.mod", module)]);
        assert!(sk.is_empty(), "{sk:?}");
        let got: Vec<(String, String, String)> =
            pk.into_iter().map(|(_, n, v, src)| (n, v, src)).collect();
        assert_eq!(
            got,
            [
                (
                    "example.com/new".to_string(),
                    "v2.0.0".to_string(),
                    "svc/go.mod".to_string()
                ),
                (
                    "github.com/a/b".into(),
                    "v1.2.3".into(),
                    "svc/go.mod".into()
                ),
                (
                    "golang.org/x/text".into(),
                    "v0.3.8".into(),
                    "svc/go.mod".into()
                ),
            ]
        );
        // Without go.mod, go.sum is still read.
        let (alone, _) = found(&[("go.sum", sum)]);
        assert_eq!(alone.len(), 3, "{alone:?}");
    }

    #[test]
    fn corrupt_lockfile_is_skipped_with_reason() {
        let (p, s) = found(&[
            ("package-lock.json", "{not json"),
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '42.0'\npackages:\n  a@1.0.0: {}\n",
            ),
            ("Cargo.lock", "[[package]\n"),
        ]);
        assert!(p.is_empty(), "{p:?}");
        let mut paths: Vec<&str> = s.iter().map(|x| x.path.as_str()).collect();
        paths.sort();
        assert_eq!(paths, ["Cargo.lock", "package-lock.json", "pnpm-lock.yaml"]);
        assert!(s.iter().all(|x| !x.reason.is_empty()));
        assert!(s.iter().any(|x| x.reason.contains("42")), "{s:?}");
    }

    #[test]
    fn agent_packages_from_mcp_json() {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join(".mcp.json"),
            r#"{"mcpServers": {
                "a": {"command": "npx", "args": ["-y", "@acme/srv@1.2.3"]},
                "b": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
                "c": {"command": "npx", "args": ["-y", "unpinned-thing"]},
                "d": {"command": "docker", "args": ["run", "img@sha256:0000000000000000000000000000000000000000000000000000000000000000"]}
            }}"#,
        )
        .unwrap();
        let mut got: Vec<(Ecosystem, String, String, String)> =
            agent_packages(d.path(), &Registry::builtin())
                .into_iter()
                .map(|p| (p.ecosystem, p.name, p.version, p.source))
                .collect();
        got.sort();
        assert_eq!(
            got,
            [
                (
                    Ecosystem::Npm,
                    "@acme/srv".into(),
                    "1.2.3".into(),
                    "agent:.mcp.json#mcp:a".into()
                ),
                (
                    Ecosystem::PyPI,
                    "mcp-server-fetch".into(),
                    "2025.4.7".into(),
                    "agent:.mcp.json#mcp:b".into()
                ),
            ]
        );
    }
}
