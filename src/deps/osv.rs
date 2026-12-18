//! Known advisories from OSV (osv.dev): online through its API, offline from
//! its per-ecosystem database exports.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use super::{Ecosystem, Package};
use crate::model::Severity;

pub const DEFAULT_API: &str = "https://api.osv.dev";
pub const DEFAULT_DB_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub fixed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DepFinding {
    pub package: Package,
    pub advisories: Vec<Advisory>,
}

const BODY_LIMIT: u64 = 8 * 1024 * 1024;
const BATCH: usize = 1000;
const MAX_PAGES: usize = 100;
/// The largest export (npm) is a few hundred MiB; refuse anything absurd.
const ZIP_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const ENTRY_LIMIT: u64 = 16 * 1024 * 1024;

fn api_err(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "could not reach OSV: {e} (use --offline with a database from `execlock deps update-db`)"
    )
}

fn http(
    url: &str,
    timeout: Duration,
    post: Option<&Value>,
) -> Result<ureq::http::Response<ureq::Body>> {
    if !crate::net::allowed_url(url) {
        anyhow::bail!("OSV URL must be https: {url}");
    }
    let agent = crate::net::agent(timeout);
    let resp = match post {
        Some(body) => agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(body.to_string()),
        None => agent.get(url).call(),
    }
    .map_err(api_err)?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(api_err(format!("HTTP {status} for {url}")));
    }
    Ok(resp)
}

fn json_of(url: &str, timeout: Duration, post: Option<&Value>) -> Result<Value> {
    let mut resp = http(url, timeout, post)?;
    let text = resp
        .body_mut()
        .with_config()
        .limit(BODY_LIMIT)
        .read_to_string()
        .map_err(api_err)?;
    serde_json::from_str(&text).map_err(|_| api_err(format!("{url} did not return JSON")))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Every package with at least one advisory, asking the OSV API. Any network or
/// API failure is an error: an unanswered query never reads as "no advisories".
pub fn query_online(pkgs: &[Package], base: &str, timeout: Duration) -> Result<Vec<DepFinding>> {
    let base = base.trim_end_matches('/');
    let unique: Vec<(Ecosystem, &str, &str)> = {
        let mut u: Vec<_> = pkgs
            .iter()
            .map(|p| (p.ecosystem, p.name.as_str(), p.version.as_str()))
            .collect();
        u.sort();
        u.dedup();
        u
    };
    let mut ids_for: Vec<Vec<String>> = vec![Vec::new(); unique.len()];
    for (chunk_no, chunk) in unique.chunks(BATCH).enumerate() {
        let offset = chunk_no * BATCH;
        // (index into `unique`, page token)
        let mut pending: Vec<(usize, Option<String>)> =
            (0..chunk.len()).map(|i| (offset + i, None)).collect();
        for _ in 0..MAX_PAGES {
            if pending.is_empty() {
                break;
            }
            let queries: Vec<Value> = pending
                .iter()
                .map(|(i, tok)| {
                    let (eco, name, version) = unique[*i];
                    let mut q = serde_json::json!({"package": {"name": name, "ecosystem": eco.osv_name()}, "version": version});
                    if let Some(t) = tok {
                        q["page_token"] = Value::String(t.clone());
                    }
                    q
                })
                .collect();
            let resp = json_of(
                &format!("{base}/v1/querybatch"),
                timeout,
                Some(&serde_json::json!({"queries": queries})),
            )?;
            let results = resp
                .get("results")
                .and_then(|r| r.as_array())
                .ok_or_else(|| api_err("querybatch answer has no results"))?;
            if results.len() != pending.len() {
                return Err(api_err("querybatch answered a different number of results"));
            }
            let mut next = Vec::new();
            for ((i, _), r) in pending.iter().zip(results) {
                for v in r
                    .get("vulns")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    if let Some(id) = v
                        .get("id")
                        .and_then(|x| x.as_str())
                        .filter(|id| valid_id(id))
                    {
                        ids_for[*i].push(id.to_string());
                    }
                }
                if let Some(t) = r
                    .get("next_page_token")
                    .and_then(|t| t.as_str())
                    .filter(|t| !t.is_empty())
                {
                    next.push((*i, Some(t.to_string())));
                }
            }
            pending = next;
        }
    }
    let mut all_ids: Vec<&String> = ids_for.iter().flatten().collect();
    all_ids.sort();
    all_ids.dedup();
    // Details once per advisory, eight requests at a time.
    let mut details: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    let per = all_ids.len().div_ceil(8).max(1);
    let fetched: Vec<Result<Vec<(String, Value)>>> = std::thread::scope(|sc| {
        let handles: Vec<_> = all_ids
            .chunks(per)
            .map(|chunk| {
                sc.spawn(move || {
                    chunk
                        .iter()
                        .map(|id| {
                            Ok((
                                (*id).clone(),
                                json_of(&format!("{base}/v1/vulns/{id}"), timeout, None)?,
                            ))
                        })
                        .collect()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(api_err("a worker thread failed")))
            })
            .collect()
    });
    for r in fetched {
        details.extend(r?);
    }
    let mut out = Vec::new();
    for p in pkgs {
        let Ok(i) = unique.binary_search(&(p.ecosystem, p.name.as_str(), p.version.as_str()))
        else {
            continue;
        };
        let mut ids = ids_for[i].clone();
        ids.sort();
        ids.dedup();
        let advisories: Vec<Advisory> = ids
            .iter()
            .map(|id| {
                let v = &details[id];
                let fixed = affects(p.ecosystem, &p.name, &p.version, v).flatten();
                advisory(v, id, fixed)
            })
            .collect();
        push(&mut out, p, advisories);
    }
    Ok(out)
}

fn advisory(v: &Value, id: &str, fixed: Option<String>) -> Advisory {
    let summary = v
        .get("summary")
        .and_then(|x| x.as_str())
        .filter(|x| !x.is_empty())
        .or_else(|| {
            v.get("details")
                .and_then(|x| x.as_str())
                .and_then(|d| d.lines().next())
        })
        .unwrap_or("")
        .trim();
    let summary = if summary.chars().count() > 120 {
        format!(
            "{}…",
            summary.chars().take(119).collect::<String>().trim_end()
        )
    } else {
        summary.to_string()
    };
    Advisory {
        id: id.to_string(),
        aliases: v
            .get("aliases")
            .and_then(|a| a.as_array())
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(String::from))
            .collect(),
        summary,
        severity: severity_of(v),
        fixed,
    }
}

fn push(out: &mut Vec<DepFinding>, p: &Package, mut advisories: Vec<Advisory>) {
    if advisories.is_empty() {
        return;
    }
    advisories.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    out.push(DepFinding {
        package: p.clone(),
        advisories,
    });
}

/// Names as each registry treats them: PyPI per PEP 503, Packagist lowercase.
fn norm_name(eco: Ecosystem, name: &str) -> String {
    match eco {
        Ecosystem::PyPI => {
            let mut out = String::new();
            let mut sep = false;
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep && !out.is_empty() {
                        out.push('-');
                    }
                    sep = false;
                    out.push(c.to_ascii_lowercase());
                }
            }
            out
        }
        Ecosystem::Packagist => name.to_ascii_lowercase(),
        _ => name.to_string(),
    }
}

/// Whether advisory `v` affects `name@version`: `None` if not, `Some(fixed)` if
/// it does, with the lowest fixed version above `version` when one is listed.
fn affects(eco: Ecosystem, name: &str, version: &str, v: &Value) -> Option<Option<String>> {
    let want = norm_name(eco, name);
    let mut hit = false;
    let mut fixed: Option<String> = None;
    for a in v
        .get("affected")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
    {
        let pkg = a.get("package");
        let same = pkg
            .and_then(|p| p.get("ecosystem"))
            .and_then(|e| e.as_str())
            == Some(eco.osv_name())
            && pkg
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(|n| norm_name(eco, n))
                .as_deref()
                == Some(want.as_str());
        if !same {
            continue;
        }
        if a.get("versions")
            .and_then(|x| x.as_array())
            .is_some_and(|vs| {
                vs.iter().any(|x| {
                    x.as_str()
                        .is_some_and(|x| compare(eco, x, version) == Ordering::Equal)
                })
            })
        {
            hit = true;
        }
        for r in a
            .get("ranges")
            .and_then(|x| x.as_array())
            .into_iter()
            .flatten()
        {
            if !matches!(
                r.get("type").and_then(|t| t.as_str()),
                Some("ECOSYSTEM" | "SEMVER")
            ) {
                continue;
            }
            let mut events: Vec<(u8, String)> = Vec::new();
            for e in r
                .get("events")
                .and_then(|x| x.as_array())
                .into_iter()
                .flatten()
            {
                for (k, rank) in [("introduced", 0u8), ("fixed", 1), ("last_affected", 2)] {
                    if let Some(x) = e.get(k).and_then(|x| x.as_str()) {
                        events.push((rank, x.to_string()));
                    }
                }
            }
            events.sort_by(|a, b| compare(eco, &a.1, &b.1).then(a.0.cmp(&b.0)));
            let mut in_range = false;
            for (rank, ev) in &events {
                let c = compare(eco, ev, version);
                match rank {
                    0 if c != Ordering::Greater => in_range = true,
                    1 if c != Ordering::Greater => in_range = false,
                    2 if c == Ordering::Less => in_range = false,
                    _ => {}
                }
            }
            if in_range {
                hit = true;
                for (rank, ev) in &events {
                    if *rank == 1
                        && compare(eco, ev, version) == Ordering::Greater
                        && fixed
                            .as_deref()
                            .is_none_or(|f| compare(eco, ev, f) == Ordering::Less)
                    {
                        fixed = Some(ev.clone());
                    }
                }
            }
        }
    }
    hit.then_some(fixed)
}

/// Every package with at least one advisory, from a database `update_db` wrote.
pub fn query_offline(pkgs: &[Package], db_dir: &Path) -> Result<Vec<DepFinding>> {
    use std::collections::{BTreeSet, HashMap};
    let ecos: BTreeSet<Ecosystem> = pkgs.iter().map(|p| p.ecosystem).collect();
    let mut by_name: HashMap<(Ecosystem, String), Vec<Value>> = HashMap::new();
    for eco in ecos {
        let dir = db_dir.join(eco.osv_name());
        if !dir.is_dir() {
            anyhow::bail!(
                "no offline advisory database for {} in {}; run `execlock deps update-db --ecosystem {}`",
                eco.osv_name(),
                db_dir.display(),
                eco.osv_name()
            );
        }
        let wanted: BTreeSet<String> = pkgs
            .iter()
            .filter(|p| p.ecosystem == eco)
            .map(|p| norm_name(eco, &p.name))
            .collect();
        let index: Option<HashMap<String, Vec<String>>> = std::fs::read_to_string(dir.join(INDEX))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let files: Vec<PathBuf> = match &index {
            Some(ix) => {
                let mut f: Vec<PathBuf> = wanted
                    .iter()
                    .filter_map(|n| ix.get(n))
                    .flatten()
                    .map(|f| dir.join(f))
                    .collect();
                f.sort();
                f.dedup();
                f
            }
            None => std::fs::read_dir(&dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().is_some_and(|x| x == "json")
                        && p.file_name().is_some_and(|n| n != INDEX)
                })
                .collect(),
        };
        for f in files {
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            for n in names_in(eco, &v) {
                if wanted.contains(&n) {
                    by_name.entry((eco, n)).or_default().push(v.clone());
                }
            }
        }
    }
    let mut out = Vec::new();
    for p in pkgs {
        let mut advisories = Vec::new();
        let mut seen = BTreeSet::new();
        for v in by_name
            .get(&(p.ecosystem, norm_name(p.ecosystem, &p.name)))
            .into_iter()
            .flatten()
        {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
            if !seen.insert(id.to_string()) {
                continue;
            }
            if let Some(fixed) = affects(p.ecosystem, &p.name, &p.version, v) {
                advisories.push(advisory(v, id, fixed));
            }
        }
        push(&mut out, p, advisories);
    }
    Ok(out)
}

const INDEX: &str = "index.json";

fn names_in(eco: Ecosystem, v: &Value) -> Vec<String> {
    let mut n: Vec<String> = v
        .get("affected")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter(|a| {
            a.pointer("/package/ecosystem").and_then(|e| e.as_str()) == Some(eco.osv_name())
        })
        .filter_map(|a| {
            a.pointer("/package/name")
                .and_then(|e| e.as_str())
                .map(|x| norm_name(eco, x))
        })
        .collect();
    n.sort();
    n.dedup();
    n
}

/// Download each ecosystem's OSV export and replace its folder under `db_dir`.
/// An ecosystem is swapped in only once its whole export is read, so a failed
/// update leaves the previous database. Returns the advisories stored per ecosystem.
pub fn update_db(
    db_dir: &Path,
    ecosystems: &[Ecosystem],
    base: &str,
    timeout: Duration,
) -> Result<Vec<(Ecosystem, usize)>> {
    use std::io::{Read, Write};
    let base = base.trim_end_matches('/');
    std::fs::create_dir_all(db_dir)?;
    let mut counts = Vec::new();
    for &eco in ecosystems {
        let url = format!("{base}/{}/all.zip", eco.osv_name());
        let mut resp = http(&url, timeout, None)?;
        let mut tmp = tempfile::NamedTempFile::new_in(db_dir)?;
        let mut reader = resp.body_mut().with_config().limit(ZIP_LIMIT).reader();
        std::io::copy(&mut reader, &mut tmp).map_err(api_err)?;
        tmp.flush()?;
        let mut zip = zip::ZipArchive::new(tmp.reopen()?)
            .map_err(|e| anyhow::anyhow!("{url} is not a valid zip: {e}"))?;
        let staging = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(db_dir)?;
        let mut index: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        let mut n = 0usize;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i)?;
            let name = entry.name()?.to_string();
            // Plain `<id>.json` names only: no folders, no `..`, nothing else.
            let plain = name.ends_with(".json")
                && name != INDEX
                && !name.starts_with('.')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            if !entry.is_file() || !plain || entry.size() > ENTRY_LIMIT {
                continue;
            }
            let mut bytes = Vec::new();
            (&mut entry).take(ENTRY_LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > ENTRY_LIMIT {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            for pkg in names_in(eco, &v) {
                index.entry(pkg).or_default().push(name.clone());
            }
            std::fs::write(staging.path().join(&name), &bytes)?;
            n += 1;
        }
        std::fs::write(staging.path().join(INDEX), serde_json::to_vec(&index)?)?;
        let dest = db_dir.join(eco.osv_name());
        let old = db_dir.join(format!(".old-{}", eco.osv_name()));
        let _ = std::fs::remove_dir_all(&old);
        if dest.exists() {
            std::fs::rename(&dest, &old)?;
        }
        std::fs::rename(staging.keep(), &dest)?;
        let _ = std::fs::remove_dir_all(&old);
        counts.push((eco, n));
    }
    Ok(counts)
}

/// `$XDG_CACHE_HOME`, `~/Library/Caches` or `%LOCALAPPDATA%`, then `execlock/osv`.
pub fn default_db_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let cache = if cfg!(windows) {
        env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        env("XDG_CACHE_HOME").or_else(|| env("HOME").map(|h| h.join("Library/Caches")))
    } else {
        env("XDG_CACHE_HOME").or_else(|| env("HOME").map(|h| h.join(".cache")))
    }?;
    Some(cache.join("execlock").join("osv"))
}

/// Order two versions the way `eco` does: semver for npm, crates.io and Go;
/// a segment comparison that understands pre- and post-release words for
/// PyPI, RubyGems and Packagist (and for anything semver cannot parse).
pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Ordering {
    if matches!(eco, Ecosystem::Npm | Ecosystem::CratesIo | Ecosystem::Go) {
        let p = |s: &str| semver::Version::parse(s.trim().trim_start_matches(['v', '='])).ok();
        if let (Some(x), Some(y)) = (p(a), p(b)) {
            return x.cmp_precedence(&y);
        }
    }
    generic_cmp(a, b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Num(u64),
    Word(String),
}

/// dev < alpha < beta < rc < (release) < post.
fn word_rank(w: &str) -> u8 {
    match w {
        "dev" | "snapshot" => 0,
        "a" | "alpha" => 2,
        "b" | "beta" => 3,
        "c" | "rc" | "pre" | "preview" | "cr" => 4,
        "post" | "p" | "pl" | "patch" | "r" | "rev" => 6,
        _ => 1,
    }
}

fn segments(v: &str) -> (u64, Vec<Seg>) {
    let v = v.trim().to_ascii_lowercase();
    let v = v.split('+').next().unwrap_or("");
    let v = v.trim_start_matches(['v', '=']);
    let (epoch, v) = match v.split_once('!') {
        Some((e, rest)) => (e.parse().unwrap_or(0), rest),
        None => (0, v),
    };
    let mut segs = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, segs: &mut Vec<Seg>| {
        if !cur.is_empty() {
            segs.push(match cur.parse() {
                Ok(n) => Seg::Num(n),
                Err(_) => Seg::Word(std::mem::take(cur)),
            });
            cur.clear();
        }
    };
    for c in v.chars() {
        let boundary = !c.is_ascii_alphanumeric()
            || cur
                .chars()
                .last()
                .is_some_and(|l| l.is_ascii_digit() != c.is_ascii_digit());
        if boundary {
            flush(&mut cur, &mut segs);
        }
        if c.is_ascii_alphanumeric() {
            cur.push(c);
        }
    }
    flush(&mut cur, &mut segs);
    // 1.0.0 == 1.0 == 1: drop trailing zeros of the leading release numbers.
    let release = segs.iter().take_while(|s| matches!(s, Seg::Num(_))).count();
    let mut keep = release;
    while keep > 1 && segs[keep - 1] == Seg::Num(0) {
        keep -= 1;
    }
    segs.drain(keep..release);
    (epoch, segs)
}

fn generic_cmp(a: &str, b: &str) -> Ordering {
    let (ea, sa) = segments(a);
    let (eb, sb) = segments(b);
    if ea != eb {
        return ea.cmp(&eb);
    }
    for i in 0..sa.len().max(sb.len()) {
        let c = match (sa.get(i), sb.get(i)) {
            (Some(Seg::Num(x)), Some(Seg::Num(y))) => x.cmp(y),
            (Some(Seg::Word(x)), Some(Seg::Word(y))) => {
                word_rank(x).cmp(&word_rank(y)).then_with(|| x.cmp(y))
            }
            (Some(Seg::Num(_)), Some(Seg::Word(_))) => Ordering::Greater,
            (Some(Seg::Word(_)), Some(Seg::Num(_))) => Ordering::Less,
            // A missing segment is a plain release: above pre-releases, below post.
            (None, Some(Seg::Word(w))) => {
                if word_rank(w) >= 6 {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            (Some(Seg::Word(w)), None) => {
                if word_rank(w) >= 6 {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (None, Some(Seg::Num(_))) => Ordering::Less,
            (Some(Seg::Num(_)), None) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

/// `MAL-` (malicious package) → high; else the CVSS v3 base score (≥7 high,
/// ≥4 medium, else low); else the database's own label; else medium.
pub fn severity_of(v: &Value) -> Severity {
    let mal = |s: &str| s.starts_with("MAL-");
    if v.get("id").and_then(|i| i.as_str()).is_some_and(mal)
        || v.get("aliases")
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(mal)))
    {
        return Severity::High;
    }
    let score = v
        .get("severity")
        .and_then(|s| s.as_array())
        .into_iter()
        .flatten()
        .filter(|s| s.get("type").and_then(|t| t.as_str()) == Some("CVSS_V3"))
        .filter_map(|s| {
            s.get("score")
                .and_then(|x| x.as_str())
                .and_then(cvss3_score)
        })
        .fold(None::<f64>, |m, x| Some(m.map_or(x, |m| m.max(x))));
    if let Some(s) = score {
        return if s >= 7.0 {
            Severity::High
        } else if s >= 4.0 {
            Severity::Medium
        } else {
            Severity::Low
        };
    }
    let label = v
        .pointer("/database_specific/severity")
        .or_else(|| v.pointer("/affected/0/database_specific/severity"))
        .or_else(|| v.pointer("/affected/0/ecosystem_specific/severity"))
        .and_then(|s| s.as_str())
        .map(|s| s.to_ascii_uppercase());
    match label.as_deref() {
        Some("CRITICAL" | "HIGH") => Severity::High,
        Some("LOW") => Severity::Low,
        _ => Severity::Medium,
    }
}

/// The CVSS v3.0/v3.1 base score of a vector string.
pub fn cvss3_score(vector: &str) -> Option<f64> {
    let mut m = std::collections::HashMap::new();
    let mut parts = vector.split('/');
    if !parts.next()?.starts_with("CVSS:3") {
        return None;
    }
    for p in parts {
        let (k, v) = p.split_once(':')?;
        m.insert(k, v);
    }
    let changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if changed {
        (1.08 * (impact + expl)).min(10.0)
    } else {
        (impact + expl).min(10.0)
    };
    // CVSS v3.1 Roundup.
    let i = (raw * 100_000.0).round() as i64;
    Some(if i % 10_000 == 0 {
        i as f64 / 100_000.0
    } else {
        ((i / 10_000) + 1) as f64 / 10.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testserver::{Reply, ok, serve, serve_fn};
    use serde_json::json;
    use std::collections::HashMap;
    use std::fs;
    use std::io::Write;

    fn pkg(eco: Ecosystem, name: &str, version: &str) -> Package {
        Package {
            ecosystem: eco,
            name: name.into(),
            version: version.into(),
            source: "lock".into(),
        }
    }

    fn vuln(id: &str, eco: &str, name: &str, ranges: Value) -> Value {
        json!({"id": id, "summary": format!("{id} summary"),
               "affected": [{"package": {"ecosystem": eco, "name": name}, "ranges": ranges}]})
    }

    #[test]
    fn version_comparators() {
        use Ecosystem::*;
        use Ordering::*;
        let table = [
            (Npm, "1.2.3", "1.10.0", Less),
            (Npm, "1.0.0-beta.2", "1.0.0", Less),
            (Npm, "0", "0.0.1", Less),
            (CratesIo, "0.9.10", "0.9.9", Greater),
            (Go, "v1.2.3", "v1.2.10", Less),
            (Go, "v0.0.0-20210101000000-abcdefabcdef", "v0.1.0", Less),
            (PyPI, "1.0", "1.0.0", Equal),
            (PyPI, "1.0rc1", "1.0", Less),
            (PyPI, "1.0.dev1", "1.0a1", Less),
            (PyPI, "1.0.post1", "1.0.1", Less),
            (PyPI, "1.0.post1", "1.0", Greater),
            (PyPI, "2.10", "2.9", Greater),
            (PyPI, "1!0.5", "2.0", Greater),
            (RubyGems, "1.15.4", "1.15.10", Less),
            (RubyGems, "7.0.0.rc1", "7.0.0", Less),
            (RubyGems, "7.0.0.beta", "7.0.0.rc1", Less),
            (Packagist, "v2.9.1", "2.10.0", Less),
            (Packagist, "1.0.0-RC1", "1.0.0", Less),
            (Packagist, "1.0.0-alpha", "1.0.0-beta", Less),
        ];
        for (eco, a, b, want) in table {
            assert_eq!(compare(eco, a, b), want, "{eco:?} {a} vs {b}");
            assert_eq!(compare(eco, b, a), want.reverse(), "{eco:?} {b} vs {a}");
        }
    }

    #[test]
    fn mal_is_high() {
        assert_eq!(severity_of(&json!({"id": "MAL-2025-1"})), Severity::High);
        assert_eq!(
            severity_of(&json!({"id": "GHSA-x", "aliases": ["MAL-2025-2"]})),
            Severity::High
        );
        // CVSS v3 base scores: 9.8 critical, 5.3 medium, 3.1 low.
        let v3 = |s: &str| json!({"id": "GHSA-y", "severity": [{"type": "CVSS_V3", "score": s}]});
        assert_eq!(
            severity_of(&v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
            Severity::High
        );
        assert_eq!(
            severity_of(&v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")),
            Severity::Medium
        );
        assert_eq!(
            severity_of(&v3("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")),
            Severity::Low
        );
        // Scope changed: 10.0.
        assert_eq!(
            severity_of(&v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")),
            Severity::High
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(10.0)
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            Some(5.3)
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
            Some(5.5)
        );
        assert_eq!(cvss3_score("garbage"), None);
        // No CVSS v3: the database's own label, else medium.
        assert_eq!(
            severity_of(&json!({"id": "GHSA-z", "database_specific": {"severity": "LOW"}})),
            Severity::Low
        );
        assert_eq!(severity_of(&json!({"id": "GHSA-w"})), Severity::Medium);
    }

    #[test]
    fn offline_range_matching_per_ecosystem() {
        let d = tempfile::tempdir().unwrap();
        let put = |eco: &str, v: Value| {
            let dir = d.path().join(eco);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join(format!("{}.json", v["id"].as_str().unwrap())),
                v.to_string(),
            )
            .unwrap();
        };
        put(
            "npm",
            vuln(
                "GHSA-npm1",
                "npm",
                "lodash",
                json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]),
            ),
        );
        put(
            "npm",
            vuln(
                "MAL-2025-9",
                "npm",
                "evil-pkg",
                json!([{"type": "SEMVER", "events": [{"introduced": "0"}]}]),
            ),
        );
        put(
            "PyPI",
            vuln(
                "PYSEC-1",
                "PyPI",
                "Django",
                json!([{"type": "ECOSYSTEM", "events": [{"introduced": "3.0"}, {"fixed": "3.2.1"}, {"introduced": "4.0"}, {"last_affected": "4.1"}]}]),
            ),
        );
        put(
            "RubyGems",
            json!({"id": "GHSA-rb", "affected": [{"package": {"ecosystem": "RubyGems", "name": "rack"}, "versions": ["2.2.7", "2.2.8"]}]}),
        );
        put(
            "crates.io",
            vuln(
                "RUSTSEC-1",
                "crates.io",
                "serde",
                json!([{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.150"}]}, {"type": "GIT", "events": [{"introduced": "0"}]}]),
            ),
        );
        let pkgs = [
            pkg(Ecosystem::Npm, "lodash", "4.17.20"),
            pkg(Ecosystem::Npm, "lodash", "4.17.21"),
            pkg(Ecosystem::Npm, "evil-pkg", "1.0.0"),
            pkg(Ecosystem::PyPI, "django", "3.1"),
            pkg(Ecosystem::PyPI, "django", "3.2.1"),
            pkg(Ecosystem::PyPI, "django", "4.1"),
            pkg(Ecosystem::PyPI, "django", "4.1.1"),
            pkg(Ecosystem::RubyGems, "rack", "2.2.8"),
            pkg(Ecosystem::RubyGems, "rack", "2.2.9"),
            pkg(Ecosystem::CratesIo, "serde", "1.0.100"),
        ];
        type Row = (String, String, Vec<(String, Option<String>)>);
        let got: Vec<Row> = query_offline(&pkgs, d.path())
            .unwrap()
            .into_iter()
            .map(|f| {
                (
                    f.package.name,
                    f.package.version,
                    f.advisories.into_iter().map(|a| (a.id, a.fixed)).collect(),
                )
            })
            .collect();
        let s = |x: &str| x.to_string();
        assert_eq!(
            got,
            [
                (
                    s("lodash"),
                    s("4.17.20"),
                    vec![(s("GHSA-npm1"), Some(s("4.17.21")))]
                ),
                (s("evil-pkg"), s("1.0.0"), vec![(s("MAL-2025-9"), None)]),
                (
                    s("django"),
                    s("3.1"),
                    vec![(s("PYSEC-1"), Some(s("3.2.1")))]
                ),
                (s("django"), s("4.1"), vec![(s("PYSEC-1"), None)]),
                (s("rack"), s("2.2.8"), vec![(s("GHSA-rb"), None)]),
                (
                    s("serde"),
                    s("1.0.100"),
                    vec![(s("RUSTSEC-1"), Some(s("1.0.150")))]
                ),
            ]
        );
        // An ecosystem with no database is an error naming the fix, not a silent pass.
        let e = query_offline(&[pkg(Ecosystem::Go, "x", "v1.0.0")], d.path())
            .unwrap_err()
            .to_string();
        assert!(e.contains("update-db"), "{e}");
    }

    #[test]
    fn querybatch_via_local_server() {
        let base = serve_fn(|method, path, body| {
            let body = String::from_utf8_lossy(body);
            match (method, path) {
                ("POST", "/v1/querybatch") if body.contains("page_token") => {
                    assert!(body.contains("\"lodash\"") && !body.contains("left-pad"), "{body}");
                    ok(r#"{"results":[{"vulns":[{"id":"MAL-2025-7"}]}]}"#)
                }
                ("POST", "/v1/querybatch") => {
                    // Queries arrive deduplicated and sorted: left-pad, then lodash.
                    let (l, d) = (body.find("left-pad").unwrap(), body.find("\"lodash\"").unwrap());
                    assert!(l < d, "{body}");
                    ok(r#"{"results":[{},{"vulns":[{"id":"GHSA-aaaa"}],"next_page_token":"p2"}]}"#)
                }
                ("GET", "/v1/vulns/GHSA-aaaa") => ok(&vuln("GHSA-aaaa", "npm", "lodash", json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}])).to_string()),
                ("GET", "/v1/vulns/MAL-2025-7") => ok(r#"{"id":"MAL-2025-7","summary":"Malicious code in lodash"}"#),
                _ => Reply { status: 404, headers: vec![], body: vec![] },
            }
        });
        let pkgs = [
            pkg(Ecosystem::Npm, "lodash", "4.17.20"),
            pkg(Ecosystem::Npm, "left-pad", "1.3.0"),
        ];
        let got = query_online(&pkgs, &base, Duration::from_secs(5)).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].package.name, "lodash");
        let ids: Vec<(&str, Severity, Option<&str>)> = got[0]
            .advisories
            .iter()
            .map(|a| (a.id.as_str(), a.severity, a.fixed.as_deref()))
            .collect();
        // Most severe first.
        assert_eq!(
            ids,
            [
                ("MAL-2025-7", Severity::High, None),
                ("GHSA-aaaa", Severity::Medium, Some("4.17.21"))
            ]
        );
        // Unreachable: an error, never an empty (clean-looking) result.
        assert!(query_online(&pkgs, "http://127.0.0.1:9", Duration::from_secs(2)).is_err());
    }

    #[test]
    fn update_db_extracts_zip() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            z.start_file("GHSA-zip1.json", o).unwrap();
            z.write_all(vuln("GHSA-zip1", "npm", "lodash", json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}])).to_string().as_bytes()).unwrap();
            z.start_file("../escape.json", o).unwrap();
            z.write_all(b"{}").unwrap();
            z.start_file("sub/nested.json", o).unwrap();
            z.write_all(b"{}").unwrap();
            z.finish().unwrap();
        }
        let mut routes = HashMap::new();
        routes.insert(
            "/npm/all.zip".to_string(),
            Reply {
                status: 200,
                headers: vec![],
                body: buf.into_inner(),
            },
        );
        let base = serve(routes);
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("db");
        let counts = update_db(&db, &[Ecosystem::Npm], &base, Duration::from_secs(5)).unwrap();
        assert_eq!(counts, [(Ecosystem::Npm, 1)]);
        assert!(db.join("npm/GHSA-zip1.json").is_file());
        assert!(!d.path().join("escape.json").exists() && !db.join("escape.json").exists());
        assert!(!db.join("npm/sub").exists());
        let got = query_offline(&[pkg(Ecosystem::Npm, "lodash", "4.17.20")], &db).unwrap();
        assert_eq!(got[0].advisories[0].id, "GHSA-zip1");
        // A failed download leaves the old database in place.
        assert!(
            update_db(
                &db,
                &[Ecosystem::PyPI, Ecosystem::Npm],
                "http://127.0.0.1:9",
                Duration::from_secs(2)
            )
            .is_err()
        );
        assert!(db.join("npm/GHSA-zip1.json").is_file());
    }
}
