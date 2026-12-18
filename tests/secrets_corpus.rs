//! The labelled secrets corpus in `evals/secrets/corpus`. Files hold
//! `{{secret:<rule>}}` markers that are replaced here by generated values in that
//! service's real format, so no secret-shaped string is committed. Everything
//! else in the corpus is a look-alike that must not be reported.
//!
//! `EXECLOCK_CORPUS_OUT=<dir>` also writes the filled-in corpus and `labels.json`
//! there (for running another scanner on the same files); `EXECLOCK_WRITE_EVALS=1`
//! rewrites execlock's block in `evals/secrets/RESULTS.md`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn pick(&mut self, alphabet: &str, n: usize) -> String {
        let a: Vec<char> = alphabet.chars().collect();
        (0..n)
            .map(|_| a[(self.next() % a.len() as u64) as usize])
            .collect()
    }
}

const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
/// base64url in standard index order (A-Z a-z 0-9 - _).
const B64URL_STD: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const HEX: &str = "0123456789abcdef";
const UPPER_NUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn b64url_json(s: &str) -> String {
    // Minimal base64url without padding, for JWT header and payload.
    let t: Vec<u8> = s.bytes().collect();
    let std: Vec<char> = B64URL_STD.chars().collect();
    let mut out = String::new();
    for c in t.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(std[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// A value in the real format of `rule`'s service (random, never a real key).
fn generate(rule: &str, r: &mut Rng) -> String {
    match rule {
        "github-token" => format!("ghp_{}", r.pick(ALNUM, 36)),
        "github-fine-grained-pat" => {
            format!("github_pat_{}_{}", r.pick(ALNUM, 22), r.pick(ALNUM, 59))
        }
        "gitlab-pat" => format!("glpat-{}", r.pick(ALNUM, 20)),
        "aws-access-key-id" => format!("AKIA{}", r.pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)),
        "aws-secret-access-key" => r.pick(&format!("{ALNUM}/+"), 40),
        "azure-storage-key" => format!("{}==", r.pick(B64, 86)),
        "slack-token" => format!(
            "xoxb-{}-{}-{}",
            r.pick("0123456789", 12),
            r.pick("0123456789", 13),
            r.pick(ALNUM, 24)
        ),
        "slack-webhook" => format!(
            "https://hooks.slack.com/services/T{}/B{}/{}",
            r.pick(UPPER_NUM, 8),
            r.pick(UPPER_NUM, 10),
            r.pick(ALNUM, 24)
        ),
        "stripe-live-key" => format!("sk_live_{}", r.pick(ALNUM, 34)),
        "anthropic-api-key" => format!("sk-ant-api03-{}AA", r.pick(B64URL, 93)),
        "openai-api-key" => format!(
            "sk-proj-{}T3BlbkFJ{}",
            r.pick(B64URL, 74),
            r.pick(B64URL, 74)
        ),
        "npm-token" => format!("npm_{}", r.pick(ALNUM, 36)),
        "pypi-token" => format!("pypi-AgEIcHlwaS5vcmc{}", r.pick(B64URL, 120)),
        "jwt" => format!(
            "{}.{}.{}",
            b64url_json(r#"{"alg":"HS256","typ":"JWT"}"#),
            b64url_json(&format!(
                r#"{{"sub":"{}","exp":1767225600}}"#,
                r.pick(HEX, 12)
            )),
            r.pick(B64URL, 43)
        ),
        // Real generated keys (Django's, password managers') often contain symbols.
        "generic-secret" => r.pick(&format!("{ALNUM}!#%&*+-=?@^_"), 32),
        // The same, letters and digits only.
        "generic-secret-alnum" => r.pick(ALNUM, 32),
        // Services execlock has no rule for, planted to show what it misses.
        "other:huggingface" => format!(
            "hf_{}",
            r.pick("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 34)
        ),
        "other:sendgrid" => format!("SG.{}.{}", r.pick(B64URL, 22), r.pick(B64URL, 43)),
        "other:shopify" => format!("shpat_{}", r.pick(HEX, 32)),
        "other:databricks" => format!("dapi{}", r.pick(HEX, 32)),
        "private-key" => {
            let body: Vec<String> = (0..6).map(|_| r.pick(B64, 70)).collect();
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----",
                body.join("\n")
            )
        }
        "gcp-service-account" => {
            let body: Vec<String> = (0..4).map(|_| r.pick(B64, 64)).collect();
            format!(
                "{{\n  \"type\": \"service_account\",\n  \"project_id\": \"acme-prod-123456\",\n  \"private_key_id\": \"{}\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n\",\n  \"client_email\": \"deployer@acme-prod-123456.iam.gserviceaccount.com\",\n  \"client_id\": \"{}\",\n  \"token_uri\": \"https://oauth2.googleapis.com/token\"\n}}",
                r.pick(HEX, 40),
                body.join("\\n"),
                r.pick("0123456789", 21)
            )
        }
        other => panic!("no generator for rule {other}"),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct Label {
    path: String,
    start: usize,
    end: usize,
    rule: String,
}

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("evals/secrets/corpus")
}

/// The corpus with every marker filled in, and where each filled value sits.
fn materialize() -> (BTreeMap<String, String>, Vec<Label>) {
    let root = corpus_dir();
    let mut files = BTreeMap::new();
    let mut labels = Vec::new();
    let mut paths: Vec<PathBuf> = walk(&root);
    paths.sort();
    for (fi, p) in paths.iter().enumerate() {
        let rel = p
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(p).unwrap();
        let mut out = String::new();
        // `{{join}}` splits a look-alike that hosting push protection would
        // otherwise block (an all-X Slack webhook); it is removed here.
        let text = text.replace("{{join}}", "");
        let mut rest = text.as_str();
        let mut k = 0u64;
        while let Some(i) = rest.find("{{secret:") {
            let j = rest[i..].find("}}").unwrap() + i;
            let rule = &rest[i + 9..j];
            out.push_str(&rest[..i]);
            let start = out.matches('\n').count() + 1;
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ ((fi as u64) << 32) ^ (k + 1));
            k += 1;
            let value = generate(rule, &mut rng);
            out.push_str(&value);
            let end = out.matches('\n').count() + 1;
            let rule = if rule == "generic-secret-alnum" {
                "generic-secret"
            } else {
                rule
            };
            labels.push(Label {
                path: rel.clone(),
                start,
                end,
                rule: rule.to_string(),
            });
            rest = &rest[j + 2..];
        }
        out.push_str(rest);
        files.insert(rel, out);
    }
    (files, labels)
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            v.extend(walk(&p));
        } else {
            v.push(p);
        }
    }
    v
}

#[derive(Default)]
struct Tally {
    labels: usize,
    found: usize,
    right_rule: usize,
    false_pos: Vec<String>,
}

#[test]
fn secrets_corpus_recall_and_precision() {
    let (files, labels) = materialize();
    if let Ok(out) = std::env::var("EXECLOCK_CORPUS_OUT") {
        let out = PathBuf::from(out);
        for (rel, text) in &files {
            let p = out.join("corpus").join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        fs::write(
            out.join("labels.json"),
            serde_json::to_string_pretty(&labels).unwrap(),
        )
        .unwrap();
    }
    let mut by_rule: BTreeMap<String, Tally> = BTreeMap::new();
    let mut matched = vec![false; labels.len()];
    let mut total = Tally::default();
    for l in &labels {
        by_rule.entry(l.rule.clone()).or_default().labels += 1;
    }
    for (rel, text) in &files {
        for f in execlock::secrets::scan_text(rel, text) {
            let hit = labels
                .iter()
                .position(|l| l.path == *rel && (l.start..=l.end).contains(&f.line));
            match hit {
                Some(i) if !matched[i] => {
                    matched[i] = true;
                    let t = by_rule.get_mut(&labels[i].rule).unwrap();
                    t.found += 1;
                    if f.rule == labels[i].rule {
                        t.right_rule += 1;
                    }
                }
                Some(_) => {} // a second finding on the same secret: not a new one, not a false one
                None => total
                    .false_pos
                    .push(format!("{rel}:{} {} {}", f.line, f.rule, f.preview)),
            }
        }
    }
    total.labels = labels.len();
    total.found = by_rule.values().map(|t| t.found).sum();
    total.right_rule = by_rule.values().map(|t| t.right_rule).sum();

    let mut table = String::from(
        "| Rule (`other:` = no execlock rule) | Planted | Found | Right rule |\n|---|---:|---:|---:|\n",
    );
    for (rule, t) in &by_rule {
        table.push_str(&format!(
            "| `{rule}` | {} | {} | {} |\n",
            t.labels, t.found, t.right_rule
        ));
    }
    let precision_den = total.found + total.false_pos.len();
    table.push_str(&format!(
        "\nexeclock {}: {}/{} planted secrets found (recall {:.1}%), {} false positive(s) on {} files (precision {:.1}%).\n",
        env!("CARGO_PKG_VERSION"),
        total.found,
        total.labels,
        100.0 * total.found as f64 / total.labels as f64,
        total.false_pos.len(),
        files.len(),
        100.0 * total.found as f64 / precision_den.max(1) as f64,
    ));
    for fp in &total.false_pos {
        table.push_str(&format!("- false positive: `{fp}`\n"));
    }

    let results = Path::new(env!("CARGO_MANIFEST_DIR")).join("evals/secrets/RESULTS.md");
    let (begin, end) = ("<!-- execlock:begin -->\n", "<!-- execlock:end -->");
    let doc = fs::read_to_string(&results).unwrap_or_default();
    let current = doc.find(begin).and_then(|i| {
        doc[i..]
            .find(end)
            .map(|j| doc[i + begin.len()..i + j].to_string())
    });
    if std::env::var("EXECLOCK_WRITE_EVALS").is_ok() {
        let new = match (doc.find(begin), doc.find(end)) {
            (Some(i), Some(j)) => format!("{}{begin}{table}{}", &doc[..i], &doc[j..]),
            _ => format!("{doc}{begin}{table}{end}\n"),
        };
        fs::write(&results, new).unwrap();
    } else {
        assert_eq!(
            current.as_deref(),
            Some(table.as_str()),
            "evals/secrets/RESULTS.md is stale: rerun with EXECLOCK_WRITE_EVALS=1"
        );
    }
    // Floors: every planted secret of a service execlock has a rule for is found,
    // and nothing else is reported. (`other:` rows are measured, not required.)
    for (rule, t) in &by_rule {
        if !rule.starts_with("other:") {
            assert_eq!(t.found, t.labels, "{rule}\n{table}");
        }
    }
    assert!(total.false_pos.is_empty(), "{table}");
}
