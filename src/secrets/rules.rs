//! Loading and running the rules in `secrets.toml`.

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use super::SecretFinding;
use crate::model::Severity;

#[derive(Debug, Clone, Deserialize)]
pub struct SecretRule {
    pub id: String,
    pub description: String,
    pub regex: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub min_entropy: Option<f64>,
    pub severity: Severity,
    pub secret_group: usize,
}

#[derive(Debug)]
pub struct CompiledRule {
    pub rule: SecretRule,
    pub re: Regex,
}

#[derive(Deserialize)]
struct RuleFile {
    #[allow(dead_code)]
    version: u32,
    rule: Vec<SecretRule>,
}

static RULES: LazyLock<Vec<CompiledRule>> = LazyLock::new(|| {
    let file: RuleFile =
        toml::from_str(include_str!("../secrets.toml")).expect("built-in secrets.toml parses");
    file.rule
        .into_iter()
        .map(|rule| {
            let re = Regex::new(&rule.regex)
                .unwrap_or_else(|e| panic!("secrets.toml rule {}: {e}", rule.id));
            CompiledRule { rule, re }
        })
        .collect()
});

/// The built-in rules, in the order they are tried.
pub fn rules() -> &'static [CompiledRule] {
    &RULES
}

/// Below this, a generic match is not reported at all.
const GENERIC_FLOOR: f64 = 3.0;
/// The length a generic match needs, besides entropy, to be medium.
const GENERIC_MEDIUM_LEN: usize = 20;
const ALLOW: &str = "execlock:allow-secret";

/// Shannon entropy in bits per character.
pub(crate) fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Template and environment references: `{{x}}`, `%(x)s`, `<%= x %>`, `#{x}`,
/// `process.env.X`, `os.environ[...]`, `os.getenv(...)`, `ENV[...]`.
fn is_template(lower: &str) -> bool {
    [
        "{{",
        "%(",
        "<%",
        "#{",
        "process.env.",
        "os.environ",
        "os.getenv(",
        "env[",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

/// Test values, placeholders and references are not secrets.
fn is_placeholder(secret: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    let distinct = secret
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len();
    // About 1 in 64 AWS secret keys starts with `/`: a long mixed-case value with
    // digits and no dot is a key, not a file path.
    let key_shaped = secret.len() >= 30
        && !secret.contains('.')
        && secret.chars().any(|c| c.is_ascii_uppercase())
        && secret.chars().any(|c| c.is_ascii_lowercase())
        && secret.chars().any(|c| c.is_ascii_digit());
    let probe = if key_shaped {
        secret.trim_start_matches('/')
    } else {
        secret
    };
    crate::checks::is_reference_or_placeholder(probe)
        || is_template(&lower)
        || lower.contains("example")
        || lower.starts_with("sk_test_")
        || lower.starts_with("rk_test_")
        || distinct < 6
}

/// `execlock:allow-secret` on the line itself or the line above.
fn allowed(text: &str, at: usize) -> bool {
    let start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = text[at..].find('\n').map_or(text.len(), |i| at + i);
    if text[start..end].contains(ALLOW) {
        return true;
    }
    if start == 0 {
        return false;
    }
    let prev_start = text[..start - 1].rfind('\n').map_or(0, |i| i + 1);
    text[prev_start..start - 1].contains(ALLOW)
}

pub(super) fn scan(path: &str, text: &str) -> Vec<SecretFinding> {
    let lower = text.to_ascii_lowercase();
    let mut taken: Vec<(usize, usize)> = Vec::new();
    let mut out = Vec::new();
    for cr in rules() {
        let r = &cr.rule;
        if !r.keywords.is_empty()
            && !r
                .keywords
                .iter()
                .any(|k| lower.contains(&k.to_ascii_lowercase()))
        {
            continue;
        }
        for caps in cr.re.captures_iter(text) {
            let Some(m) = caps.get(r.secret_group) else {
                continue;
            };
            if taken.iter().any(|&(a, b)| m.start() < b && a < m.end()) {
                continue;
            }
            let secret = m.as_str();
            if is_placeholder(secret) || allowed(text, m.start()) {
                continue;
            }
            let mut severity = r.severity;
            if let Some(min) = r.min_entropy {
                let e = entropy(secret);
                if e < GENERIC_FLOOR {
                    continue;
                }
                if e < min || secret.chars().count() < GENERIC_MEDIUM_LEN {
                    severity = Severity::Low;
                }
            }
            taken.push((m.start(), m.end()));
            out.push(SecretFinding {
                path: path.to_string(),
                line: text[..m.start()].matches('\n').count() + 1,
                rule: r.id.clone(),
                severity,
                preview: format!("{}…", secret.chars().take(4).collect::<String>()),
                fingerprint: crate::hash::sha256_hex(
                    format!("{path}\0{}\0{secret}", r.id).as_bytes(),
                ),
                commit: None,
            });
        }
    }
    out.sort_by(|a, b| (a.line, &a.rule).cmp(&(b.line, &b.rule)));
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn keys_starting_with_a_slash_are_not_paths() {
        let aws = ["/R7mK2pQ9xV4tL8wN3zB6", "Yc1Hd5Jf0Gs/Ua7Ee2I"].concat();
        assert_eq!(aws.len(), 40);
        let found = scan_text("credentials", &format!("aws_secret_access_key = {aws}\n"));
        assert_eq!(found.len(), 1, "{found:?}");
        // A real path is still not a secret.
        let p = scan_text(
            "c.yml",
            "secret_file: \"/etc/app/secrets/token-store.json\"\n",
        );
        assert!(p.is_empty(), "{p:?}");
    }

    #[test]
    fn template_placeholders_are_not_secrets() {
        for v in [
            r#"api_token: "{{secret:github-fine-grained-pat}}""#,
            r#"GITHUB_TOKEN: "%(github_token_value)s""#,
            r#"apiKey: "process.env.NEXT_PUBLIC_KEY_9""#,
            r#"password = "<%= ENV['DB_PASSWORD_VALUE'] %>""#,
            r##"secret_key = "#{rails_secret_key_base_value}""##,
            r#"token = "os.environ['SERVICE_TOKEN_VAL']""#,
            r#"api_key: "{{ .Values.apiKeySecretValue }}""#,
        ] {
            let found = scan_text("f.yml", &format!("{v}\n"));
            assert!(found.is_empty(), "{v}: {found:?}");
        }
    }
    use super::*;
    use crate::secrets::scan_text;

    /// Fake values, built at run time so no literal key sits in the source.
    fn rep(s: &str, n: usize) -> String {
        s.repeat(n)
    }
    const MIX: &str = "R7mK2pQ9xV4tL8wN3zB6"; // 20 varied chars

    fn hits(text: &str) -> Vec<String> {
        scan_text("f.txt", text)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    #[test]
    fn rules_load_and_are_versioned() {
        assert!(rules().len() >= 16);
        assert!(rules().iter().all(|r| r.rule.secret_group >= 1));
    }

    #[test]
    fn each_rule_has_a_positive_and_a_lookalike_negative() {
        let gh = format!("ghp_{}{}", MIX, &MIX[..16]);
        let fine = format!("github_pat_{}{}_{}{}{}", MIX, "ab", MIX, MIX, &MIX[..19]);
        let cases: Vec<(String, &str, String)> = vec![
            (
                format!("token: {gh}"),
                "github-token",
                format!("ghp_{}", &MIX[..10]),
            ),
            (
                format!("x = {fine}"),
                "github-fine-grained-pat",
                "github_pat_short".into(),
            ),
            (
                format!("t={}{}", "glpat-", MIX),
                "gitlab-pat",
                "glpat-short".into(),
            ),
            (
                format!("id {}{}", "AKIA", &MIX.to_uppercase()[..16]),
                "aws-access-key-id",
                format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            ),
            (
                format!("aws_secret_access_key = {}{}", MIX, MIX),
                "aws-secret-access-key",
                format!("aws_secret_access_key = {}", rep("x", 40)),
            ),
            (
                format!(
                    "\"private_key_id\": \"{}\"",
                    "3f9a1c7e5b2d4086a1c9e3f5b7d9a2c4e6f8b0d1"
                ),
                "gcp-service-account",
                "\"private_key_id\": \"\"".into(),
            ),
            (
                format!("AccountKey={}{}==", rep(MIX, 4), &MIX[..6]),
                "azure-storage-key",
                "AccountKey=<key>".into(),
            ),
            (
                format!("{}-{}", "xoxb", "4829517630-7716203948-R7mK2pQ9xV4t"),
                "slack-token",
                "xoxb-<token>".into(),
            ),
            (
                format!(
                    "https://hooks.slack.com/services/T0123ABCD/B0123ABCD/{}{}",
                    MIX, "AbCd"
                ),
                "slack-webhook",
                "https://hooks.slack.com/services/T000/B000/XXXXXXXX".into(),
            ),
            (
                format!("{}_live_{}{}", "sk", MIX, "AbCd"),
                "stripe-live-key",
                format!("{}_test_{}{}", "sk", MIX, "AbCd"),
            ),
            (
                format!("{}-ant-api03-{}{}", "sk", MIX, MIX),
                "anthropic-api-key",
                "sk-ant-xxxx".into(),
            ),
            (
                format!("{}-proj-{}{}", "sk", MIX, MIX),
                "openai-api-key",
                "sk-proj-short".into(),
            ),
            (
                format!("{}_{}{}", "npm", MIX, &MIX[..16]),
                "npm-token",
                "npm_install".into(),
            ),
            (
                format!("{}{}{}", "pypi-AgEIcHlwaS5vcmc", MIX, rep(MIX, 2)),
                "pypi-token",
                "pypi-AgEIcHlwaS5vcmc".into(),
            ),
            (
                format!(
                    "-----BEGIN {}PRIVATE KEY-----\n{}{}\n",
                    "RSA ", "MIIEowIBAAKCAQEA", MIX
                ),
                "private-key",
                "-----BEGIN PRIVATE KEY-----\n...\n".into(),
            ),
            (
                format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.{}", MIX),
                "jwt",
                "eyJ.eyJ.x".into(),
            ),
            (
                format!("api_key = \"{}{}\"", MIX, "Zq"),
                "generic-secret",
                "api_key = \"${API_KEY}\"".into(),
            ),
        ];
        for (pos, rule, neg) in &cases {
            assert!(
                hits(pos).contains(&rule.to_string()),
                "{rule} missed in {pos:?}: {:?}",
                hits(pos)
            );
            assert!(
                scan_text("f.txt", neg)
                    .iter()
                    .all(|f| f.severity == Severity::Low),
                "{rule} look-alike reported at medium/high: {neg:?} -> {:?}",
                scan_text("f.txt", neg)
            );
        }
    }

    #[test]
    fn placeholders_are_not_reported() {
        for text in [
            format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            format!("{}_test_{}{}", "sk", MIX, "AbCd"),
            format!("token = \"{}\"", rep("x", 30)),
            "password = \"${TOKEN}\"".to_string(),
            format!("ghp_{}", rep("a", 36)),
            "api_key: \"your-api-key-goes-here\"".to_string(),
        ] {
            let found: Vec<_> = scan_text("f.txt", &text)
                .into_iter()
                .filter(|f| f.severity >= Severity::Medium)
                .collect();
            assert!(found.is_empty(), "{text:?} -> {found:?}");
        }
    }

    #[test]
    fn never_returns_value_in_preview() {
        let secret = format!("ghp_{}{}", MIX, &MIX[..16]);
        let f = scan_text("a/b.env", &format!("GH={secret}\n"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].preview, "ghp_…");
        assert_eq!(f[0].line, 1);
        assert!(!format!("{f:?}").contains(&secret[4..]));
        assert!(!serde_json::to_string(&f).unwrap().contains(&secret[4..]));
        assert_eq!(
            f[0].fingerprint,
            crate::hash::sha256_hex(format!("a/b.env\0github-token\0{secret}").as_bytes())
        );
    }

    #[test]
    fn inline_allow_comment() {
        let secret = format!("ghp_{}{}", MIX, &MIX[..16]);
        assert!(scan_text("f", &format!("x = {secret} # execlock:allow-secret\n")).is_empty());
        assert!(scan_text("f", &format!("// execlock:allow-secret\nx = {secret}\n")).is_empty());
        let two = scan_text("f", &format!("// execlock:allow-secret\n\nx = {secret}\n"));
        assert_eq!(two.len(), 1);
        assert_eq!(two[0].line, 3);
    }

    #[test]
    fn entropy_threshold() {
        // Random-looking and long: medium. Short or repetitive: low.
        let strong = scan_text("f", &format!("client_secret = \"{}{}\"", MIX, "Zq"));
        assert_eq!(
            strong.iter().map(|f| f.severity).collect::<Vec<_>>(),
            [Severity::Medium]
        );
        let short = scan_text("f", "client_secret = \"aB3dE5gH7jK9\"");
        assert_eq!(
            short.iter().map(|f| f.severity).collect::<Vec<_>>(),
            [Severity::Low]
        );
        let words = scan_text("f", "password = \"correcthorsebatterystaple\"");
        assert!(words.iter().all(|f| f.severity == Severity::Low));
        // A specific rule wins over the generic one for the same value.
        let gh = format!("ghp_{}{}", MIX, &MIX[..16]);
        assert_eq!(hits(&format!("token = \"{gh}\"")), ["github-token"]);
    }
}
