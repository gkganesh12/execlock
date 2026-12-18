//! A CycloneDX 1.6 bill of materials: the project's packages, the MCP servers its
//! agents start, and the hooks and tasks that run automatically.

use std::path::Path;

use serde_json::{Value, json};

use crate::deps::{Ecosystem, Package};
use crate::lockfile::Lockfile;
use crate::registry::Registry;

/// The bill of materials for `root`. Agent entries come from `lock` when given
/// (the approved state), otherwise from a fresh scan. Values are display-redacted
/// command text, hashes and names: never env or header values.
pub fn render(root: &Path, reg: &Registry, pkgs: &[Package], lock: Option<&Lockfile>) -> Value {
    let scanned;
    let (files, tools): (&[crate::model::FileRecord], &[crate::mcp_pin::McpToolSet]) = match lock {
        Some(l) => (&l.files, &l.mcp_tools),
        None => {
            scanned = crate::scan::scan(root, reg)
                .map(|r| r.files)
                .unwrap_or_default();
            (&scanned, &[])
        }
    };

    let mut components: Vec<Value> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in pkgs {
        let purl = purl(p.ecosystem, &p.name, &p.version);
        if !seen.insert(purl.clone()) {
            continue;
        }
        components.push(json!({
            "type": "library",
            "bom-ref": purl,
            "name": p.name,
            "version": p.version,
            "purl": purl,
            "properties": [prop("execlock:source", &p.source)],
        }));
    }

    let mut services: Vec<Value> = Vec::new();
    for f in files {
        // Packages each MCP server's command runs, exact or not.
        let pinned = crate::unpinned::pinned_packages(&f.entries);
        let loose = crate::unpinned::unpinned_refs(&f.entries);
        for e in &f.entries {
            let bom_ref = format!("{}#{}", f.path, e.trigger);
            if let Some(name) = mcp_name(&e.trigger) {
                let mut props = vec![
                    prop("execlock:file", &f.path),
                    prop("execlock:trigger", &e.trigger),
                ];
                let mut svc = json!({ "bom-ref": bom_ref, "name": name });
                match e.command.as_deref().and_then(endpoint) {
                    Some(url) => svc["endpoints"] = json!([url]),
                    None => {
                        let cmd: Vec<&str> = e
                            .command
                            .iter()
                            .map(String::as_str)
                            .chain(e.args.iter().map(String::as_str))
                            .collect();
                        if !cmd.is_empty() {
                            props.push(prop(
                                "execlock:command",
                                &crate::hash::redact(&cmd.join(" ")),
                            ));
                        }
                    }
                }
                for (_, _, n, v) in pinned.iter().filter(|x| x.0 == e.trigger) {
                    props.push(prop("execlock:package", &format!("{n}@{v}")));
                }
                for r in loose.iter().filter(|r| r.trigger == e.trigger) {
                    props.push(prop("execlock:package", &crate::hash::redact(&r.spec)));
                }
                for env in &e.env_names {
                    props.push(prop("execlock:env-name", env));
                }
                props.push(prop("execlock:config-sha256", &e.sha256));
                for set in tools
                    .iter()
                    .filter(|t| t.path == f.path && t.trigger == e.trigger)
                {
                    for t in &set.tools {
                        props.push(prop(
                            "execlock:tools-sha256",
                            &format!("{}={}", t.name, t.sha256),
                        ));
                    }
                }
                svc["properties"] = Value::Array(props);
                services.push(svc);
            } else if is_sha256(&e.sha256) {
                let mut props = vec![
                    prop("execlock:trigger", &e.trigger),
                    prop("execlock:surface", &f.surface),
                ];
                if let Some(c) = &e.command {
                    props.push(prop("execlock:command", &crate::hash::redact(c)));
                }
                components.push(json!({
                    "type": "file",
                    "bom-ref": bom_ref,
                    "name": format!("{} ({})", f.path, e.trigger),
                    "hashes": [{ "alg": "SHA-256", "content": e.sha256 }],
                    "properties": props,
                }));
            }
        }
    }

    let (timestamp, epoch) = now();
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": "execlock",
                "version": env!("CARGO_PKG_VERSION"),
                "externalReferences": [{ "type": "website", "url": "https://github.com/gkganesh12/execlock" }],
            }]},
            "component": {
                "type": "application",
                "bom-ref": "root",
                "name": root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into()),
            },
        },
        "components": components,
    });
    if !services.is_empty() {
        bom["services"] = Value::Array(services);
    }
    let digest = crate::hash::sha256_hex(format!("{bom}{epoch}").as_bytes());
    bom["serialNumber"] = Value::String(uuid_urn(&digest));
    bom
}

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": name, "value": value })
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `mcp:gh` → `gh` (the trigger may carry a surface prefix).
fn mcp_name(trigger: &str) -> Option<&str> {
    trigger
        .rfind("mcp:")
        .map(|i| &trigger[i + 4..])
        .filter(|n| !n.is_empty())
}

/// A remote server's URL without credentials, query or fragment.
fn endpoint(cmd: &str) -> Option<String> {
    let (scheme, rest) = cmd.split_once("://")?;
    if !matches!(scheme, "http" | "https" | "ws" | "wss") {
        return None;
    }
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host = auth.rsplit('@').next().unwrap_or(auth);
    let path: Vec<String> = path
        .split('/')
        .map(|seg| {
            if looks_like_key(seg) {
                "[REDACTED]".to_string()
            } else {
                crate::hash::redact(seg)
            }
        })
        .collect();
    Some(format!("{scheme}://{host}{}", path.join("/")))
}

/// A path segment that is probably a credential: long, and letters mixed with
/// digits (`/s/k7Qm2Xp9.../mcp`), not words, dates or version numbers.
fn looks_like_key(seg: &str) -> bool {
    let alnum = seg.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    alnum >= 16
        && seg.chars().any(|c| c.is_ascii_digit())
        && seg.chars().any(|c| c.is_ascii_alphabetic())
        && seg.chars().filter(|c| c.is_ascii_digit()).count() >= 3
}

/// A UUID (version 4 layout) from a SHA-256 digest.
fn uuid_urn(hex: &str) -> String {
    let h = &hex[..32];
    let variant = ["8", "9", "a", "b"][usize::from_str_radix(&h[16..17], 16).unwrap_or(0) % 4];
    format!(
        "urn:uuid:{}-{}-4{}-{variant}{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// RFC 3339 UTC time and its Unix seconds; `SOURCE_DATE_EPOCH` makes output reproducible.
fn now() -> (String, u64) {
    let secs = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            rem % 3600 / 60,
            rem % 60
        ),
        secs,
    )
}

/// Percent-encode a purl segment (unreserved characters stay).
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The package URL (purl) of a package.
pub fn purl(eco: Ecosystem, name: &str, version: &str) -> String {
    let (ty, path) = match eco {
        Ecosystem::Npm => (
            "npm",
            name.split('/').map(enc).collect::<Vec<_>>().join("/"),
        ),
        Ecosystem::PyPI => {
            let mut n = String::new();
            for c in name.to_ascii_lowercase().chars() {
                let c = if matches!(c, '_' | '.') { '-' } else { c };
                if !(c == '-' && n.ends_with('-')) {
                    n.push(c);
                }
            }
            ("pypi", enc(&n))
        }
        Ecosystem::CratesIo => ("cargo", enc(name)),
        Ecosystem::Go => (
            "golang",
            name.split('/').map(enc).collect::<Vec<_>>().join("/"),
        ),
        Ecosystem::RubyGems => ("gem", enc(name)),
        Ecosystem::Packagist => (
            "composer",
            name.to_ascii_lowercase()
                .split('/')
                .map(enc)
                .collect::<Vec<_>>()
                .join("/"),
        ),
    };
    format!("pkg:{ty}/{path}@{}", enc(version))
}

#[cfg(test)]
mod tests {

    #[test]
    fn endpoint_drops_keys_in_the_path() {
        let key = ["k7Qm2", "Xp9Lr4", "Tz8Wn3", "Bv6Yc1"].concat();
        assert_eq!(
            endpoint(&format!(
                "https://user:pw@mcp.example.com/api/mcp/s/{key}/mcp?t=1#f"
            ))
            .unwrap(),
            "https://mcp.example.com/api/mcp/s/[REDACTED]/mcp"
        );
        assert_eq!(
            endpoint("https://api.example.com/v1/mcp/sse").unwrap(),
            "https://api.example.com/v1/mcp/sse"
        );
        assert_eq!(
            endpoint("https://mcp.example.com/2025-03-26/server-name/sse").unwrap(),
            "https://mcp.example.com/2025-03-26/server-name/sse"
        );
    }
    use super::*;
    use std::fs;

    /// Serves the two schemas the CycloneDX schema refers to from the vendored copies.
    struct Vendored;
    impl jsonschema::Retrieve for Vendored {
        fn retrieve(
            &self,
            uri: &jsonschema::Uri<String>,
        ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
            let name = uri.as_str().rsplit('/').next().unwrap_or("");
            if !matches!(name, "spdx.schema.json" | "jsf-0.82.schema.json") {
                return Err(format!("not vendored: {uri}").into());
            }
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx");
            Ok(serde_json::from_str(&fs::read_to_string(dir.join(name))?)?)
        }
    }

    fn validate(bom: &Value) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx");
        let schema: Value =
            serde_json::from_str(&fs::read_to_string(dir.join("bom-1.6.schema.json")).unwrap())
                .unwrap();
        let v = jsonschema::options()
            .with_retriever(Vendored)
            .should_validate_formats(true)
            .build(&schema)
            .unwrap();
        let errors: Vec<String> = v
            .iter_errors(bom)
            .map(|e| format!("{} at {}", e, e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}\n{bom:#}");
    }

    fn project() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, t: &str| {
            let abs = d.path().join(p);
            fs::create_dir_all(abs.parent().unwrap()).unwrap();
            fs::write(abs, t).unwrap();
        };
        let token = ["ghp_", "R7mK2pQ9xV4tL8wN3zB6R7mK2pQ9xV4tL8wQ"].concat();
        w(
            ".mcp.json",
            &format!(
                r#"{{"mcpServers": {{
                    "gh": {{"command": "npx", "args": ["-y", "@acme/gh-mcp@1.2.3"], "env": {{"GITHUB_TOKEN": "{token}"}}}},
                    "remote": {{"type": "http", "url": "https://user:pw@mcp.example.com/v1?key={token}"}}
                }}}}"#
            ),
        );
        w(
            ".claude/settings.json",
            r#"{"hooks": {"PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "./scripts/fmt.sh"}]}]}}"#,
        );
        w(
            ".vscode/tasks.json",
            r#"{"version": "2.0.0", "tasks": [{"label": "dev", "command": "npm run dev", "runOptions": {"runOn": "folderOpen"}}]}"#,
        );
        d
    }

    fn pkgs() -> Vec<Package> {
        let p = |e, n: &str, v: &str| Package {
            ecosystem: e,
            name: n.into(),
            version: v.into(),
            source: "lock".into(),
        };
        vec![
            p(Ecosystem::Npm, "@babel/core", "7.22.5"),
            p(Ecosystem::PyPI, "Django_REST.framework", "3.14.0"),
            p(Ecosystem::CratesIo, "serde", "1.0.100"),
            p(Ecosystem::Go, "github.com/pkg/errors", "v0.9.1"),
            p(Ecosystem::RubyGems, "rack", "2.2.8"),
            p(Ecosystem::Packagist, "monolog/monolog", "2.9.1"),
            p(Ecosystem::Npm, "left-pad", "1.3.0+build.1"),
        ]
    }

    #[test]
    fn sbom_validates_against_schema() {
        let d = project();
        let reg = Registry::builtin();
        let bom = render(d.path(), &reg, &pkgs(), None);
        validate(&bom);
        assert_eq!(bom["bomFormat"], "CycloneDX");
        assert_eq!(bom["specVersion"], "1.6");
        assert_eq!(
            bom["metadata"]["tools"]["components"][0]["name"],
            "execlock"
        );
        let services = bom["services"].as_array().unwrap();
        let names: Vec<&str> = services
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["gh", "remote"]);
        assert_eq!(services[1]["endpoints"][0], "https://mcp.example.com/v1");
        let props = |s: &Value| -> Vec<(String, String)> {
            s["properties"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| {
                    (
                        p["name"].as_str().unwrap().into(),
                        p["value"].as_str().unwrap().into(),
                    )
                })
                .collect()
        };
        assert!(
            props(&services[0]).contains(&("execlock:package".into(), "@acme/gh-mcp@1.2.3".into())),
            "{:?}",
            props(&services[0])
        );
        let files: Vec<&Value> = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["type"] == "file")
            .collect();
        assert_eq!(files.len(), 2, "{bom:#}");
        assert!(files.iter().all(|f| f["hashes"][0]["alg"] == "SHA-256"
            && f["hashes"][0]["content"].as_str().unwrap().len() == 64));
        let triggers: Vec<String> = files
            .iter()
            .flat_map(|f| props(f))
            .filter(|(k, _)| k == "execlock:trigger")
            .map(|(_, v)| v)
            .collect();
        assert!(
            triggers.iter().any(|t| t.contains("PostToolUse"))
                && triggers.iter().any(|t| t.contains("folderOpen")),
            "{triggers:?}"
        );
    }

    /// The SBOM of this repository itself (real lockfile, eval fixtures' MCP configs).
    #[test]
    fn own_repository_sbom_validates() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let reg = Registry::builtin();
        let (mut pkgs, _) = crate::deps::discover(root);
        pkgs.extend(crate::deps::agent_packages(root, &reg));
        let bom = render(root, &reg, &pkgs, None);
        assert!(bom["components"].as_array().unwrap().len() > 100);
        validate(&bom);
    }

    #[test]
    fn sbom_without_lockfiles_is_valid() {
        let d = tempfile::tempdir().unwrap();
        let bom = render(d.path(), &Registry::builtin(), &[], None);
        validate(&bom);
        assert_eq!(bom["components"].as_array().map_or(0, |c| c.len()), 0);
    }

    #[test]
    fn purls_are_correct() {
        let got: Vec<String> = pkgs()
            .iter()
            .map(|p| purl(p.ecosystem, &p.name, &p.version))
            .collect();
        assert_eq!(
            got,
            [
                "pkg:npm/%40babel/core@7.22.5",
                "pkg:pypi/django-rest-framework@3.14.0",
                "pkg:cargo/serde@1.0.100",
                "pkg:golang/github.com/pkg/errors@v0.9.1",
                "pkg:gem/rack@2.2.8",
                "pkg:composer/monolog/monolog@2.9.1",
                "pkg:npm/left-pad@1.3.0%2Bbuild.1",
            ]
        );
        let bom = render(
            tempfile::tempdir().unwrap().path(),
            &Registry::builtin(),
            &pkgs(),
            None,
        );
        let refs: Vec<&str> = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["purl"].as_str().unwrap())
            .collect();
        assert_eq!(refs.len(), 7);
        validate(&bom);
    }

    #[test]
    fn no_secret_values_in_sbom() {
        let d = project();
        let text =
            serde_json::to_string(&render(d.path(), &Registry::builtin(), &pkgs(), None)).unwrap();
        assert!(!text.contains("R7mK2pQ9xV4tL8wN3zB6"), "{text}");
        assert!(!text.contains("user:pw"), "{text}");
        assert!(
            crate::secrets::scan_text("bom.json", &text).is_empty(),
            "{text}"
        );
    }
}
