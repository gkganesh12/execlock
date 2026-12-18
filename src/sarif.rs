//! SARIF 2.1.0 output so `verify` results show up in GitHub code scanning.

use serde_json::{Value, json};

use crate::diff::{Drift, DriftKind};
use crate::model::{Finding, Severity};
use crate::signatures;

fn rule(id: &str, text: &str) -> Value {
    json!({ "id": id, "shortDescription": { "text": text } })
}

fn location(path: &str, line: Option<usize>) -> Value {
    let mut loc = json!({ "physicalLocation": { "artifactLocation": { "uri": path } } });
    if let Some(l) = line {
        loc["physicalLocation"]["region"] = json!({ "startLine": l });
    }
    loc
}

pub fn render(drifts: &[Drift], findings: &[Finding]) -> Value {
    let mut results: Vec<Value> = drifts
        .iter()
        .map(|d| {
            let (id, level) = match d.kind {
                DriftKind::Added => ("execlock/added", "error"),
                DriftKind::Changed => ("execlock/changed", "error"),
                DriftKind::Removed => ("execlock/removed", "warning"),
            };
            json!({
                "ruleId": id,
                "level": level,
                "message": { "text": format!("Unapproved auto-exec entry {} ({}): {}", d.trigger, d.kind.label(), d.detail) },
                "locations": [location(&d.path, None)],
            })
        })
        .collect();
    results.extend(findings.iter().map(|f| {
        json!({
            "ruleId": format!("execlock/{}", f.rule),
            "level": match f.severity {
                Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "note",
            },
            "message": { "text": f.message },
            "locations": [location(&f.path, f.line)],
        })
    }));
    let mut rules = vec![
        rule("execlock/added", "New auto-exec entry not in agent.lock"),
        rule(
            "execlock/changed",
            "Auto-exec entry differs from agent.lock",
        ),
        rule("execlock/removed", "Approved auto-exec entry is missing"),
        rule(
            "execlock/hidden-unicode",
            "Invisible or bidirectional characters",
        ),
        rule("execlock/parse-error", "Surface file could not be parsed"),
        rule(
            &format!("execlock/{}", crate::unpinned::RULE),
            crate::unpinned::DESCRIPTION,
        ),
    ];
    rules.extend(
        crate::checks::RULES
            .iter()
            .map(|(id, d)| rule(&format!("execlock/{id}"), d)),
    );
    rules.extend(
        signatures::builtin()
            .all()
            .iter()
            .map(|s| rule(&format!("execlock/suspicious/{}", s.id), &s.description)),
    );
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "execlock",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

/// SARIF for `execlock secrets`: rule, place, preview and fingerprint. Never the value.
pub fn render_secrets(findings: &[crate::secrets::SecretFinding]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut text = format!("Possible {} (`{}`)", f.rule, f.preview);
            if let Some(c) = &f.commit {
                text.push_str(&format!(", added in commit {c}"));
            }
            json!({
                "ruleId": format!("execlock/secrets/{}", f.rule),
                "level": match f.severity {
                    Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low => "note",
                },
                "message": { "text": text },
                "locations": [location(&f.path, Some(f.line))],
                "partialFingerprints": { "execlockSecret/v1": f.fingerprint },
            })
        })
        .collect();
    let rules: Vec<Value> = crate::secrets::rules()
        .iter()
        .map(|r| {
            rule(
                &format!("execlock/secrets/{}", r.rule.id),
                &r.rule.description,
            )
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "execlock",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/gkganesh12/execlock",
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

/// SARIF for `execlock deps`: one result per advisory, at the lockfile (or the
/// agent config) that pins the package.
pub fn render_deps(findings: &[crate::deps::osv::DepFinding]) -> Value {
    let mut rules = std::collections::BTreeMap::new();
    let mut results = Vec::new();
    for f in findings {
        let p = &f.package;
        let path = p
            .source
            .strip_prefix("agent:")
            .map(|s| s.split('#').next().unwrap_or(s))
            .unwrap_or(&p.source);
        for a in &f.advisories {
            let rule_id = format!("execlock/deps/{}", a.id);
            rules.entry(rule_id.clone()).or_insert_with(|| {
                rule(
                    &rule_id,
                    if a.summary.is_empty() {
                        &a.id
                    } else {
                        &a.summary
                    },
                )
            });
            let fix = a
                .fixed
                .as_deref()
                .map(|v| format!("; fixed in {v}"))
                .unwrap_or_default();
            results.push(json!({
                "ruleId": rule_id,
                "level": match a.severity {
                    Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low => "note",
                },
                "message": { "text": format!("{}@{} ({}): {} {}{fix}", p.name, p.version, p.ecosystem.osv_name(), a.id, a.summary) },
                "locations": [location(path, None)],
                "partialFingerprints": { "execlockDep/v1": format!("{}/{}/{}/{}", p.ecosystem.osv_name(), p.name, p.version, a.id) },
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "execlock",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/gkganesh12/execlock",
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    })
}

/// One SARIF file for `execlock audit`: a run per part, each with its own
/// automation id (GitHub code scanning keeps them as separate categories).
pub fn render_audit(
    drifts: &[Drift],
    findings: &[Finding],
    secrets: Option<&[crate::secrets::SecretFinding]>,
    deps: Option<&[crate::deps::osv::DepFinding]>,
) -> Value {
    let mut runs = Vec::new();
    let mut add = |doc: Value, id: &str| {
        if let Some(mut run) = doc["runs"].get(0).cloned() {
            run["automationDetails"] = json!({ "id": id });
            runs.push(run);
        }
    };
    add(render(drifts, findings), "execlock/scan/");
    if let Some(s) = secrets {
        add(render_secrets(s), "execlock/secrets/");
    }
    if let Some(d) = deps {
        add(render_deps(d), "execlock/deps/");
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_result_rule_is_declared() {
        let finding = |rule: &str, severity| Finding {
            path: "p".into(),
            line: Some(1),
            rule: rule.into(),
            severity,
            message: "m".into(),
        };
        let out = render(
            &[],
            &[
                finding("suspicious/pipe-to-shell", Severity::High),
                finding("hidden-unicode", Severity::Medium),
            ],
        );
        let run = &out["runs"][0];
        let declared: Vec<&str> = run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        for r in run["results"].as_array().unwrap() {
            assert!(declared.contains(&r["ruleId"].as_str().unwrap()));
        }
        assert_eq!(run["results"][0]["level"], "error");
    }
}
