//! SARIF 2.1.0 output so `verify` results show up in GitHub code scanning.

use serde_json::{Value, json};

use crate::diff::{Drift, DriftKind};
use crate::model::Finding;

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
            "level": "warning",
            "message": { "text": f.message },
            "locations": [location(&f.path, f.line)],
        })
    }));
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "execlock",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": [
                    rule("execlock/added", "New auto-exec entry not in agent.lock"),
                    rule("execlock/changed", "Auto-exec entry differs from agent.lock"),
                    rule("execlock/removed", "Approved auto-exec entry is missing"),
                    rule("execlock/hidden-unicode", "Invisible or bidirectional characters"),
                    rule("execlock/parse-error", "Surface file could not be parsed"),
                ],
            }},
            "results": results,
        }],
    })
}
