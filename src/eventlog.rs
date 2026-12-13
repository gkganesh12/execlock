//! Hash-chained JSONL log of watch events: each line records the SHA-256 of the
//! previous line in `prev`, so edits or deletions inside the log are detectable.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde_json::{Map, Value};

use crate::hash::{canonical_json, sha256_hex};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const FILE: &str = "events.jsonl";

pub fn append(state_dir: &Path, event: &Value) -> Result<()> {
    let path = state_dir.join(FILE);
    let prev = fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.lines().last().map(|l| sha256_hex(l.as_bytes())))
        .unwrap_or_else(|| GENESIS.to_string());
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut obj = Map::new();
    if let Value::Object(fields) = event {
        obj.extend(fields.clone());
    }
    obj.insert("ts".into(), ts.into());
    obj.insert("prev".into(), prev.into());
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{}", canonical_json(&Value::Object(obj)))?;
    Ok(())
}

/// True if every line's `prev` matches the hash of the line before it.
pub fn verify_chain(state_dir: &Path) -> Result<bool> {
    let text = fs::read_to_string(state_dir.join(FILE))?;
    let mut expected = GENESIS.to_string();
    for line in text.lines() {
        let v: Value = serde_json::from_str(line)?;
        if v.get("prev").and_then(Value::as_str) != Some(expected.as_str()) {
            return Ok(false);
        }
        expected = sha256_hex(line.as_bytes());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        append(dir.path(), &json!({"event": "drift", "path": "a"})).unwrap();
        append(dir.path(), &json!({"event": "reverted", "path": "a"})).unwrap();
        assert!(verify_chain(dir.path()).unwrap());
        let p = dir.path().join(FILE);
        let tampered = fs::read_to_string(&p)
            .unwrap()
            .replacen("\"a\"", "\"b\"", 1);
        fs::write(&p, tampered).unwrap();
        assert!(!verify_chain(dir.path()).unwrap());
    }
}
