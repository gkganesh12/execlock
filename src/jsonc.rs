//! Minimal JSONC (JSON with comments and trailing commas), as used by VS Code
//! and Claude Code config files.

use anyhow::Result;
use serde_json::Value;

/// Parse JSONC. An empty or whitespace-only document parses as `{}`.
pub fn parse(text: &str) -> Result<Value> {
    let text = text.trim_start_matches('\u{feff}');
    let cleaned = strip_trailing_commas(&strip_comments(text));
    if cleaned.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    Ok(serde_json::from_str(&cleaned)?)
}

/// Remove `//` and `/* */` comments outside strings. Newlines inside block
/// comments are kept so serde_json error line numbers stay meaningful.
fn strip_comments(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(n) = next {
                    out.push(n);
                    i += 1;
                }
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match (c, next) {
            ('"', _) => {
                in_str = true;
                out.push(c);
                i += 1;
            }
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 2;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Drop commas that are followed (after whitespace) by `}` or `]`, outside strings.
fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut in_str = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(&n) = chars.get(i + 1) {
                    out.push(n);
                    i += 1;
                }
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if c == ',' {
            let rest = chars[i + 1..].iter().find(|ch| !ch.is_whitespace());
            if !matches!(rest, Some('}') | Some(']')) {
                out.push(c);
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_and_trailing_commas() {
        let src = r#"{
            // a line comment
            "version": "2.0.0", /* block
            comment */
            "url": "https://example.com/a//b",
            "tasks": [ { "label": "dev", }, ],
        }"#;
        let v = parse(src).unwrap();
        assert_eq!(v["url"], "https://example.com/a//b");
        assert_eq!(v["tasks"][0]["label"], "dev");
    }

    #[test]
    fn keeps_escaped_quotes_and_commas_in_strings() {
        let v = parse(r#"{"a": "x\",]", "b": [1,2,]}"#).unwrap();
        assert_eq!(v["a"], "x\",]");
        assert_eq!(v["b"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn empty_is_empty_object() {
        assert!(parse("  \n").unwrap().as_object().unwrap().is_empty());
    }

    #[test]
    fn malformed_is_error() {
        assert!(parse("{ \"a\": ").is_err());
    }
}
