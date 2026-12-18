//! Byte spans of values in a JSONC document, so a fix can change one value and
//! leave every other byte (comments, order, spacing, line endings) as it was.

use anyhow::Result;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg {
    Key(String),
    Index(usize),
}

/// A scalar value and where its token sits in the text.
#[derive(Debug, Clone, PartialEq)]
pub struct Leaf {
    pub path: Vec<Seg>,
    pub start: usize,
    pub end: usize,
    pub value: Value,
}

/// A parsed value with its byte span. Members and elements also record the
/// position of the comma that follows them, if any.
#[derive(Debug)]
struct Node {
    start: usize,
    end: usize,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Scalar(Value),
    Array(Vec<Item>),
    Object(Vec<Item>),
}

#[derive(Debug)]
struct Item {
    key: Option<String>,
    /// Start of the member (its key) or element.
    start: usize,
    node: Node,
    comma: Option<usize>,
}

struct Parser<'a> {
    b: &'a [u8],
    text: &'a str,
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        loop {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            }
            if self.b[self.i..].starts_with(b"//") {
                while self.i < self.b.len() && self.b[self.i] != b'\n' {
                    self.i += 1;
                }
            } else if self.b[self.i..].starts_with(b"/*") {
                match self.text[self.i + 2..].find("*/") {
                    Some(k) => self.i += k + 4,
                    None => self.i = self.b.len(),
                }
            } else if self.i == 0 && self.text.starts_with('\u{feff}') {
                self.i = 3;
            } else {
                return;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn value(&mut self) -> Result<Node> {
        self.skip();
        let start = self.i;
        match self.peek() {
            Some(b'{') => self.container(b'}', true, start),
            Some(b'[') => self.container(b']', false, start),
            Some(b'"') => {
                let end = self.string_end()?;
                let v: Value = serde_json::from_str(&self.text[start..end])?;
                Ok(Node {
                    start,
                    end,
                    kind: Kind::Scalar(v),
                })
            }
            Some(_) => {
                while self.i < self.b.len()
                    && !matches!(
                        self.b[self.i],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n' | b'/'
                    )
                {
                    self.i += 1;
                }
                let v: Value = serde_json::from_str(&self.text[start..self.i])?;
                Ok(Node {
                    start,
                    end: self.i,
                    kind: Kind::Scalar(v),
                })
            }
            None => anyhow::bail!("unexpected end of document"),
        }
    }

    fn string_end(&mut self) -> Result<usize> {
        self.i += 1;
        while self.i < self.b.len() {
            match self.b[self.i] {
                b'\\' => self.i += 2,
                b'"' => {
                    self.i += 1;
                    return Ok(self.i);
                }
                _ => self.i += 1,
            }
        }
        anyhow::bail!("unterminated string")
    }

    fn container(&mut self, close: u8, object: bool, start: usize) -> Result<Node> {
        self.i += 1;
        let mut items: Vec<Item> = Vec::new();
        loop {
            self.skip();
            match self.peek() {
                Some(c) if c == close => {
                    self.i += 1;
                    let kind = if object {
                        Kind::Object(items)
                    } else {
                        Kind::Array(items)
                    };
                    return Ok(Node {
                        start,
                        end: self.i,
                        kind,
                    });
                }
                None => anyhow::bail!("unexpected end of document"),
                _ => {}
            }
            let item_start = self.i;
            let key = if object {
                if self.peek() != Some(b'"') {
                    anyhow::bail!("expected a key at byte {}", self.i);
                }
                let end = self.string_end()?;
                let k: String = serde_json::from_str(&self.text[item_start..end])?;
                self.skip();
                if self.peek() != Some(b':') {
                    anyhow::bail!("expected ':' at byte {}", self.i);
                }
                self.i += 1;
                Some(k)
            } else {
                None
            };
            let node = self.value()?;
            self.skip();
            let comma = if self.peek() == Some(b',') {
                self.i += 1;
                Some(self.i - 1)
            } else {
                None
            };
            let last = comma.is_none();
            items.push(Item {
                key,
                start: item_start,
                node,
                comma,
            });
            if last {
                self.skip();
                if self.peek() != Some(close) {
                    anyhow::bail!("expected ',' or close at byte {}", self.i);
                }
            }
        }
    }
}

fn parse(text: &str) -> Result<Node> {
    let mut p = Parser {
        b: text.as_bytes(),
        text,
        i: 0,
    };
    let n = p.value()?;
    p.skip();
    if p.i != text.len() {
        anyhow::bail!("trailing content at byte {}", p.i);
    }
    Ok(n)
}

fn walk_leaves(n: &Node, path: &mut Vec<Seg>, out: &mut Vec<Leaf>) {
    match &n.kind {
        Kind::Scalar(v) => out.push(Leaf {
            path: path.clone(),
            start: n.start,
            end: n.end,
            value: v.clone(),
        }),
        Kind::Array(items) | Kind::Object(items) => {
            for (idx, it) in items.iter().enumerate() {
                path.push(match &it.key {
                    Some(k) => Seg::Key(k.clone()),
                    None => Seg::Index(idx),
                });
                walk_leaves(&it.node, path, out);
                path.pop();
            }
        }
    }
}

/// Every scalar value in the document, with its path and token span.
pub fn leaves(text: &str) -> Result<Vec<Leaf>> {
    let root = parse(text)?;
    let mut out = Vec::new();
    walk_leaves(&root, &mut Vec::new(), &mut out);
    Ok(out)
}

/// The container holding `path`'s last segment, and that segment's index in it.
fn locate<'n>(root: &'n Node, path: &[Seg]) -> Option<(&'n [Item], usize)> {
    let (last, parents) = path.split_last()?;
    let mut cur = root;
    for seg in parents {
        let (items, i) = child(cur, seg)?;
        cur = &items[i].node;
    }
    child(cur, last)
}

fn child<'n>(n: &'n Node, seg: &Seg) -> Option<(&'n [Item], usize)> {
    match (&n.kind, seg) {
        (Kind::Array(items), Seg::Index(i)) if *i < items.len() => Some((items.as_slice(), *i)),
        (Kind::Object(items), Seg::Key(k)) => {
            // The last duplicate wins, as in serde_json; refuse ambiguity instead.
            let hits: Vec<usize> = (0..items.len())
                .filter(|&i| items[i].key.as_deref() == Some(k))
                .collect();
            (hits.len() == 1).then(|| (items.as_slice(), hits[0]))
        }
        _ => None,
    }
}

/// Span of the value at `path` (scalar, object or array).
pub fn value_span(text: &str, path: &[Seg]) -> Option<(usize, usize)> {
    let root = parse(text).ok()?;
    if path.is_empty() {
        return Some((root.start, root.end));
    }
    let (items, i) = locate(&root, path)?;
    Some((items[i].node.start, items[i].node.end))
}

/// Replace the value at `path` with `new_json` (which must itself be valid JSON).
pub fn replace_value(text: &str, path: &[Seg], new_json: &str) -> Option<String> {
    serde_json::from_str::<Value>(new_json).ok()?;
    let (s, e) = value_span(text, path)?;
    Some(format!("{}{}{}", &text[..s], new_json, &text[e..]))
}

/// Remove an array element or object member, with exactly one separating comma.
pub fn remove_element(text: &str, path: &[Seg]) -> Option<String> {
    let root = parse(text).ok()?;
    let (items, i) = locate(&root, path)?;
    let it = &items[i];
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    if i + 1 < items.len() {
        // Not last: remove up to where the next element starts.
        cuts.push((it.start, items[i + 1].start));
    } else {
        // Last (or only): remove the element, its trailing comma if any, and the
        // comma that separated it from the previous element.
        let mut s = it.start;
        let line_start = text[..s].rfind('\n').map_or(0, |p| p + 1);
        if text[line_start..s].chars().all(|c| c == ' ' || c == '\t') && line_start > 0 {
            s = line_start - 1;
            if text[..s].ends_with('\r') {
                s -= 1;
            }
        }
        let e = it.comma.map_or(it.node.end, |c| c + 1);
        if i > 0 {
            let c = items[i - 1].comma?;
            if s == it.start && !text[c + 1..s].contains('\n') {
                // Same line as the previous comma (`["a", "b"]`): take the comma and
                // the space after it with the element.
                cuts.push((c, e));
            } else {
                cuts.push((s, e));
                if c < s {
                    cuts.push((c, c + 1));
                }
            }
        } else {
            cuts.push((s, e));
        }
    }
    cuts.sort_by_key(|c| std::cmp::Reverse(c.0));
    let mut out = text.to_string();
    for (s, e) in cuts {
        out.replace_range(s..e, "");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonc;

    fn k(s: &str) -> Seg {
        Seg::Key(s.into())
    }

    #[test]
    fn replace_keeps_comments_and_crlf() {
        let t =
            "{\r\n  // servers\r\n  \"a\": { /* x */ \"b\": \"npx\", },\r\n  \"c\": 1,\r\n}\r\n";
        let out = replace_value(t, &[k("a"), k("b")], "\"uvx\"").unwrap();
        assert_eq!(out, t.replace("\"npx\"", "\"uvx\""));
    }

    #[test]
    fn remove_middle_last_and_only_element() {
        let t = "{\"x\": [1, 2, 3]}";
        assert_eq!(
            remove_element(t, &[k("x"), Seg::Index(2)]).unwrap(),
            "{\"x\": [1, 2]}"
        );
        let mid = remove_element(t, &[k("x"), Seg::Index(1)]).unwrap();
        assert_eq!(
            jsonc::parse(&mid).unwrap(),
            serde_json::json!({"x": [1, 3]})
        );
        let last = remove_element(t, &[k("x"), Seg::Index(2)]).unwrap();
        assert_eq!(
            jsonc::parse(&last).unwrap(),
            serde_json::json!({"x": [1, 2]})
        );
        let first = remove_element(t, &[k("x"), Seg::Index(0)]).unwrap();
        assert_eq!(
            jsonc::parse(&first).unwrap(),
            serde_json::json!({"x": [2, 3]})
        );
        let one = "{\"x\": [\n  1\n]}";
        let only = remove_element(one, &[k("x"), Seg::Index(0)]).unwrap();
        assert_eq!(jsonc::parse(&only).unwrap(), serde_json::json!({"x": []}));
        // multi-line with trailing comment stays valid
        let ml = "{\n  \"x\": [\n    \"a\", // first\n    \"b\"\n  ]\n}\n";
        let out = remove_element(ml, &[k("x"), Seg::Index(1)]).unwrap();
        assert_eq!(jsonc::parse(&out).unwrap(), serde_json::json!({"x": ["a"]}));
        assert!(out.contains("// first"));
        assert!(remove_element(t, &[k("x"), Seg::Index(3)]).is_none());
    }

    #[test]
    fn remove_object_member() {
        let t = "{\n  \"a\": 1,\n  \"b\": {\"c\": true},\n  \"d\": 3\n}\n";
        let out = remove_element(t, &[k("b")]).unwrap();
        assert_eq!(
            jsonc::parse(&out).unwrap(),
            serde_json::json!({"a": 1, "d": 3})
        );
        let out = remove_element(t, &[k("d")]).unwrap();
        assert_eq!(
            jsonc::parse(&out).unwrap(),
            serde_json::json!({"a": 1, "b": {"c": true}})
        );
    }

    #[test]
    fn keys_with_escapes() {
        let t = r#"{"a\"b": {"c": 5}}"#;
        let (s, e) = value_span(t, &[k("a\"b"), k("c")]).unwrap();
        assert_eq!(&t[s..e], "5");
    }

    #[test]
    fn leaves_lists_string_paths() {
        let t = r#"{"m": {"s": {"command": "npx", "args": ["-y", "pkg"]}}, "n": null}"#;
        let l = leaves(t).unwrap();
        let args1 = l.iter().find(|x| x.value == "pkg").unwrap();
        assert_eq!(args1.path, vec![k("m"), k("s"), k("args"), Seg::Index(1)]);
        assert_eq!(&t[args1.start..args1.end], "\"pkg\"");
        assert!(l.iter().any(|x| x.value.is_null()));
        assert!(leaves("{\"a\": [1,],}").is_ok()); // trailing commas tolerated
        assert!(leaves("{\"a\": ").is_err());
    }
}
