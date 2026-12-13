//! Plain-text helpers: hidden Unicode detection and one-line summaries.

use crate::model::{Finding, Severity};

/// Name of an invisible or bidirectional character that can hide instructions from a
/// human reviewer (Rules File Backdoor, GlassWorm), or `None` for ordinary characters.
pub fn hidden_char_name(c: char) -> Option<&'static str> {
    Some(match c as u32 {
        0x00AD => "soft hyphen",
        0x180E => "mongolian vowel separator",
        0x200B..=0x200F => "zero-width / directional mark",
        0x202A..=0x202E => "bidi embedding / override",
        0x2060..=0x2064 => "word joiner / invisible operator",
        0x2066..=0x2069 => "bidi isolate",
        0xFEFF => "zero-width no-break space",
        0xE0000..=0xE007F => "tag character",
        0xE0100..=0xE01EF => "variation selector supplement",
        _ => return None,
    })
}

/// One finding per line that contains hidden characters. A leading BOM is allowed.
pub fn hidden_unicode_findings(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let mut codes: Vec<String> = line
            .chars()
            .enumerate()
            .filter(|&(pos, c)| !(idx == 0 && pos == 0 && c == '\u{feff}'))
            .filter(|&(_, c)| hidden_char_name(c).is_some())
            .map(|(_, c)| format!("U+{:04X}", c as u32))
            .collect();
        if codes.is_empty() {
            continue;
        }
        let count = codes.len();
        codes.sort();
        codes.dedup();
        out.push(Finding {
            path: path.to_string(),
            line: Some(idx + 1),
            rule: "hidden-unicode".into(),
            severity: Severity::Medium,
            message: format!(
                "{count} invisible or bidirectional character(s): {}",
                codes.join(", ")
            ),
        });
    }
    out
}

/// True for files that are executed rather than read: a shebang or a script extension.
pub fn is_script(path: &str, text: &str) -> bool {
    const EXT: &[&str] = &[
        ".sh", ".bash", ".zsh", ".fish", ".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".pl", ".ps1",
    ];
    let lower = path.to_ascii_lowercase();
    text.starts_with("#!")
        || EXT.iter().any(|e| lower.ends_with(e))
        || !lower.rsplit('/').next().unwrap_or("").contains('.')
}

/// First meaningful line of a script, for display next to a whole-file hash.
pub fn summary(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#') && *l != "---")
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_zero_width_bidi_and_tags_with_lines() {
        let text = "clean line\nignore\u{200B} this\nok \u{202E}evil\n\u{E0041}\u{E0042}";
        let f = hidden_unicode_findings("CLAUDE.md", text);
        let lines: Vec<_> = f.iter().map(|x| x.line.unwrap()).collect();
        assert_eq!(lines, vec![2, 3, 4]);
        assert!(f[2].message.starts_with("2 "));
        assert!(f[2].message.contains("U+E0041"));
    }

    #[test]
    fn leading_bom_and_emoji_are_fine() {
        assert!(hidden_unicode_findings("a", "\u{feff}# Title ❤️\n").is_empty());
    }
}
