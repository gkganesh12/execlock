//! The surface registry: which paths are auto-exec surfaces and how to parse them.
//! Definitions are data (`surfaces.toml`), so adding an agent needs no code change.

use anyhow::{Context, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

const BUILTIN: &str = include_str!("surfaces.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    ClaudeSettings,
    VscodeTasks,
    VscodeSettings,
    VscodeWorkspace,
    McpJson,
    CodexToml,
    GitConfig,
    VscodeExtension,
    Instructions,
    WholeFile,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Surface {
    pub id: String,
    pub agent: String,
    pub parser: ParserKind,
    pub globs: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Deserialize)]
struct RegistryFile {
    surface: Vec<Surface>,
}

pub struct Registry {
    surfaces: Vec<Surface>,
    matchers: Vec<(GlobSet, GlobSet)>,
}

fn build_set(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let anchored = if p.starts_with("**/") {
            p.clone()
        } else {
            format!("**/{p}")
        };
        let glob = GlobBuilder::new(&anchored)
            .literal_separator(true)
            .build()
            .with_context(|| format!("invalid glob {p:?}"))?;
        b.add(glob);
    }
    Ok(b.build()?)
}

impl Registry {
    /// The registry compiled into the binary.
    pub fn builtin() -> Self {
        Self::from_toml(BUILTIN).expect("built-in surfaces.toml is valid")
    }

    pub fn from_toml(src: &str) -> Result<Self> {
        let file: RegistryFile = toml::from_str(src).context("parsing surface registry")?;
        let matchers = file
            .surface
            .iter()
            .map(|s| Ok((build_set(&s.globs)?, build_set(&s.exclude)?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            surfaces: file.surface,
            matchers,
        })
    }

    pub fn surfaces(&self) -> &[Surface] {
        &self.surfaces
    }

    /// The surface a root-relative, `/`-separated path belongs to, if any.
    pub fn classify(&self, rel: &str) -> Option<&Surface> {
        self.surfaces
            .iter()
            .zip(&self.matchers)
            .find(|(_, (inc, exc))| inc.is_match(rel) && !exc.is_match(rel))
            .map(|(s, _)| s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(rel: &str) -> Option<String> {
        Registry::builtin().classify(rel).map(|s| s.id.clone())
    }

    #[test]
    fn classifies_known_surfaces_at_any_depth() {
        assert_eq!(
            id(".claude/settings.json").as_deref(),
            Some("claude.settings")
        );
        assert_eq!(
            id("code/app/.vscode/tasks.json").as_deref(),
            Some("vscode.tasks")
        );
        assert_eq!(
            id("a/b/.git/hooks/pre-commit").as_deref(),
            Some("git.hooks")
        );
        assert_eq!(
            id(".claude/skills/deploy/SKILL.md").as_deref(),
            Some("claude.extensions")
        );
        assert_eq!(id("docs/AGENTS.md").as_deref(), Some("agent.instructions"));
        assert_eq!(id("my.code-workspace").as_deref(), Some("vscode.workspace"));
    }

    #[test]
    fn ignores_samples_and_unrelated_files() {
        assert_eq!(id(".git/hooks/pre-commit.sample"), None);
        assert_eq!(id("src/main.rs"), None);
        assert_eq!(id(".vscode/extensions.json"), None);
        assert_eq!(id(".git/hooks/sub/dir/x"), None);
    }
}
