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
    HooksFile,
    AgentConfig,
    ClaudeJson,
    ZedSettings,
    ZedTasks,
    OpencodeConfig,
    JetbrainsWorkspace,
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

/// A folder (relative to the scan root) that holds user-level agent or editor
/// config and is always scanned, even inside a folder the walk skips for speed
/// (`~/Library` on macOS, `~/AppData` on Windows).
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigDir {
    pub path: String,
    /// How many levels below `path` to look (1 = only files directly in it).
    pub depth: usize,
}

#[derive(Deserialize)]
struct RegistryFile {
    surface: Vec<Surface>,
    #[serde(default)]
    config_dir: Vec<ConfigDir>,
}

pub struct Registry {
    surfaces: Vec<Surface>,
    matchers: Vec<(GlobSet, GlobSet)>,
    config_dirs: Vec<ConfigDir>,
}

fn build_set(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let anchored = if p.starts_with("**/") {
            p.clone()
        } else {
            format!("**/{p}")
        };
        // Case-insensitive: macOS and Windows load `.VSCode/mcp.json` as `.vscode/mcp.json`,
        // so a case variant must not slip past a scan that runs on Linux.
        let glob = GlobBuilder::new(&anchored)
            .literal_separator(true)
            .case_insensitive(true)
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
            config_dirs: file.config_dir,
        })
    }

    pub fn surfaces(&self) -> &[Surface] {
        &self.surfaces
    }

    pub fn config_dirs(&self) -> &[ConfigDir] {
        &self.config_dirs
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

    #[test]
    fn new_agent_surfaces_and_first_match_order() {
        let cases = [
            // Case variants: macOS and Windows filesystems ignore case.
            (".VSCode/mcp.json", "mcp.config"),
            (".Claude/Settings.json", "claude.settings"),
            ("Claude.md", "agent.instructions"),
            (".claude.json", "claude.user-config"),
            (".cursor/hooks.json", "agent.hooks"),
            (".github/hooks/audit.json", "agent.hooks"),
            (".devin/hooks.v1.json", "agent.hooks"),
            (".kiro/hooks/lint.json", "agent.hooks"),
            (".kiro/hooks/old.kiro.hook", "agent.hooks-legacy"),
            (".gemini/settings.json", "agent.config"),
            (".config/devin/config.json", "agent.config"),
            (".kiro/settings/mcp.json", "mcp.config"),
            (".config/devin/mcp_config.json", "mcp.config"),
            (
                "Library/Application Support/Claude/claude_desktop_config.json",
                "mcp.config",
            ),
            (
                "Library/Application Support/Code/User/mcp.json",
                "mcp.config",
            ),
            (
                "Library/Application Support/Code/User/settings.json",
                "vscode.settings",
            ),
            (
                "AppData/Roaming/Code/User/profiles/abc/tasks.json",
                "vscode.tasks",
            ),
            (".config/Code/User/tasks.json", "vscode.tasks"),
            (".config/zed/settings.json", "zed.settings"),
            (".zed/tasks.json", "zed.tasks"),
            ("AppData/Roaming/Zed/settings.json", "zed.settings"),
            ("opencode.jsonc", "opencode.config"),
            (".opencode/plugins/notify.ts", "agent.plugins"),
            (".config/opencode/plugins/x.js", "agent.plugins"),
            (".idea/workspace.xml", "jetbrains.workspace"),
            // Hooks win over the rules folder that contains them.
            (".clinerules/hooks/PreToolUse", "cline.hooks"),
            (".clinerules/style.md", "agent.instructions"),
            (".roo/rules-code/a.md", "agent.instructions"),
            (".kiro/steering/product.md", "agent.instructions"),
        ];
        for (path, want) in cases {
            assert_eq!(id(path).as_deref(), Some(want), "{path}");
        }
        assert_eq!(id(".idea/misc.xml"), None);
        assert_eq!(id(".github/hooks/readme.md"), None);
    }
}
