# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added

- `scan`, `lock`, `verify` and `watch` for files AI coding agents and IDEs execute
  automatically, with `agent.lock`, SARIF 2.1.0 output and a hash-chained event log.
- `watch --revert`: restore approved files and quarantine unapproved ones.
- Suspicious-pattern signatures (`scan --fail-on`), checked only against values
  that execute.
- Signed approvals: `lock --sign` and `verify` / `watch --allowed-signers`, using
  `ssh-keygen -Y`.
- `protect` / `unprotect`: OS immutable flags to block writes before they happen.
- Process attribution on Linux (fanotify, root): alerts name the writing process
  and its parents.
- `watch --notify` desktop notifications and `execlock doctor`.
- Surfaces for `~/.claude.json`, Gemini CLI, Cursor, Copilot, Devin and Kiro hooks,
  Zed, OpenCode, Cline, Roo, Kiro MCP and steering, VS Code user settings, tasks and
  MCP, Claude Desktop, and JetBrains `PATH_TO_GIT`.
- Windows support for scan, lock, verify, watch and signing.
- Release pipeline (static Linux, macOS universal, Windows), checksum-verified
  `install.sh`, Homebrew formula template, and the `version` input for the
  GitHub Action.

[Unreleased]: https://github.com/gkganesh12/execlock/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/gkganesh12/execlock/releases/tag/v0.1.0
