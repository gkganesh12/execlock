# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-14

### Added

- `execlock mcp`: a read-only MCP server (stdio) with `scan`, `verify` and
  `check_config` tools, so AI agents can check a repository before trusting it and
  a config file before writing it. It speaks MCP 2026-07-28 and the earlier
  handshake revisions back to 2024-11-05, and has no tool that writes `agent.lock`.
  Setup: `docs/mcp.md`.
- Homebrew: `brew install gkganesh12/tap/execlock`. The formula now uses the
  per-architecture macOS archives, and the release workflow lints it with
  `brew style`.
- `scan` notes packages and images fetched at run time without an exact version
  or digest (`suspicious/unpinned-package`, low): `npx`, `npm exec`, `pnpm dlx`,
  `yarn dlx`, `bunx`, `uvx`, `uv tool run`, `pipx run`, `docker run` and
  `podman run`, in MCP servers, hooks and tasks.

### Changed

- `suspicious/unpinned-npx` is replaced by `suspicious/unpinned-package`. It now
  also reports `npx` without `-y` in MCP servers (npx installs without asking when
  stdin is not a terminal, which is how MCP clients start servers), and treats
  only exact versions as pinned: `@1`, `@^1.2` and `@beta` were accepted before.

### Fixed

- Redaction no longer masks words that merely contain a token prefix:
  `task-master-ai` was shown as `ta[REDACTED]` because it contains `sk-`.

## [0.1.0] - 2026-12-13

### Added

- Evals: labelled detection and drift cases run by `cargo test --test evals`, a
  triaged scan of 1,100 real config files from public repositories, and benchmarks
  (`evals/`).
- `env-file-upload` signature for `curl`/`wget` sending a `.env` file.
- pre-commit hooks (`execlock-verify`, `execlock-scan`) and a CI guide (`docs/ci.md`).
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

### Fixed (found by the evals before release)

- Surface paths now match case-insensitively: macOS and Windows load
  `.VSCode/mcp.json` as `.vscode/mcp.json`, and it was skipped.
- Signatures see the whole command line of an entry stored as a command plus an
  argument list, so `bash -c "$(curl ...)"` and `nc -e /bin/sh` are caught.
- One finding per entry and rule (npx notes printed twice), snippets show the rest
  of the command, and findings print most severe first.

[Unreleased]: https://github.com/gkganesh12/execlock/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/gkganesh12/execlock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/gkganesh12/execlock/releases/tag/v0.1.0
