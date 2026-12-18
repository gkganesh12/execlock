# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.0] - 2026-12-18

### Added

- `execlock secrets`: committed tokens, keys and passwords in the working tree,
  the staged changes (`--staged`, also as the `execlock-secrets` pre-commit
  hook) or the whole git history (`--history`, `--since REF`), with 17 rules,
  baselines, JSON and SARIF. Values are never printed: findings carry a
  4-character preview and a fingerprint. git runs read-only, with fsmonitor,
  external diff drivers, textconv and signature checks turned off.
- `execlock deps`: OSV advisories, including malicious-package reports (`MAL-`,
  always high), for eleven lockfile formats (npm, pnpm, yarn v1 and Berry, bun,
  Cargo, uv, poetry, requirements.txt, go.mod, Gemfile.lock, composer.lock) and
  for packages that agent configs run at an exact version. Online by default;
  `deps update-db` downloads OSV's exports for `--offline` use. An unanswered
  query is an error, never "no advisories".
- `execlock sbom`: a CycloneDX 1.6 bill of materials with libraries (purls), MCP
  servers as services (endpoint, packages, env names, config and tool hashes)
  and auto-run files with their SHA-256. Reproducible with `SOURCE_DATE_EPOCH`;
  validated against the official schema in tests.
- `execlock audit`: scan, `agent.lock` drift, secrets, dependencies and score in
  one report, one exit code (2 if a part could not run) and one SARIF file with
  a run per part. The GitHub Action has `mode: audit` and `fail-on` inputs.
- Evidence: a labelled secrets corpus measured against gitleaks 8.30.1, a
  lockfile corpus measured against osv-scanner 2.8.0 (identical advisory IDs),
  and a false-positive check of `secrets` on the 1,100 real-world config files.

### Changed

- Score weights version 2: committed secrets (10 each, at most 30) count in
  `score`; dependency advisories (high 8, at most 24; medium 3, at most 12)
  count in `audit`. A CI job running `execlock audit` counts as verifying.
- An MCP server that exits before reading its input is reported as closed
  instead of as a broken pipe.

## [0.4.0] - 2026-12-18

### Added

- `execlock score`: a 0-100 score for the agent attack surface made only of
  listed deductions, each with the command that removes it. Weights are in
  `src/score.toml` (version 1, printed as `weights_version` in `--json`).
  `--home` scores user-level config; `--badge FILE` writes a shields.io endpoint
  file; `doctor` prints the score of the current folder.
- `execlock fix`: lists fixes as safe, needs-approval or manual, and changes
  nothing by default. `--all` applies the safe fixes (pin `npx`, `pnpm dlx`,
  `yarn dlx`, `bunx`, `uvx`, `uv tool run`, `pipx run`, `docker run` and
  `podman run` packages to an exact version or image digest; create
  `agent.lock`). `--id` applies one fix and asks first for those that change
  behaviour (MCP autostart off, Claude Code `defaultMode` and `Bash(*)` allows,
  Codex `approval_policy`, removing a hook or folder-open task with a high
  finding); `--yes` skips the question. `--dry-run` prints unified diffs.
- Versions come from `package-lock.json` or `uv.lock`, or with `--online` from
  npm, PyPI, Docker Hub and GHCR (HTTPS only, no redirects, `--timeout`,
  `EXECLOCK_REGISTRY_*` mirrors). A pin stays inside the npm range, dist-tag or
  PEP 440 specifier the config asked for. A package name the registry does not
  know is reported as such. URLs, paths, aliases and git sources are manual
  steps and are never sent to a registry.
- Each edit changes one value and keeps comments, key order and line endings
  (JSONC and CRLF included). After writing, the file is re-parsed and re-scanned;
  the edit is kept only if it parses, the targeted finding is gone and no new
  medium or high finding appeared, otherwise the original is restored. Symlinked
  and protected files are refused. The original is saved in `.execlock/store`
  and its hash logged with `fix.apply`. `--dry-run` shows only the changed token,
  redacted. Fix ids are derived from the fix, so a stale id never applies a
  different fix.
- Evidence: `evals/realworld/FIX.md`. On 94 public repositories, 146 of 160
  unpinned packages were pinned and verified, 9 refused with a reason, 5 left as
  manual steps, none rolled back.

## [0.3.0] - 2026-12-17

### Added

- `execlock review`: walk through unapproved changes and approve, reject or skip
  each one. Approving updates `agent.lock` for that file; rejecting restores the
  approved copy from `.execlock/` or, on a fresh clone, from the last commit that
  changed `agent.lock` (only if it matches the recorded hash). Mixed decisions in
  one file change nothing. `--json` lists pending changes without prompting.
- `execlock ci init`: writes a SHA-pinned GitHub Actions workflow (verify, scan,
  SARIF upload) or a GitLab job; `--pr` opens a pull request with `gh`.
- `execlock guard`: watch every locked repository from one user-level background
  service (LaunchAgent, systemd user unit or Task Scheduler), with desktop
  notifications and optional revert. `add [--discover]`, `remove`, `list`,
  `status`, `install [--revert]`, `uninstall`, `run`.
- MCP tool pinning: `lock --mcp-tools` starts each MCP server (stdio, or HTTPS)
  and pins a hash of every tool's name, description, schemas and annotations in a
  new optional `[[mcp_tools]]` table; `verify --mcp-tools` reports changed, added
  and removed tools as drift. Servers get a cleared environment plus the variables
  their config names. Older execlock versions ignore the table.
- Config checks: `config/broad-permission`, `config/mcp-remote-insecure`,
  `config/mcp-literal-secret`, `config/mcp-project-autostart`,
  `config/injection-phrase`, `config/symlinked-config`. See `docs/checks.md`.
- `scan --since <ref>`, `--baseline <file>` and `--write-baseline <file>`.
- `doctor` reports whether the guard service is installed.

### Changed

- MCP server `env` values that choose where packages come from
  (`npm_config_*`, `UV_*`, `PIP_*`, `GIT_*`, `NODE_PATH`, `HOME`, ...) and every
  `${VAR}` reference are now hashed, so changing them is drift. Literal secret
  values are still masked. Existing locks show drift once for such servers.
- Restores check that the stored approved copy still matches its hash.
- A config file that is a symlink to a path outside the scanned folder is no longer
  read; only the link target is pinned.
- `scan`'s summary counts every medium or high finding, not only `suspicious/*`.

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

[Unreleased]: https://github.com/gkganesh12/execlock/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/gkganesh12/execlock/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/gkganesh12/execlock/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gkganesh12/execlock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/gkganesh12/execlock/releases/tag/v0.1.0
