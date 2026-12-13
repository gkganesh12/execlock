# execlock MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust CLI that pins the executable content of AI-agent / IDE auto-exec files in `agent.lock` and detects, fails CI on, and optionally reverts unapproved changes.

**Architecture:** A data-driven surface registry (embedded TOML) maps path globs to parsers. Parsers reduce each file to canonical `ExecEntry`s hashed over executable fields only. `lock` writes the lockfile and a content-addressed store; `verify` diffs current vs lock; `watch` re-checks changed files and can revert from the store.

**Tech Stack:** Rust 2021 (rustc 1.95), clap 4, serde/serde_json/toml, sha2, globset, walkdir, notify, regex; dev: assert_cmd, predicates, tempfile.

**Spec:** `docs/superpowers/specs/2026-12-13-execlock-design.md`

## Global Constraints

- Platforms: Linux + macOS. License: Apache-2.0. Single binary named `execlock`.
- Lockfile `agent.lock`, TOML, `version = 1`, deterministic ordering (sorted by path, then trigger).
- Exit codes: 0 clean, 1 drift/findings under `--frozen`, 2 usage/IO error or missing lockfile.
- Never write secret values to the lockfile: env *names* only; display strings pass through `redact()`.
- Never delete user files: reverted/removed content moves to `.execlock/quarantine/`.
- Only executable fields are hashed for structured surfaces; whole-file hash for instructions, skills, git hooks.

## Review Focus

1. JSONC with `//`, `/* */` comments and trailing commas (real `tasks.json`) → parses; test in Task 2.
2. Malformed JSON/TOML → no panic; file recorded with an `unparseable` entry and a finding; test in Task 2.
3. Benign edit (e.g. `workbench.colorTheme`) → no drift; test in Task 4.
4. Secret in MCP `env` value or `Bearer` token in a command → absent from `agent.lock`; test in Task 3.
5. `node_modules/`, `target/`, `.git/objects/`, symlink loops, non-UTF-8 files → pruned / hashed without panic; test in Task 3.

---

### Task 1: Crate skeleton, model, hashing, registry

**Files:** Create `Cargo.toml`, `src/lib.rs`, `src/main.rs` (stub), `src/model.rs`, `src/hash.rs`, `src/registry.rs`, `src/surfaces.toml`, `LICENSE`, `.gitignore`.

**Interfaces — Produces:**
- `model::ExecEntry { trigger: String, command: Option<String>, args: Vec<String>, env_names: Vec<String>, sha256: String }`
- `model::Finding { path: String, line: Option<usize>, rule: String, message: String }`
- `model::FileRecord { path: String, surface: String, file_sha256: String, entries: Vec<ExecEntry> }`
- `hash::sha256_hex(&[u8]) -> String`, `hash::hash_value(&serde_json::Value) -> String` (canonical, keys sorted), `hash::redact(&str) -> String`
- `registry::Registry::builtin() -> Registry`, `Registry::classify(&self, rel: &str) -> Option<&Surface>`; `Surface { id, agent, parser: ParserKind, globs, exclude }`

- [ ] Tests: `classify(".claude/settings.json") == Some("claude.settings")`; `classify("a/b/.git/hooks/pre-commit") == Some("git.hooks")`; `classify(".git/hooks/pre-commit.sample") == None`; `redact("curl -H 'Authorization: Bearer abc123'")` contains `[REDACTED]` and not `abc123`; `hash_value` equal for `{"a":1,"b":2}` and `{"b":2,"a":1}`.
- [ ] Implement; `cargo test` passes.

### Task 2: Parsers

**Files:** Create `src/jsonc.rs`, `src/parsers/{mod,claude,vscode,mcp,git,text}.rs`.

**Interfaces — Produces:** `parsers::parse(kind: ParserKind, path: &str, bytes: &[u8]) -> ParseOutput { entries: Vec<ExecEntry>, findings: Vec<Finding> }`; `jsonc::parse(&str) -> Result<serde_json::Value>`.

Executable fields per parser:
- `claude_settings`: `hooks.<Event>[].hooks[]` (trigger `hooks.<Event>`), `statusLine`, `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `extraKnownMarketplaces.<name>`, `env.<DANGEROUS>`.
- `vscode_tasks`: tasks with `runOptions.runOn == "folderOpen"` (trigger `folderOpen:<label>`).
- `vscode_settings`: flattened string leaves whose last key ends with `path`/`executable`/`command` (case-insensitive), plus `terminal.integrated.env.*`.
- `vscode_workspace`: `settings` via vscode_settings rules + `tasks.tasks` via vscode_tasks rules.
- `mcp_json`: `mcpServers.*` or `servers.*` (trigger `mcp:<name>`); env/headers values hashed only for DANGEROUS env names.
- `codex_toml`: `mcp_servers.*` as above, plus `notify`.
- `git_config`: `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `filter.*.{clean,smudge,process}`, `diff.*.{textconv,command}`.
- `vscode_extension`: `extensionPack`, `extensionDependencies`.
- `instructions`: whole-file entry + `hidden-unicode` findings with line numbers.
- `whole_file`: whole-file entry.
- DANGEROUS env names: `NODE_OPTIONS`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PATH`, `BASH_ENV`, `ENV`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`.
- Parse failure → one entry with trigger `unparseable` (whole-file hash) + finding rule `parse-error`.

- [ ] Tests per parser incl. Review Focus 1 and 2, and hidden U+200B / U+202E / U+E0041 detection with correct line.
- [ ] Implement; tests pass.

### Task 3: scan + lock + store

**Files:** Create `src/scan.rs`, `src/lockfile.rs`, `src/store.rs`; wire `scan` and `lock` in `src/main.rs`.

**Interfaces — Produces:** `scan::scan(root: &Path, reg: &Registry) -> Result<ScanResult { files: Vec<FileRecord>, findings: Vec<Finding> }>`; `scan::scan_file(root, rel, reg) -> Result<Option<(FileRecord, Vec<Finding>)>>`; `lockfile::Lockfile { version: u32, generated_by: String, file: Vec<FileRecord> }` with `read(&Path)`, `write(&Path)`; `store::Store::open(root) -> Store`, `put(&[u8]) -> String`, `get(&str) -> Option<Vec<u8>>`, `quarantine(rel, bytes) -> PathBuf`.

- [ ] Integration tests (`tests/cli.rs`): `scan` lists a SessionStart hook; `lock` writes `agent.lock` with `version = 1`; Review Focus 4 and 5.
- [ ] Implement (walkdir, no symlink follow, prune list); store at `<root>/.execlock/store/<sha>` with a `.execlock/.gitignore` of `*`, blobs mode 0600.

### Task 4: diff + verify + SARIF

**Files:** Create `src/diff.rs`, `src/sarif.rs`; wire `verify`.

**Interfaces — Produces:** `diff::diff(lock: &Lockfile, current: &[FileRecord]) -> Vec<Drift>`; `Drift { path, kind: DriftKind::{Added, Removed, Changed}, trigger, command }`; `sarif::render(&[Drift], &[Finding]) -> serde_json::Value` (SARIF 2.1.0).

- [ ] Tests: Mini Shai-Hulud fixture (lock clean repo → add SessionStart hook + folderOpen task) → `verify --frozen` exit 1 listing both; Review Focus 3; `--sarif` file has `version == "2.1.0"` and 2 results; no lockfile → exit 2.
- [ ] Implement.

### Task 5: watch + revert + event log

**Files:** Create `src/watch.rs`, `src/eventlog.rs`; wire `watch`.

**Interfaces — Produces:** `watch::check_and_maybe_revert(root, reg, lock, store, rel, revert: bool) -> Result<Vec<Drift>>` (unit-testable without a watcher); `eventlog::append(root, &serde_json::Value)` writing hash-chained JSONL to `.execlock/events.jsonl` (`prev` = sha256 of previous line).

- [ ] Tests: `check_and_maybe_revert` with `revert=true` restores locked bytes and quarantines the bad copy; new unlocked surface file is quarantined; event log `prev` chains.
- [ ] Implement the notify loop (300 ms debounce) calling `check_and_maybe_revert`.

### Task 6: README, CI, roadmap

**Files:** Create `README.md`, `ROADMAP.md`, `.github/workflows/ci.yml` (fmt, clippy `-D warnings`, test on ubuntu + macos), `action.yml` (composite action running `execlock verify --frozen --sarif`).

- [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` all pass.
