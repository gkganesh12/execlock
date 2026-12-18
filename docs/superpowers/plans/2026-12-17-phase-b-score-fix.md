# Phase B (0.4.0): score and fix — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `execlock score` explains a repository's agent attack surface as a 0–100 number built from listed deductions, and `execlock fix` applies minimal, verified, reversible edits for the findings it can fix.

**Architecture:** `score.rs` turns a scan (plus lock, CI and drift state) into deductions whose weights are data in `src/score.toml`. `fix/` has four parts: a JSONC span locator that edits values without touching other bytes, a version/digest resolver (project lockfiles offline, registries only with `--online`), the fix catalogue (what can be fixed and at which tier), and an engine that snapshots, edits, re-parses, re-scans and rolls back.

**Tech Stack:** Rust 2024, MSRV 1.91; existing `ureq`+rustls(ring) for `--online`; new crate `similar` (Apache-2.0) for unified diffs.

**Spec:** `docs/superpowers/specs/2026-12-17-execlock-production-upgrade-design.md` (Phase B, Constraints, Anti-goals)

## Global Constraints

- One static binary; new crates pass `cargo deny` and the MSRV 1.91 check.
- Offline by default. `fix --online` is the only new network use (npm registry, PyPI JSON API, OCI registry digest, anonymous). Named in `--help` and docs.
- Secret values are never written to output, logs, diffs or the event log.
- A fix never leaves a file worse: broken JSON/TOML, lost comments, reordered keys or changed line endings are failures; the snapshot is restored.
- Tiers: **auto-safe** (in `--all`): pin npm/Python package to an exact version, pin image to a digest, create a missing `agent.lock`. **approval-required** (one at a time, prompt, never in `--all`): remove a hook/task with a high finding, turn off project MCP autostart, narrow broad permissions. **manual-only**: printed steps, never applied (literal secrets).
- Every attempt (snapshot, apply, verify, rollback) is appended to `.execlock/events.jsonl`.
- After any applied fix, `fix` says `agent.lock` now differs and points to `execlock review`.
- The score names its scope: agent surface only (until 0.5.0 adds secrets and deps).
- Never name other security products in code, docs or commits; comparisons only against gitleaks and osv-scanner.

## Review Focus

1. A JSONC file with comments, trailing commas and CRLF line endings: after a fix, every byte outside the edited value is identical.
2. A package spec that appears twice in one file (two servers using the same package): the pin is refused as ambiguous, nothing changes.
3. `--online` with the registry unreachable or returning garbage: the fix is refused with the reason, nothing changes, exit code says some fixes were not applied.
4. A target file that is protected (`execlock protect`) or reached through a symlink: refused, never written through.
5. `score` on a folder with no surfaces at all: 100/100 with "nothing runs automatically here", no panic.

---

### Task 1: JSONC span locator

**Files:** Create `src/fix/jsonspan.rs`, `src/fix/mod.rs` (module decls only); modify `src/lib.rs`.

**Interfaces:**
- Produces: `pub enum Seg { Key(String), Index(usize) }`; `pub struct Leaf { pub path: Vec<Seg>, pub start: usize, pub end: usize, pub value: serde_json::Value }` (byte span of the value token, scalars only); `pub fn leaves(text: &str) -> anyhow::Result<Vec<Leaf>>`; `pub fn value_span(text: &str, path: &[Seg]) -> Option<(usize, usize)>` (any value incl. objects/arrays); `pub fn replace_value(text: &str, path: &[Seg], new_json: &str) -> Option<String>`; `pub fn remove_element(text: &str, path: &[Seg]) -> Option<String>` (array element or object member, with exactly one adjacent comma, keeping surrounding comments and newlines valid).

- [ ] **Step 1: Write failing tests** in `jsonspan.rs`: `replace_keeps_comments_and_crlf` (input with `// c`, `/* c */`, trailing comma, `\r\n`; replace `["a","b"]`-path value; assert output equals input with only that token changed); `remove_middle_last_and_only_element` (arrays `[1,2,3]` remove idx 1/2/0-of-1 → valid JSON via `crate::jsonc::parse`, other bytes kept); `remove_object_member`; `keys_with_escapes` (`"a\"b"` key located); `leaves_lists_string_paths`.
- [ ] **Step 2:** `cargo test --locked -q --lib jsonspan` → FAIL (module missing).
- [ ] **Step 3:** Implement a single-pass tokenizer over the raw text (skips `//`, `/* */`, whitespace; tracks path stack) recording spans.
- [ ] **Step 4:** Tests PASS.
- [ ] **Step 5:** Commit "fix: JSONC span locator".

### Task 2: Version and digest resolver

**Files:** Create `src/fix/resolve.rs`; modify `src/unpinned.rs` (expose refs).

**Interfaces:**
- Produces in `unpinned.rs`: `pub enum PkgKind { Npm, Python, Image }`; `pub struct UnpinnedRef { pub trigger: String, pub runner: &'static str, pub spec: String, pub name: String, pub kind: PkgKind, pub git: bool }`; `pub fn unpinned_refs(entries: &[ExecEntry]) -> Vec<UnpinnedRef>` (same selection as `check_entries`; `check_entries` is reimplemented on top of it).
- Produces in `resolve.rs`: `pub struct Registries { pub npm: String, pub pypi: String, pub docker_auth: String, pub docker: String, pub ghcr: String }` with `Default` = real URLs; `pub enum Source { ProjectLock(String), Registry }`; `pub fn resolve(r: &UnpinnedRef, root: &Path, online: Option<&Registries>, timeout: Duration) -> Result<(String, Source), String>` returning the full pinned spec (`pkg@1.2.3`, `pkg==1.2.3`, `image@sha256:...`). Git specs → `Err("git sources need a commit; pin it by hand")`.
- Order: offline `package-lock.json` (`packages["node_modules/<name>"].version`), `uv.lock` (`[[package]] name/version`); then, only if `online`, npm `<npm>/<name>/latest` → `.version`, PyPI `<pypi>/pypi/<name>/json` → `.info.version`, images: Docker Hub token `<docker_auth>/token?service=registry.docker.io&scope=repository:<repo>:pull` then `HEAD <docker>/v2/<repo>/manifests/<tag>` with OCI index + Docker manifest list Accept headers → `Docker-Content-Digest`; `ghcr.io/<repo>` same via `<ghcr>/token?scope=repository:<repo>:pull`. Library images get `library/`. Validate: npm/PyPI versions match `^[0-9][0-9A-Za-z.+-]*$`, digest `^sha256:[0-9a-f]{64}$`; anything else is `Err`. Other registries → `Err("unsupported registry")`. HTTPS only; redirects 0.

- [ ] **Step 1: Failing tests:** `offline_from_package_lock`, `offline_from_uv_lock`, `offline_none_without_online_is_err`, `online_npm_pypi_and_docker_via_local_server` (std `TcpListener` thread serving canned responses; `Registries` pointed at `http://127.0.0.1:port` — allowed only under `#[cfg(test)]` via a `pub(crate) fn allow_http_for_tests`), `garbage_version_rejected`, `unreachable_registry_is_err_with_reason`, `git_spec_refused`. Plus in `unpinned.rs`: `refs_match_findings` (every existing finding test fixture yields one ref per finding).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS; `cargo test` whole suite PASS.
- [ ] **Step 5:** Commit "fix: resolve exact versions and digests".

### Task 3: Fix catalogue and engine

**Files:** Create `src/fix/catalogue.rs`, `src/fix/engine.rs`; modify `Cargo.toml` (`similar`), `deny.toml` if needed.

**Interfaces:**
- Produces: `pub enum Tier { AutoSafe, Approval, Manual }`; `pub enum Action { ReplaceToken { needle: String, with: String }, JsonReplace { path: Vec<Seg>, json: String }, JsonRemove { path: Vec<Seg> }, TomlSet { key: String, value: String }, CreateLock }` (`with` resolved lazily: `ReplaceToken` for pins stores the `UnpinnedRef` and resolves at apply time); `pub struct Fix { pub id: String /* "<path>#<rule>#<n>" stable */, pub path: String, pub rule: String, pub tier: Tier, pub title: String, pub action: Action, pub manual_steps: Option<String> }`; `pub fn catalogue(root: &Path, reg: &Registry, res: &ScanResult, has_lock: bool) -> Vec<Fix>`; `pub enum Outcome { Applied { diff: String }, WouldApply { diff: String }, Refused(String), RolledBack(String) }`; `pub fn apply(root: &Path, reg: &Registry, fix: &Fix, opts: &ApplyOpts) -> Outcome` with `pub struct ApplyOpts { pub dry_run: bool, pub online: Option<Registries>, pub timeout: Duration }`.
- Catalogue rules: unpinned package/image → AutoSafe `ReplaceToken` (needle = spec as a whole token: preceded by start/`"`/`'`/space and followed by end/`"`/`'`/space; must occur exactly once in the file, else the fix is listed but `apply` refuses "appears N times"); no `agent.lock` → AutoSafe `CreateLock`; `config/mcp-project-autostart` → Approval `JsonReplace enableAllProjectMcpServers=false` (or remove `enabledMcpjsonServers`); `config/broad-permission` Claude → Approval `JsonReplace permissions.defaultMode="default"` and `JsonRemove` each `Bash`/`Bash(*)`/`Bash(*:*)` allow element; Codex → Approval `TomlSet approval_policy="on-request"` (line-level edit of the single `approval_policy = ...` line; refuse if absent or repeated); high finding on a hook/task entry → Approval `JsonRemove` of the hook object (Claude `hooks.<Event>[i].hooks[j]`; VS Code `tasks[i]`), located by matching the entry's command string leaf; `config/mcp-literal-secret` → Manual ("move the value to an environment variable and reference it as `${NAME}`; rotate it if it was ever committed").
- Engine loop: refuse if file is a symlink or `protect::is_protected`; snapshot bytes; compute new text; for dry-run return diff; write atomically; re-parse with the file's parser and re-scan the file; keep only if it parses AND the targeted finding (same rule + trigger, or for pins the same spec) is gone AND no new medium/high finding appears; else restore snapshot → `RolledBack`. Append events `fix.apply`/`fix.rollback`/`fix.refused` with path, rule, id (never values).

- [ ] **Step 1: Failing golden tests** in `tests/fix_golden.rs` with fixtures under `tests/fixtures/fix/<case>/{before,after}`: `pin_npx_in_mcp_json` (package-lock gives 1.2.3), `pin_uvx_in_codex_toml` (uv.lock), `pin_in_jsonc_with_comments_crlf` (Review Focus 1: byte-identical outside token), `ambiguous_spec_refused` (RF2), `autostart_off`, `narrow_claude_permissions`, `codex_approval_policy`, `remove_high_hook`, `remove_folder_open_task`, `symlink_and_protected_refused` (RF4, unix), `rollback_when_edit_breaks_parse` (inject an action producing invalid JSON via `#[cfg(test)]` hook → `RolledBack`, file unchanged), `dry_run_changes_nothing`, `events_logged_without_values`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement catalogue and engine.
- [ ] **Step 4:** PASS; full suite PASS.
- [ ] **Step 5:** Commit "fix: catalogue and verified apply/rollback engine".

### Task 4: `execlock fix` CLI

**Files:** Modify `src/main.rs`; test `tests/cli.rs`.

**Interfaces:** `execlock fix [PATH] [--all] [--dry-run] [--online] [--timeout SECS=10] [--id ID] [--json]`.
- No flags: list fixes grouped by tier with ids, and manual steps; change nothing.
- `--all`: apply every AutoSafe fix. `--id`: apply one (Approval fixes need `--id` plus a TTY confirmation, or `--yes`).
- Output per fix: `FIXED`, `WOULD FIX` (+ diff), `REFUSED <reason>`, `ROLLED BACK <reason>`. Exit 0 if all requested fixes applied, 1 if any refused/rolled back, 2 usage.
- After any applied fix: "agent.lock now differs from these files; review with `execlock review`." (and guard hint).

- [ ] **Step 1: Failing CLI tests:** `fix_lists_by_tier_and_changes_nothing`, `fix_all_dry_run_prints_diff`, `fix_all_applies_safe_only` (approval fix untouched), `fix_id_approval_needs_yes_without_tty`, `fix_online_unreachable_refuses` (RF3: `--online` with `EXECLOCK_REGISTRY_NPM=http://127.0.0.1:9` test-only env override → exit 1, file unchanged).
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock fix".

### Task 5: `execlock score`

**Files:** Create `src/score.rs`, `src/score.toml`; modify `src/main.rs`, doctor output; tests in `score.rs` and `tests/cli.rs`.

**Interfaces:** `pub struct Deduction { pub points: u32, pub what: String, pub fix: Option<String> }`; `pub struct Score { pub value: u32, pub deductions: Vec<Deduction>, pub notes: Vec<String>, pub weights_version: u32 }`; `pub fn score(root: &Path, reg: &Registry) -> Result<Score>`; `pub fn badge_json(s: &Score) -> serde_json::Value` (shields endpoint: `schemaVersion 1, label "agent surface", message "74/100", color` green ≥90, yellow ≥70, orange ≥50, red <50).
- Weights (`score.toml`, version 1): no agent.lock 10 (fix `execlock lock`); drift vs agent.lock 10 (fix `execlock review`); each high finding 15, cap 45; each medium `suspicious/*` 8, cap 24; broad permission 5 each, cap 10; literal secret 8 each, cap 16; remote insecure 5 each, cap 10; project autostart 3; unpinned package 2 each, cap 10 (fix `execlock fix --all`); no CI verify 3 (CI verifies when any `.github/workflows/*.y*ml` or `.gitlab-ci.yml` mentions `execlock` and `verify`) (fix `execlock ci init`). Floor 0.
- Output: `Agent attack surface: N/100` then one line per deduction `-P  what (run: fix)`, then notes, always including "Scope: auto-exec surfaces only; secrets and dependencies are not scored yet." No surfaces → 100 and note "nothing runs automatically here" (RF5).
- CLI: `execlock score [PATH] [--home] [--json] [--badge FILE]`; `--home` scores the user-level config surfaces that `scan --home` reads (no lock or CI deductions there); `doctor` prints the score line for the current folder.

- [ ] **Step 1: Failing tests:** `empty_folder_scores_100_with_note`, `deductions_sum_and_caps`, `ci_detection`, `weights_file_parses_and_is_versioned`, `badge_colors`; CLI `score_json_and_badge`.
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock score".

### Task 6: Evidence, docs, release 0.4.0

**Files:** `evals/realworld/fix_run.py` and `evals/realworld/FIX.md`; `docs/score.md`, `docs/fix.md`; README, CHANGELOG `[0.4.0]`, ROADMAP; `Cargo.toml` 0.4.0.

- [ ] **Step 1:** Run `fix --all --dry-run --online` over every sampled repository with `unpinned-package` findings (the rebuilt layouts from `run.py`); report pinned / refused by reason in `FIX.md` with the script to rerun it. Every resulting diff is checked to parse and to clear the finding (the engine's verify does this; count results).
- [ ] **Step 2:** Docs pages and README section ("Score and fix"), CHANGELOG, version bump, `cargo update -p execlock --offline`.
- [ ] **Step 3:** Full checks: tests, clippy `-D warnings`, fmt, MSRV, deny, gitleaks, evals.
- [ ] **Step 4:** Commit "Release 0.4.0: score and fix".
