# Phase C (0.5.0): secrets, deps, SBOM, audit — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One binary also covers the rest of the supply chain: committed secrets, vulnerable and malicious dependencies, and a CycloneDX SBOM that includes the agent surface; `execlock audit` runs everything at once.

**Architecture:** `secrets/` is a rule engine over text (rules as data in `src/secrets.toml`) with three inputs: working tree, staged changes, and `git log -p` history. `deps/` has one parser per lockfile format producing `Package { ecosystem, name, version, source_path }`, plus agent-launched packages from `unpinned`/MCP configs, and an OSV client (online `querybatch`, offline from a downloaded per-ecosystem export). `sbom.rs` renders CycloneDX 1.6 from the same packages plus the agent BOM. `audit` composes the commands and merges SARIF.

**Tech Stack:** Rust 2024, MSRV 1.91; existing `ureq`/rustls(ring), `regex`, `serde_json`, `toml`; new crate `zip` (MIT, `deflate` only, pure Rust) for the offline OSV export. pnpm/YAML lockfiles are read with a small purpose-built line parser (no YAML crate).

**Spec:** `docs/superpowers/specs/2026-12-17-execlock-production-upgrade-design.md` (Phase C, Constraints, Anti-goals)

## Global Constraints

- Offline by default. Network only in `deps` (OSV `api.osv.dev/v1/querybatch` and `/v1/vulns/<id>`, unless `--offline`) and `deps update-db` (OSV export zips from `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip`). Named in `--help` and docs.
- Secret values are never printed, logged, put in SARIF/JSON/SBOM or the event log. Output shows rule, file, line and a redacted preview (first 4 chars + `…`).
- A new rule whose medium/high false-positive rate on the real-world sample is above 1 in 200 files ships as `low` or not at all.
- `MAL-` advisories are reported `high` regardless of CVSS.
- No running of untrusted code. Lockfiles are parsed, never executed; `git` is only invoked read-only (`git log -p`, `git diff --cached`).
- Comparisons name only gitleaks and osv-scanner, with versions pinned and a rerun script.

## Review Focus

1. A secret-shaped string that is a placeholder or test value (`AKIAIOSFODNN7EXAMPLE`, `sk_test_…`, `xxxx`, `${TOKEN}`): not reported at medium/high.
2. `secrets --history` on a large repository (thousands of commits): streams `git log -p` instead of buffering it, finishes, and reports each secret once with the commit that introduced it.
3. `deps` with OSV unreachable: exits with a clear error (exit 2), never prints "no vulnerabilities".
4. A lockfile it cannot parse (unknown version, corrupt): reported as skipped with the reason, never silently dropped.
5. An SBOM with no lockfiles: still valid CycloneDX (agent BOM only), validated against the schema.

---

### Task 1: Secrets rule engine

**Files:** Create `src/secrets/mod.rs`, `src/secrets/rules.rs`, `src/secrets.toml`; tests inline.

**Interfaces:** `pub struct SecretRule { pub id: String, pub description: String, pub regex: String, pub keywords: Vec<String>, pub min_entropy: Option<f64>, pub severity: Severity, pub secret_group: usize }`; `pub fn rules() -> &'static [CompiledRule]`; `pub struct SecretFinding { pub path: String, pub line: usize, pub rule: String, pub severity: Severity, pub preview: String, pub fingerprint: String /* sha256(path\0rule\0secret) */, pub commit: Option<String> }`; `pub fn scan_text(path: &str, text: &str) -> Vec<SecretFinding>`.
- Rules (documented formats): GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab `glpat-`, AWS access key id `(AKIA|ASIA)[0-9A-Z]{16}` and secret access key by keyword, GCP service-account JSON (`"private_key_id"` + `"private_key"`), Azure storage `AccountKey=`, Slack `xox[abprs]-` and webhook URL, Stripe `sk_live_`/`rk_live_`, OpenAI `sk-proj-`/`sk-` 48, Anthropic `sk-ant-`, npm `npm_` 36, PyPI `pypi-AgEIcHlwaS5vcmc`, private key blocks `-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY`, JWT (low), generic high-entropy assignment to a secret-like key (low unless entropy ≥ 4.0 and len ≥ 20 → medium).
- Suppression: placeholder words (reuse `checks::is_reference_or_placeholder` logic, made `pub(crate)`), `EXAMPLE`, `sk_test_`, all-same-char, inline `execlock:allow-secret` on the line or the line above.

- [ ] **Step 1:** Failing tests: one positive and one look-alike negative per rule (Review Focus 1), `never_returns_value_in_preview`, `inline_allow_comment`, `entropy_threshold`.
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "secrets: rule engine".

### Task 2: `execlock secrets` inputs and CLI

**Files:** Create `src/secrets/sources.rs`; modify `src/main.rs`, `src/sarif.rs`; tests `tests/cli.rs`.

**Interfaces:** `pub fn scan_tree(root: &Path) -> Result<Vec<SecretFinding>>` (git-tracked + untracked-not-ignored files when in git, else walk; skip binaries (NUL in first 8 KiB), files > 2 MiB, `.git`, `target`, `node_modules`); `pub fn scan_staged(root) -> Result<Vec<SecretFinding>>` (`git diff --cached -U0`, added lines only); `pub fn scan_history(root, since: Option<&str>) -> Result<Vec<SecretFinding>>` (stream `git log -p -U0 --no-color --no-ext-diff --format=commit %H`, added lines only, dedupe by fingerprint keeping the oldest commit).
- CLI: `execlock secrets [PATH] [--staged|--history] [--since REF] [--json] [--sarif FILE] [--baseline FILE] [--write-baseline FILE] [--fail-on low|medium|high (default medium)]`. Baseline matches fingerprints. Pre-commit hook id `execlock-secrets` (`--staged`) in `.pre-commit-hooks.yaml`.

- [ ] **Step 1:** Failing tests: `tree_finds_and_redacts`, `staged_only_added_lines`, `history_reports_introducing_commit_once` (RF2, a repo with 3 commits that add then delete a key), `baseline_suppresses`, `sarif_has_no_secret_value`, `binary_and_large_files_skipped`.
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock secrets".

### Task 3: Lockfile parsers

**Files:** Create `src/deps/mod.rs`, `src/deps/lockfiles.rs`; fixtures `tests/fixtures/lockfiles/*`.

**Interfaces:** `pub enum Ecosystem { Npm, PyPI, CratesIo, Go, RubyGems, Packagist }` with `osv_name()` ("npm", "PyPI", "crates.io", "Go", "RubyGems", "Packagist"); `pub struct Package { pub ecosystem: Ecosystem, pub name: String, pub version: String, pub source: String /* file path or "agent:<path>#<trigger>" */ }`; `pub struct Skipped { pub path: String, pub reason: String }`; `pub fn discover(root: &Path) -> (Vec<Package>, Vec<Skipped>)`; `pub fn agent_packages(root: &Path, reg: &Registry) -> Vec<Package>` (exact-pinned specs from `unpinned` parsing: `pkg@1.2.3`, `pkg==1.2.3`).
- Formats: `package-lock.json` v1/v2/v3, `pnpm-lock.yaml` v5–v9 (keys under `packages:`/`snapshots:` like `/name@1.2.3:`, `name@1.2.3:`, `/name/1.2.3:`; strip peer suffix `(…)`), `yarn.lock` v1 and berry (`version` under each block), `bun.lock` (JSONC `packages` map `"name": ["name@1.2.3", …]`), `Cargo.lock` (skip path/git sources and the root), `uv.lock`, `poetry.lock`, `requirements*.txt` (only `name==x.y.z` lines), `go.sum` (`/go.mod` lines skipped, dedupe), `Gemfile.lock` (`specs:` entries), `composer.lock` (`packages` + `packages-dev`). Unknown/corrupt → `Skipped` (RF4). Skip dirs as `scan` does (`node_modules`, `target`, `.git`).

- [ ] **Step 1:** Failing tests: one fixture per format with exact expected package lists; `corrupt_lockfile_is_skipped_with_reason`; `agent_packages_from_mcp_json`.
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "deps: lockfile parsers".

### Task 4: OSV client and `execlock deps`

**Files:** Create `src/deps/osv.rs`; modify `src/main.rs`, `src/sarif.rs`, `Cargo.toml` (`zip`), `deny.toml` if needed.

**Interfaces:** `pub struct Advisory { pub id: String, pub aliases: Vec<String>, pub summary: String, pub severity: Severity, pub fixed: Option<String> }`; `pub struct DepFinding { pub package: Package, pub advisories: Vec<Advisory> }`; `pub fn query_online(pkgs: &[Package], base: &str, timeout) -> Result<Vec<DepFinding>>` (batches of 1000 to `/v1/querybatch`, follows `next_page_token`, then `/v1/vulns/<id>` once per id for details; cached per run); `pub fn query_offline(pkgs, db_dir: &Path) -> Result<Vec<DepFinding>>` (reads `<db>/<Ecosystem>/*.json` extracted from `all.zip`, matches `affected[].versions` exact list and `ranges` of type `ECOSYSTEM`/`SEMVER` with introduced/fixed/last_affected using a version comparator per ecosystem: semver for npm/crates/Go(`v` stripped), PEP 440-lite for PyPI, Gem version for RubyGems, composer-lite for Packagist); `pub fn update_db(db_dir, ecosystems, base) -> Result<()>`.
- Severity: `MAL-` id or alias → high; else CVSS v3 base score from `severity[]` (≥9 high... use: ≥7.0 high, ≥4.0 medium, else low); missing → medium.
- CLI: `execlock deps [PATH] [--offline] [--db DIR] [--json] [--sarif FILE] [--fail-on …]`; `execlock deps update-db [--ecosystem …]`. Unreachable OSV → exit 2 with message (RF3). DB default in the user cache dir (`$XDG_CACHE_HOME`/`~/Library/Caches`/`%LOCALAPPDATA%`)`/execlock/osv`.

- [ ] **Step 1:** Failing tests: `querybatch_via_local_server` (canned responses incl. pagination), `mal_is_high`, `offline_range_matching_per_ecosystem` (fixture advisories), `version_comparators` (table tests), `unreachable_osv_exits_2` (CLI), `update_db_extracts_zip` (local server serving a tiny zip).
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock deps".

### Task 5: `execlock sbom`

**Files:** Create `src/sbom.rs`, `tests/fixtures/cyclonedx/bom-1.6.schema.json` (+ its referenced `spdx.schema.json`, `jsf-0.82.schema.json`), test with `jsonschema`-lite validation (dev-dependency `jsonschema` if it passes deny; else a test that checks required fields and enum values against the vendored schema's definitions).

**Interfaces:** `pub fn render(root: &Path, reg: &Registry, pkgs: &[Package], lock: Option<&Lockfile>) -> serde_json::Value`.
- CycloneDX 1.6: `bomFormat "CycloneDX"`, `specVersion "1.6"`, `serialNumber urn:uuid:<v4 from getrandom-free sha256 of content+time>`, `metadata.tools.components[{type application, name execlock, version}]`, `components[]` libraries with `purl` (`pkg:npm/...`, `pkg:pypi/...`, `pkg:cargo/...`, `pkg:golang/...`, `pkg:gem/...`, `pkg:composer/...`), `services[]` for MCP servers (name, `endpoints` for remote URL, `properties` execlock:command, execlock:package, execlock:tools-sha256 list), and `components[]` of `type "file"` for hooks/tasks/git hooks with `hashes [{alg SHA-256}]` from agent.lock, and `properties execlock:trigger`.
- CLI: `execlock sbom [PATH] [-o FILE]`.

- [ ] **Step 1:** Failing tests: `sbom_validates_against_schema`, `sbom_without_lockfiles_is_valid` (RF5), `purls_are_correct`, `no_secret_values_in_sbom` (MCP env with literal token).
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock sbom".

### Task 6: `execlock audit`, score integration, Action mode

**Files:** Modify `src/main.rs`, `src/score.rs`/`score.toml` (version 2), `action.yml`, `src/sarif.rs`.

**Interfaces:** `execlock audit [PATH] [--offline] [--json] [--sarif FILE] [--fail-on …]` runs scan, verify (if `agent.lock`), secrets (tree), deps, score; prints one report with a section per part; SARIF has one run per part. Score v2 adds: each medium/high secret 10 cap 30; each high dep advisory 8 cap 24, medium 3 cap 12; scope note updated. `action.yml` input `mode: verify|audit` (default verify).

- [ ] **Step 1:** Failing tests: `audit_runs_all_sections`, `audit_sarif_has_runs_per_part`, `audit_offline_without_db_says_so`, `score_v2_counts_secrets_and_deps`.
- [ ] **Step 2–4:** RED → implement → GREEN.
- [ ] **Step 5:** Commit "Add execlock audit".

### Task 7: Evidence, comparison, docs, release 0.5.0

**Files:** `evals/secrets/` (labelled corpus + `RESULTS.md` generated by a test), `evals/deps/` (lockfile corpus), `evals/compare/run.sh` and `docs/compare.md`; `docs/secrets.md`, `docs/deps.md`, `docs/sbom.md`, `docs/audit.md`; README, CHANGELOG `[0.5.0]`, ROADMAP; version 0.5.0.

- [ ] **Step 1:** Secrets corpus: synthetic secrets of every rule in realistic files plus benign look-alikes; measure recall/precision for execlock and gitleaks 8.30.1 on the same corpus; record both, including where gitleaks wins.
- [ ] **Step 2:** Deps: run execlock and osv-scanner (pinned version) on the lockfile corpus and on the real-world sample's lockfiles where present; any count difference is explained or fixed.
- [ ] **Step 3:** Real-world FP check of the secrets rules on the 1,100-file sample; demote rules above 1/200 (Anti-goals).
- [ ] **Step 4:** Docs, version bump, full checks (tests, clippy, fmt, MSRV, deny, gitleaks with allowlist for corpus fixtures, evals).
- [ ] **Step 5:** Commit "Release 0.5.0: secrets, deps, sbom, audit".
