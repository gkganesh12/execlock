# execlock production upgrade: design

Status: approved by the owner, 2026-12-17.

## Intent

execlock 0.2.0 works, but it is a handful of commands. People try a tool like this
when it does something visibly useful in the first minute, keep it when it fits their
day without effort, and trust it when the evidence is in front of them. The owner wants
execlock to become a production-grade open-source security tool that people adopt.
They want execlock to become a complete security tool for AI-assisted
development in its own right, as a single Rust binary.

Signals from users so far:

- X1Y1 (Hashnode): locking a command line does not lock what it downloads. Shipped
  in 0.2.0 as `unpinned-package`.
- Adam Lewis (Hashnode): the drift check "has to live outside the PR too".

## What execlock is today (0.2.0)

- Rust 2024, MSRV 1.91, ~7k lines, 105 tests, CI on Linux, macOS and Windows.
  Install with Homebrew or a checksum-verified script; there is also a GitHub Action
  and pre-commit hooks.
- Commands: `scan`, `lock`, `verify`, `watch` (revert or quarantine on drift),
  `protect`/`unprotect` (OS immutable flags), `doctor` (capability check) and `mcp`
  (a read-only MCP server).
- `agent.lock` is TOML, version 1: `[[file]]` records, each with entries that have a
  trigger, command, args, env names and a sha256 of the executable value.
- Signatures in `src/signatures.toml`, `unpinned-package`, `hidden-unicode`, SARIF
  2.1.0 output, signed approvals (ssh-keygen -Y), a hash-chained event log, and a
  content store for revert.
- Evals: 16 labelled detection cases, drift cases, and a triaged scan of 1,100 real
  config files (2 medium/high findings, both false positives).

## Goals

1. **Phase A, the lockfile, deeper:** the workflow is effortless and also covers
   drift outside pull requests.
2. **Phase B, score and fix:** one understandable posture score per repo or machine,
   and safe automatic fixes with verification and rollback.
3. **Phase C, a broader scanner:** secrets, dependency vulnerabilities and malicious
   packages, and an SBOM that includes the agent surface, so execlock covers what a
   team would otherwise need separate secret and dependency scanners for.
4. **Evidence everywhere:** each phase ships with eval cases, real-world
   measurements, a recorded demo and an honest comparison.

## Non-goals

- Source-code SAST or taint analysis (doing it well takes hundreds of rules across
  languages; a shallow version would be noise).
- LLM code review, red teaming, a web console, accounts, enterprise SSO.
- Telemetry of any kind.
- Running untrusted code by default (see the network and execution rules below).

## Anti-goals (failure even if it "works")

- Findings that cry wolf. Every new rule ships with negative test cases, and is
  measured on the real-world sample before release. A rule whose medium/high
  false-positive rate is above 1 in 200 files goes in as `low` or not at all.
- A score that looks precise but is not explainable. Every point is traceable to a
  listed item.
- Claims without measurement in the README, release notes or posts.
- A `fix` that leaves a file worse: broken JSON, lost comments, or an unverified change.

## Constraints

- One static binary per platform, built by the existing release workflow. New crates
  must pass `cargo deny` (licenses, advisories) and the MSRV check.
- **Offline by default.** Only these make network calls, each named in `--help` and in
  the docs:
  - `deps` (OSV, unless `--offline`);
  - `fix` when it resolves a version or digest;
  - `ci init --pr` (through the `gh` CLI);
  - `--mcp-tools`, because starting `npx`/`uvx` servers can download packages, and
    remote servers get an HTTPS `tools/list` call.

  Nothing else touches the network.
- **Execution is opt-in.** The only feature that starts a third-party program is MCP
  tool pinning. It is off unless the user passes `--mcp-tools`, it only starts servers
  that are already approved in `agent.lock`, and it has a timeout.
- `agent.lock` stays backward compatible. New data goes in new optional tables, and
  0.2.0 lockfiles still verify. A version bump of the format needs a migration path
  (`execlock lock` rewrites the file).
- Secret values are never written anywhere: not in lockfiles, SARIF, SBOMs, logs or
  the MCP server. They are masked before hashing, as today.
- Windows, macOS and Linux for every command, except where the OS lacks the
  mechanism. In that case `doctor` says so plainly.

## Approaches considered

- **A only:** deepen the lockfile. This is the strongest differentiator against
  other scanners, which check agent config files but have no approval or drift
  workflow.
- **A + B:** adds a posture score and a verified fix, the most visible value in a
  demo.
- **A + B + C (chosen by the owner):** also competes on secrets, dependencies and
  SBOM. It is the largest scope, and the overlap with gitleaks, osv-scanner and
  general secret and dependency scanners is deliberate. The owner's reasons: one binary
  that covers agent surfaces and supply chain is a better pitch than two tools.

Planning: a detailed implementation plan is written for Phase A only. B and C each
get their own plan after the previous release ships and has been measured, so their
crate and design choices are made with Phase A's results in hand.

Order: A, then B, then C. Each phase is its own release (0.3.0, 0.4.0, 0.5.0) with its
own plan, so each lands, is measured and is announced before the next starts. A comes
first because it strengthens the unique part; B builds on A's checks; C is the
largest and the most independent of the rest.

---

## Phase A: the lockfile, deeper (0.3.0)

### A1. `execlock review`: approve changes one at a time

Today a change is approved by running `lock`, which approves everything at once.
`review` walks the drift instead:

```
$ execlock review
[1/3] added  .claude/settings.json  hooks.SessionStart
      node .vscode/setup.mjs
      medium: script-in-config-dir
  (a)pprove  (r)eject  (s)kip  (d)etails  (q)uit > r
      rejected: restored .claude/settings.json from the approved copy
```

- Approve updates only that entry's record in `agent.lock`, with the same snapshot as
  `lock`.
- Reject restores the approved bytes from the store. An added file is moved to
  quarantine, as `watch --revert` does now.
- Decisions are made per entry but applied per file, once every pending entry in
  that file has a decision (builder's call, recorded here):
  - all approved: the file is re-locked with its current bytes;
  - all rejected: the approved bytes are restored;
  - mixed: nothing changes for that file, neither the file nor its `agent.lock`
    record. Review tells the user to edit the file by hand and run `review` again.
    This means `agent.lock` never records a file hash whose bytes include an
    unapproved entry.
- The approved bytes come from the local store. If they are not there (a fresh
  clone, CI, a teammate's machine), review falls back to
  `git show <last commit that changed agent.lock>:<path>` and uses the result only
  if its sha256 matches the record's `file_sha256`. With neither source, reject is
  refused with an explanation.
- Plain line prompts, no full-screen terminal UI (fewer dependencies; works over SSH
  and in every terminal). `--json` lists the pending items for scripts.
- Not a TTY: exit 2 with a message to use `lock` or `verify`.
- Every decision is appended to the event log.

### A2. `execlock ci init`

Writes a working CI setup in one command:

- `.github/workflows/execlock.yml`: `verify --frozen`, `scan --fail-on high`, SARIF
  upload. It uses the action pinned to the release commit SHA, the same way the
  README recommends.
- `--gitlab` writes a `.gitlab-ci.yml` job instead (printed, or appended with
  `--write`).
- Runs `lock` first if there is no `agent.lock`.
- `--pr`: creates a branch, commits, pushes and opens a PR with `gh`, if `gh` is
  installed and authenticated. Otherwise it prints the commands.
- Never overwrites an existing workflow file without `--force`.

### A3. `execlock guard`: drift outside pull requests

This answers Adam Lewis. `watch` already watches one root in the foreground.
`guard` makes that permanent and machine-wide:

- `guard add [path]`, `guard remove`, `guard list`: a registry of watched repos,
  stored in the user config dir.
- `guard install` / `guard uninstall`: a per-user background service that runs
  `execlock guard run` (one process watching every registered root).
  - macOS: a LaunchAgent plist.
  - Linux: a systemd user unit.
  - Windows: a Task Scheduler entry at logon.
  - No root required.
- `guard run` uses the existing watch engine per root: desktop notification,
  optional revert (`--revert`, off by default), event log.
- `guard status`: shows whether the service is running and the last event per repo.
- `scan --home` already finds repos; `guard add --discover` registers every repo
  under home that has an `agent.lock`.

### A4. MCP tool pinning (rug-pull detection)

An MCP server can change its tools (names, descriptions, input schemas) without its
config line changing. Changed descriptions are a known prompt-injection channel.

- `execlock lock --mcp-tools` starts each **approved** stdio MCP server in
  `agent.lock`:
  - the environment is the variables the config names, plus a fixed base set:
    PATH, HOME/USERPROFILE, TMPDIR/TMP/TEMP and locale variables, and on Windows
    SystemRoot, APPDATA and LOCALAPPDATA;
  - it performs the MCP handshake and `tools/list`;
  - it stores one hash per tool (name, description, inputSchema, annotations) in a
    new optional `[[mcp_tools]]` table, keyed by trigger.
- `verify --mcp-tools` does the same and reports `tools-changed`, `tool-added` and
  `tool-removed` as drift.
- Remote (HTTP) MCP servers: Streamable HTTP `tools/list` with no auth and only an
  `https://` URL. A server that needs auth is reported as `skipped`, never as a pass.
- Each server has a timeout (default 10 s) and is killed after.
- `doctor` and the docs explain that this runs the servers.
- Tool drift is checked locally and by `guard` in 0.3.0, not in CI: servers often
  need the user's secrets. Readers that do not know `[[mcp_tools]]` (0.2.0) ignore
  it. Opt-in CI support can follow once there is demand.
- Speak the handshake through the same code as `src/mcp.rs` where it overlaps:
  modern `server/discover`, falling back to legacy `initialize`.

### A5. New checks

All are measured on the real-world sample before their severity is fixed.

| Rule | What | Initial severity |
|---|---|---|
| `broad-permission` | `permissions.defaultMode: bypassPermissions`, `Bash(*)`, `--dangerously-skip-permissions`, Codex `approval_policy = "never"` with `sandbox_mode = "danger-full-access"` | medium |
| `mcp-remote-insecure` | a remote MCP URL with `http://` to a non-loopback host | medium |
| `mcp-literal-secret` | a literal secret value in MCP `env` or `headers` (the value stays masked; the finding says that a value is present) | medium |
| `mcp-project-autostart` | `enableAllProjectMcpServers: true`, or a server listed in `enabledMcpjsonServers` in a committed settings file | low |
| `injection-phrase` | prompt-injection phrasing in rules and instruction files ("ignore previous instructions", hidden HTML comments addressed to the agent). Heuristic. | low |
| `symlinked-config` | a surface file that is a symlink (reported, never followed outside the root) | medium |

### A6. Diff and baseline

- `scan --since <git-ref>`: report only findings in surface files changed since that
  ref (uses `git diff --name-only`, no new dependency).
- `scan --baseline execlock-baseline.json`: suppress findings recorded in the
  baseline. Write one with `scan --write-baseline`. Entries are keyed by path, rule
  and a hash of the matched text, so a moved line does not reappear.

### A7. Evidence for Phase A

- Eval cases for every new rule (positive and benign) and for each MCP tool-pinning
  outcome, using a tiny stub MCP server built in the test suite.
- Re-run the 1,100-file sample and publish the per-rule counts.
- A recorded terminal demo (VHS tape checked into `docs/demo/`, GIF in the README):
  scan, then lock, then an injected hook, then verify failing, then review rejecting
  the hook.
- `docs/compare.md`: execlock against gitleaks and osv-scanner. A table of what each covers, then measured results on the same corpus.
  Results are written only from real runs, with versions and dates.

---

## Phase B: score and fix (0.4.0)

### B1. `execlock score` (and in `doctor`)

A 0 to 100 score for a repo (or `--home` for the machine), shown as a list of
deductions, never as a bare number:

```
$ execlock score
Agent attack surface: 74/100

 -10  no agent.lock (run: execlock lock)
  -8  2 MCP servers fetch unpinned packages (fixable: execlock fix)
  -5  broad permissions: bypassPermissions in .claude/settings.json
  -3  CI does not verify agent.lock (run: execlock ci init)
   0  no high-severity findings
```

- The weights are data (`src/score.toml`), documented, and versioned with the
  release, so a score is reproducible. Each deduction names its fix command or its
  manual step.
- JSON output for dashboards, and a shields.io-compatible endpoint file
  (`--badge out.json`), so a repo can show its score.
- The score measures the agent surface only, until Phase C adds secrets and
  dependency deductions. It says so in its output.

### B2. `execlock fix`: tiered, verified, reversible

Every fix is tiered by risk and verified after it is applied:

- **auto-safe** (applied by `fix --all`):
  - pin an npm or Python package to an exact version;
  - pin a container image to a digest;
  - add a missing `agent.lock` (runs lock).
- **approval-required** (one at a time, with a prompt; never in `--all`):
  - remove a hook or task with a high finding;
  - turn off `enableAllProjectMcpServers`;
  - narrow broad permissions.
- **manual-only:** shown as steps, never applied (for example, rotate a secret that
  was committed).

Every fix follows one loop:

```
snapshot file -> apply minimal text edit -> re-parse + re-scan the file
  -> finding gone and file still parses ? keep : restore snapshot
```

- Edits are minimal and textual: only the value changes. Comments, key order and
  formatting are kept. This is the hard part and gets the most tests: JSONC with
  comments, TOML, trailing commas and CRLF line endings.
- Resolving "which exact version" uses this order:
  1. the version already installed or locked in the project (`package-lock.json`,
     `uv.lock` and similar), offline;
  2. otherwise the registry's current release (npm registry or PyPI JSON API), only
     with `--online`;
  3. for images, the registry digest of the current tag (OCI distribution API,
     anonymous), only with `--online`.
- `--dry-run` prints a unified diff and changes nothing.
- Every attempt (snapshot, apply, verify, rollback) is appended to the event log.
- After fixes, `agent.lock` drifts by design. `fix` says so, and offers `review`.

### B3. Evidence for Phase B

- Golden-file tests for every fix kind across formats.
- A "fix the real world" run: apply `fix --all --dry-run --online` to the 94 sample
  files with unpinned packages. Report how many get a valid pin and how many are
  refused, and why.

---

## Phase C: a broader scanner (0.5.0)

### C1. `execlock secrets`

- Regex rules with entropy and allowlist checks, as data (`src/secrets.toml`),
  starting with well-documented provider formats (GitHub, GitLab, AWS, GCP, Azure,
  Slack, Stripe, OpenAI, Anthropic, npm, PyPI, private keys, JWTs, generic
  high-entropy assignments).
- Scans the working tree by default. `--history` scans git history through
  `git log -p` (no libgit2 dependency).
- Values are always redacted in output. `--baseline` and inline
  `execlock:allow-secret` comments suppress known items.
- SARIF and JSON output, plus a pre-commit hook mode (`--staged`).
- Evidence: a labelled corpus (synthetic secrets in realistic files, plus benign
  look-alikes), with recall and precision measured against gitleaks on the same
  corpus.

### C2. `execlock deps`

- Reads lockfiles: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`,
  `Cargo.lock`, `uv.lock`, `poetry.lock`, `requirements*.txt` (pinned lines only),
  `go.sum`, `Gemfile.lock`, `composer.lock`.
- Queries OSV (`api.osv.dev/v1/querybatch`). OSV includes the OpenSSF malicious-packages
  data (`MAL-` ids), so malicious packages are reported as high regardless of CVSS.
- `--offline` uses a local OSV export downloaded by `deps update-db` (per ecosystem,
  zip from the OSV GCS bucket). The cache lives in the user cache dir.
- Packages fetched by agent surfaces (from `unpinned-package` and MCP configs) are
  included, so an MCP server pinned to a vulnerable version is reported.
- Output: terminal, JSON, SARIF. `--fail-on`, as in `scan`.
- Evidence: a comparison with osv-scanner on the same lockfiles (same OSV data, so
  the counts should match; any difference is a bug or a documented parser gap).

### C3. `execlock sbom`

- CycloneDX 1.6 JSON. Components come from the lockfiles C2 reads.
- **Agent BOM:** the auto-exec surface as CycloneDX services and components, which
  general dependency scanners do not produce as one document:
  - MCP servers: command, package, version, remote URL, tool hashes if pinned;
  - hooks, tasks and git hooks, with their sha256 from `agent.lock`.
- Validated against the official CycloneDX 1.6 JSON schema in tests.

### C4. One command for everything

- `execlock audit`: runs scan, verify (if locked), secrets, deps and score, and
  prints one report. `--sarif` merges them, with one SARIF run per tool section.
- The GitHub Action gains `mode: audit`.

### C5. Evidence for Phase C

- Labelled corpora in `evals/` for secrets and deps, with results generated by
  tests, as `evals/RESULTS.md` is today.
- `docs/compare.md` extended with measured numbers against gitleaks and osv-scanner,
  versions pinned, rerunnable with a script.

---

## Cross-cutting: production finish (spread across phases)

- **Docs:** README restructured around a 60-second quick start, the demo GIF and an
  "evidence" section with links to measured results. Per-command docs in `docs/`.
  A docs website is left to the builder (mdBook on GitHub Pages is the default
  choice), shipped by 0.4.0 at the latest.
- **Distribution:** crates.io publish (`cargo install execlock`), the Homebrew tap
  bumped by the release workflow (a PR to the tap repo), and a Scoop manifest for
  Windows if it is cheap.
- **Stability:** `--json` outputs get a documented, versioned schema
  (`schemas/*.json`). Exit codes are documented in one table.
- **Quality bar per PR:** tests, clippy, fmt, MSRV, cargo-deny, gitleaks, and the eval
  suite, as today.

## Decided by the owner

- All three phases: A, B and C.
- A single Rust binary that covers agent surfaces and the supply chain.
- Compare publicly only against gitleaks and osv-scanner.

## Left to the builder

- Crate choices: an HTTP client with rustls (for example `ureq`), a YAML parser for
  pnpm lockfiles, and CycloneDX via plain serde types rather than a heavy crate. All
  must pass cargo-deny and MSRV.
- Internal module layout. Expected: `review.rs`, `guard/`, `mcp_pin.rs`, `score.rs`,
  `fix/`, `secrets/`, `deps/`, `sbom.rs`.
- Exact prompt wording, output formatting, and the docs-site tool.
- Severity of each new rule, from the measured false-positive rate (see Anti-goals).
- Whether `guard` reuses one notify watcher across roots or runs one per root.
