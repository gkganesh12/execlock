# execlock — design (approved 2026-12-13)

## Intent

Supply-chain worms (Mini Shai-Hulud, ChainDrop, 2026) and prompt-injected agents
persist by editing files that AI coding agents and IDEs execute automatically:
Claude Code hooks, VS Code `folderOpen` tasks, MCP server configs, rules files,
git hooks. Sandboxes (srt, nono) only protect processes they wrap; scanners
(lockward, tirith, agentshield) only check on demand. execlock pins the
*executable* content of those files in a lockfile and detects, fails CI on, and
optionally reverts unapproved changes. It is the open-source wedge of a later
fleet product. Background and evidence: `reports/Rust AI security project ideas.md`.

## Goals (this scaffold)

- One Rust binary, Linux + macOS, Apache-2.0.
- `scan [PATH] [--home]` — list every auto-exec entry; flag hidden/bidi Unicode in
  instruction files.
- `lock [PATH]` — write `agent.lock` (TOML) with normalized exec entries + hashes,
  and snapshot approved file contents into a content-addressed store.
- `verify [PATH] --frozen [--sarif FILE]` — non-zero exit on drift; SARIF 2.1.0 output.
- `watch [PATH] [--revert]` — filesystem watcher; on drift alert, optionally restore
  approved content from the store and quarantine the bad version (never delete).
- Surface registry as data (embedded TOML), so new agents need no code change.
- Tests with a harmless fixture reproducing the Mini Shai-Hulud write pattern.
- README, GitHub Actions CI, roadmap.

## Non-goals (later)

Process attribution (fanotify / Endpoint Security — permissions unverified),
lockfile signing (SSH / Sigstore), Windows, eBPF, fleet console, LLM diff explainer,
build-script sandboxing.

## Anti-goals

- Never store secret values (env var *names* only).
- Never delete user files; reverted content is quarantined.
- Benign edits (theme, font) must not alert — only executable fields are pinned.

## Approaches considered

1. **Semantic normalization of executable fields (chosen).** Parse each surface and
   hash only fields that execute. Low noise; the differentiator vs generic FIM.
2. Whole-file hashing everywhere. Simple, but every settings tweak alerts → users
   disable it. Used only for instruction files and git hooks, where the whole file
   is the payload.
3. Hooking agent APIs (pre-tool-use hooks). Breaks when agents rename tools
   (dcg #547, gryph #95) and misses writes from non-agent processes. Rejected.

## Design

- Crate layout: single package, `lib` + `bin` (`src/main.rs` thin CLI via clap).
  Modules: `registry` (surface defs), `surfaces` (parsers: claude settings, vscode
  tasks, mcp json/toml, instructions, git hooks), `model` (ExecEntry), `scan`,
  `lockfile`, `store` (CAS under `.execlock/store`), `verify` (diff + SARIF),
  `watch` (notify crate), `unicode` (hidden char detection).
- `ExecEntry { surface, path, kind, trigger, command, args, env_names, sha256 }`;
  `sha256` over a canonical serialization of the entry.
- Lockfile `agent.lock`, version 1, sorted deterministically.
- JSONC parsed by stripping comments/trailing commas before serde_json.
- Exit codes: 0 clean, 1 drift/findings, 2 usage/IO error.

## Builder's calls

Exact crate versions, output formatting, store location details, debounce interval
for the watcher.
