# Real-world sample

What execlock reports on real configuration files from public GitHub repositories.
This is the check that matters most for a tool people run in CI: how often it
raises an alarm on ordinary configs.

## Method

1. [`collect.py`](collect.py) ran 11 GitHub code searches, one per kind of surface
   (Claude Code settings with hooks, `.mcp.json`, Cursor and VS Code `mcp.json`,
   `folderOpen` tasks, Gemini CLI settings, Codex `config.toml`, Cursor and Copilot
   hook files, Zed tasks), and kept the first 100 results of each.
2. The result is [`sample.tsv`](sample.tsv): 1,100 files from 1,027 repositories,
   each pinned by its git blob SHA, so the same bytes can be fetched again.
3. [`run.py`](run.py) downloads every blob, rebuilds each repository's layout with
   only those files, runs `execlock scan --json`, and writes
   [`results/summary.json`](results/summary.json) and
   [`results/findings.tsv`](results/findings.tsv). The files are parsed, never run,
   and are not stored in this repository.
4. Every medium and high finding was read and classified by hand (below).

Collected 2026-12-13. Re-scanned 2026-12-14 with the build that added
`unpinned-package` (0.2.0), and on 2026-12-17 with 0.3.0, which added the
`config/*` checks; the numbers below are from the 0.3.0 run. The 0.2.0 findings
are unchanged in it. An earlier build printed some
notes twice (once per matching field); that was fixed before these numbers.

```sh
python3 evals/realworld/collect.py > evals/realworld/sample.tsv   # new sample (optional)
cargo build --release
python3 -I evals/realworld/run.py evals/realworld/sample.tsv /tmp/execlock-rw \
  target/release/execlock evals/realworld/results
```

## Results

| | |
|---|---:|
| Files sampled | 1,100 |
| Files execlock recognised as an auto-exec surface | 796 |
| Executable entries found | 1,570 |
| Medium or high findings, 0.2.0 rules | 2 (in 2 repositories), both false positives |
| Medium findings, new 0.3.0 `config/*` rules | 13 (in 10 repositories), all accurate |
| Low-severity notes | 173, plus 2 parse errors |
| Scan time per repository, median / max | 6 ms / 7 ms |

Scan time is the wall-clock time of one `execlock scan --json` process, including
start-up, timed one repository at a time. `results/summary.json` times them while
`run.py` runs scans in parallel, which inflates its maximum.

**The 304 files not recognised** were checked one by one. All but one are copies
that no tool loads: `settings.json.bak`, `.mcp.json.template`, `mcp.json.sample`,
`tasks.json.disabled`, `settings.json##os.Darwin` and so on. The exception,
`.github/hooks/secrets-scanner/hooks.json`, sits in a subfolder, and VS Code only
loads `.github/hooks/*.json` at the root
([docs](https://code.visualstudio.com/docs/agent-customization/hooks)).

**One bug found and fixed.** The first run skipped `.VSCode/mcp.json` and
`.VScode/mcp.json`. macOS and Windows filesystems ignore case, so VS Code loads
those as `.vscode/mcp.json`; a case variant could have passed a scan on a Linux CI
runner and still run on a developer's Mac. Surface matching is now
case-insensitive, with a regression test and an eval case
([`vscode-mcp-case-variant`](../detect/vscode-mcp-case-variant)).

### Medium and high findings

| Repository | File | Rule | Verdict |
|---|---|---|---|
| `navikt/sif-brukerdialog` | `.github/hooks/copilot-hooks.json` | `destructive-delete` (high) | **False positive.** The hook *blocks* commands matching `rm -rf /` by grepping for that text; the pattern cannot tell a guard from the command. Kept as eval case [`known-fp-guard-hook`](../detect/known-fp-guard-hook). |
| `awizemann/harness` | `.gemini/settings.json` | `script-in-config-dir` (medium) | **False positive.** A legitimate hook script kept directly in `.claude/`. This rule asks for review because worms drop payloads there; here the answer is "fine". Kept as [`known-fp-hook-script-in-claude-dir`](../detect/known-fp-hook-script-in-claude-dir). |

### New in 0.3.0: config findings

Every one was read by hand. All 13 describe a setting that is really there; none
is malicious, and whether each is a problem depends on how the repository is used.

| Rule | Findings | What they were |
|---|---:|---|
| `config/broad-permission` | 8 in 6 repositories | `bypassPermissions` as the default mode, `Bash(*)`-style allow rules, and Codex running with `approval_policy = "never"` and `danger-full-access` in a committed project config. |
| `config/mcp-literal-secret` | 4 in 3 repositories | A 32-character hex API key in a Cursor `mcp.json`; two tokens in a deliberately vulnerable demo repository; a local server token in a Codex config. Repositories are not named here, and the values are not in `findings.tsv`. |
| `config/mcp-remote-insecure` | 1 | A Gemini CLI MCP server at plain `http://` on a public IP address. |

The first 0.3.0 run had false positives that were fixed before these numbers:
placeholder values (`ANTHROPIC_API_KEY_HERE`, `mypassword`), a credentials *file
path* (`GOOGLE_APPLICATION_CREDENTIALS`), and `http://0.0.0.0`. Each is now a unit
test. `config/mcp-project-autostart` (low) appeared 4 times and
`config/injection-phrase` 0 times; this sample has few instruction files.

No sampled file contained a malicious payload, which is what you would expect of a
best-match search: this sample measures noise, not detection. Detection is
measured on the labelled cases in [`../detect`](../detect).

### Low-severity notes

- `unpinned-package` (160, in 94 files): a package runner or container image with
  no exact version, commit or digest, so a later start can run a different
  release. By runner: `npx` 125, `uvx` 16, `docker` 15, `bunx` 2, `pnpx` 1,
  `pnpm dlx` 1. Almost all are MCP servers (`mcp.json`, `.mcp.json`, Codex
  `config.toml`). Every distinct package name was read: all are real fetches from
  a registry or git, except one arguable case, `pinner-mcp:local`, an image the
  repository builds itself (the tag is still mutable). The 0.1.0 rule,
  `unpinned-npx`, found 91 of these in 63 files; all 63 are still reported. Common
  and worth knowing; never fails `--fail-on medium`.
- `inline-interpreter` (9): `python -c` / `node -e` one-liners.
- `mcp-project-autostart` (4): project MCP servers enabled without a prompt.
- `parse-error` (2): both files are git symlinks (`.github/hooks/hooks.json ->
  ../../src/...`). The API returns a symlink's target as its content and `run.py`
  wrote that text as a regular file, so this is an artefact of the method, not of
  execlock, which reads through symlinks in a real checkout.

## Limits

- Code search returns "best match" results, not a random sample, and caps each
  query at 100 here. Rates from this sample are indicative, not population figures.
- Only the matched file is fetched, not the whole repository, so scripts a hook
  calls are not scanned.
- Classification is one person's reading of each finding.
