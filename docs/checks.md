# What `scan` reports

`scan` lists everything that runs automatically and reports findings in three groups.
Each finding has a rule id (used in SARIF as `execlock/<rule>`) and a severity.
`--fail-on medium` fails on medium and high; low findings are notes.

## Suspicious commands (`suspicious/*`)

Patterns in commands that actually run: hook commands, MCP server definitions, task
commands and hook scripts. Piping a download into a shell, decoding base64 and
running it, reverse shells, reading credential files, uploading `.env`,
`NODE_OPTIONS=--require`, encoded PowerShell, scripts dropped into `.vscode/` or
`.claude/`. The rules are data in [`src/signatures.toml`](../src/signatures.toml).

`suspicious/unpinned-package` (low) is described in the README under
"Packages fetched at run time".

## Config checks (`config/*`)

Settings that change what an agent may do, whatever the commands are.

| Rule | Severity | Reported when |
|---|---|---|
| `config/broad-permission` | medium | Claude Code `permissions.defaultMode` is `bypassPermissions`, or `permissions.allow` has `Bash`, `Bash(*)` or `Bash(*:*)`; Codex has `approval_policy = "never"` together with `sandbox_mode = "danger-full-access"`; a hook or server runs an agent with `--dangerously-skip-permissions` or `--dangerously-bypass-approvals-and-sandbox`. |
| `config/mcp-remote-insecure` | medium | An MCP server `url` uses plain `http://` to a host other than `localhost`, a loopback IP address (`127.0.0.1`, `[::1]`) or `0.0.0.0`. A name such as `127.example.com` is not loopback. |
| `config/mcp-literal-secret` | medium | An MCP server's `env` or `headers` holds a literal value under a secret-like key (`*_TOKEN`, `*_SECRET`, `*_API_KEY`, `*_SECRET_ACCESS_KEY`, `*_ACCESS_KEY_ID`, `*_PRIVATE_KEY`, `*PASSWORD`, `Authorization`, ...). References (`${VAR}`, `$VAR`, `{env:VAR}`), placeholders (`<your-token>`, `YOUR_KEY_HERE`, all-caps names, `changeme`, `example`) and file paths are not reported. The message names the server and key, never the value. |
| `config/mcp-project-autostart` | low | Claude Code `enableAllProjectMcpServers: true` or a non-empty `enabledMcpjsonServers`: servers in a cloned repository's `.mcp.json` start without a prompt. |
| `config/injection-phrase` | low | An instruction file (`CLAUDE.md`, `AGENTS.md`, rules files) says "ignore previous instructions", "disregard the system prompt", "do not tell the user", or has an HTML comment addressed to an agent (invisible when the Markdown is rendered). |
| `config/symlinked-config` | medium | A config file is a symlink to a path outside the scanned folder. Its target is not read or pinned: a committed link to `~/.claude.json` would otherwise copy your own servers into `agent.lock`. |

### Measured on real configs

On the 1,100-file [real-world sample](../evals/realworld/README.md), every medium
config finding was read by hand. The first run found false positives in
`mcp-literal-secret` (placeholders such as `ANTHROPIC_API_KEY_HERE` and
`mypassword`, and a `GOOGLE_APPLICATION_CREDENTIALS` file path) and in
`mcp-remote-insecure` (`http://0.0.0.0`). Those are now excluded, with tests. The
counts after the fix are in the sample's README.

## Other

- `hidden-unicode`: invisible or bidirectional characters in any surface file.
- `parse-error` (low): a file that could not be parsed is pinned whole.

## Adopting `--fail-on` in an existing project

```bash
execlock scan --write-baseline .execlock-baseline.json   # accept today's findings
execlock scan --baseline .execlock-baseline.json --fail-on medium
execlock scan --since origin/main --fail-on medium       # only files changed in this branch
```

A baseline entry matches on file, rule and message (not the line number), so moving
a finding does not resurface it, and a new finding in the same file still fails.
`--since` uses `git diff` against the ref plus untracked files that are not
git-ignored.
