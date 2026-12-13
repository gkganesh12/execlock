# execlock

**A lockfile for the files your AI coding agent runs automatically.**

`execlock` finds every hook, folder-open task, MCP server, rules file and git hook that
Claude Code, Codex, Cursor, Gemini CLI or VS Code will execute without asking. It pins
them in `agent.lock`, fails CI when they change, and can revert an unapproved change
the moment it lands. One Rust binary, no runtime, works offline.

```console
$ execlock scan
.claude/settings.json  [claude.settings]
    hooks.SessionStart                 node .vscode/setup.mjs
.mcp.json  [mcp.config]
    mcp:github                         npx -y @modelcontextprotocol/server-github
.vscode/tasks.json  [vscode.tasks]
    folderOpen:setup                   node .vscode/setup.mjs

3 auto-exec entries in 3 files.
```

## Why

In 2026, npm worms started persisting through coding-agent config. They wrote a
`SessionStart` hook into `.claude/settings.json` and a `runOn: folderOpen` task into
`.vscode/tasks.json` in every repository on the infected machine, so the payload ran
again the next time you opened any project
([Sonar](https://www.sonarsource.com/blog/mini-shai-hulud-targets-ai-coding-agents/),
[Unit 42](https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/)).
Prompt injection reaches the same files without any malicious package; the "IDEsaster"
research alone produced 24 CVEs this way
([The Hacker News](https://thehackernews.com/2025/12/researchers-uncover-30-flaws-in-ai.html)).

Agent sandboxes only protect the processes they wrap. A worm running from a plain
`npm install` in your terminal is outside them. Scanners only look when you run them.
`execlock` watches the files themselves, whoever writes them.

## Install

```bash
cargo install --path .
```

Prebuilt binaries and Homebrew are on the [roadmap](ROADMAP.md).

## Quick start

```bash
execlock scan               # what will run automatically in this repo?
execlock scan --home        # ...in every repo under your home directory?
execlock lock               # approve the current state -> agent.lock (commit it)
execlock verify --frozen    # CI / pre-commit: exit 1 on any unapproved change
execlock watch --revert     # live: restore approved files, quarantine the rest
```

`verify --sarif out.sarif` writes SARIF 2.1.0 for GitHub code scanning.

### GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: gkganesh12/execlock@main
  with:
    path: .
```

## What it covers

| Surface | What counts as executable |
|---|---|
| `.claude/settings.json`, `settings.local.json` | `hooks.*`, `statusLine`, `apiKeyHelper` and other helper commands, plugin marketplaces, `env` vars that load code (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_*`...) |
| `.claude/skills/`, `commands/`, `agents/`, `hooks/` | whole file |
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, Windsurf | each MCP server's command, args, url and env *names* |
| `.codex/config.toml` | `mcp_servers.*`, `notify` |
| `.vscode/tasks.json`, `*.code-workspace` | tasks with `runOn: folderOpen` |
| `.vscode/settings.json` | settings ending in `path` / `executable` / `command` / `interpreter`, plus `terminal.integrated.env.*` |
| VS Code-family extension manifests | `extensionPack`, `extensionDependencies` |
| `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/`, Copilot instructions | whole file, plus warnings for hidden or bidirectional Unicode |
| `.git/hooks/*`, `.git/config` | hook scripts; `core.hooksPath`, `core.fsmonitor`, filters, credential helpers, includes |

The list is data ([`src/surfaces.toml`](src/surfaces.toml)), so supporting a new agent is
usually a pull request to one file.

## Design choices

- **Only executable fields are pinned.** Changing your colour theme is not drift; a new
  hook always is.
- **Secrets never enter the lockfile.** MCP and terminal env vars are recorded by name
  only, and their values are masked before hashing, so rotating a token is not drift.
  Display strings are redacted. Values of code-loading variables such as `NODE_OPTIONS`
  are hashed, never printed.
- **Nothing is deleted.** `watch --revert` moves the changed copy to
  `.execlock/quarantine/` before restoring the approved one. Every alert and revert goes
  to a hash-chained log at `.execlock/events.jsonl`.
- **The watcher distrusts the lockfile on disk.** It loads `agent.lock` once at startup,
  so malware that edits the lockfile to approve itself is reported, not obeyed.
- **CI is the second line of defense.** A user-level daemon can be killed by same-user
  malware; `verify --frozen` in CI catches what a laptop missed.

## Limits

- `watch` cannot yet say *which process* wrote a file. That needs fanotify (Linux) or
  Endpoint Security (macOS); see the roadmap.
- Revert happens after the write, not before it. A payload that runs in that window
  still runs.
- `--home` on Linux uses one inotify watch per directory; very large home directories
  can hit `fs.inotify.max_user_watches`.
- Linux and macOS only for now.

## License

Apache-2.0
