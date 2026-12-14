# execlock as an MCP server

`execlock mcp` serves execlock's read-only checks to AI coding agents over the
[Model Context Protocol](https://modelcontextprotocol.io) (stdio). With it, the agent
can check what a repository runs automatically before it trusts the repository, and
check a config file before it writes one.

It speaks MCP `2026-07-28` (no handshake, `server/discover`) and the earlier
handshake revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`), so
current and older clients both work. It has been tested against the official
Python SDK (2.3.0, in modern, auto and legacy modes) and TypeScript SDK (1.32.2)
clients.

## Tools

| Tool | What it answers |
|---|---|
| `scan` | What runs automatically here: hooks, MCP servers, folder-open tasks, git hooks, and suspicious-pattern findings. |
| `verify` | Does that match the approved `agent.lock`? Returns `ok`, `drift` (each added, removed or changed entry) or `no_lockfile`. |
| `check_config` | Given a path and the full content the agent is about to write: is it a file that runs commands automatically, what would run, any suspicious patterns or packages fetched without an exact version, and would it differ from `agent.lock`. Nothing is written. |

Every tool returns a readable text summary and the same data as
`structuredContent`. All three are marked `readOnlyHint`.

**There is no `lock` tool, on purpose.** Approving what runs is the person's
decision. An agent that could update `agent.lock` could approve its own changes,
including ones a prompt injection talked it into. When `verify` reports drift, the
agent is told to show the change to the user, who runs `execlock lock` themselves.

## Set it up

Install execlock first (see the [README](../README.md#install)), so `execlock` is on
your `PATH`.

**Claude Code** (all your projects):

```bash
claude mcp add --scope user execlock -- execlock mcp
```

**Cursor**, in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "execlock": { "command": "execlock", "args": ["mcp", "--root", "${workspaceFolder}"] }
  }
}
```

**VS Code** (Copilot agent mode), in `.vscode/mcp.json`:

```json
{
  "servers": {
    "execlock": { "type": "stdio", "command": "execlock", "args": ["mcp"] }
  }
}
```

**Codex**:

```bash
codex mcp add execlock -- execlock mcp
```

Other clients: run `execlock mcp` as a stdio server. Relative `path` arguments
resolve against `--root`, or against the server's working directory without it.

A project-level MCP config such as `.cursor/mcp.json` or `.mcp.json` is itself a file
that runs a command automatically, so `execlock scan` lists the new `mcp:execlock`
entry. Run `execlock lock` after adding it, as for any other approved change.

## Asking the agent to use it

Clients pass the server's instructions to the model, which tell it to call `verify`
before trusting a repository it did not create and `check_config` before writing an
agent, editor or git config file. To make that a rule rather than a suggestion, add
a line to your project instructions (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`):

```text
Before changing any agent, editor or git hook config, call execlock's check_config
with the full new content and show me what it reports.
```

## What it does not do

- **It is not the enforcement point.** A model may skip a tool call, and a
  compromised agent will. Enforcement stays outside the agent: `execlock verify
  --frozen` in CI and pre-commit, and `watch --revert` or `protect` on the machine
  (see [ci.md](ci.md)). The MCP server gives a well-behaved agent a way to check its
  own work and to warn you early.
- **It does not run anything it finds.** Commands in its results are copied from
  repository files. The results say so, and the agent should treat them as data.
- It reads the paths the agent asks about, like any local tool the agent can call.
  `verify` reads a lockfile only from inside the repository root.
