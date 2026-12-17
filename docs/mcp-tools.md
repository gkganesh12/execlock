# Pinning MCP tools: `--mcp-tools`

`agent.lock` pins how an MCP server is started. It cannot see what the server then
tells your agent. A server can change a tool's description or input schema without
any change to your config, and the description is text the model reads and acts
on ("tool poisoning"). An update can also add tools.

`--mcp-tools` closes that gap for servers you have approved:

```bash
execlock lock --mcp-tools      # start each MCP server, pin every tool
execlock verify --mcp-tools    # start them again, compare
```

```console
$ execlock verify --frozen --mcp-tools
DRIFT changed  .mcp.json  mcp:github tool:create_issue  tools-changed: description, schema or annotations differ
```

## What is pinned

For each tool, a SHA-256 of its `name`, `title`, `description`, `inputSchema`,
`outputSchema` and `annotations` (canonical JSON, so key order does not matter).
They are stored in an optional `[[mcp_tools]]` table in `agent.lock`. execlock 0.2.0
and earlier ignore that table, so mixed versions in a team keep working.

A plain `execlock lock` keeps the pins of servers whose config did not change and
drops the others, with a note.

## Starting servers

This runs code, so it is opt-in and says so in `--help`:

- **stdio servers** are started with the command and arguments from the config,
  in the repository folder. The environment is cleared, then given only the
  variables the config's `env` names (with `${VAR}` references filled in from
  your environment) plus a fixed base set: `PATH`, `HOME`/`USERPROFILE`,
  `TMPDIR`/`TMP`/`TEMP`, `LANG`, `LC_ALL`, and on Windows `SystemRoot`, `APPDATA`,
  `LOCALAPPDATA` and a few more. Other secrets in your shell are not passed.
- **remote servers** (`url`) are contacted only over `https://`, or plain HTTP to
  `localhost`. Headers from the config are sent, with `${VAR}` filled in.
- execlock speaks the 2026-07-28 protocol (`server/discover`) and falls back to the
  `initialize` handshake for older servers, then reads every page of `tools/list`.
- Each server gets `--mcp-timeout` seconds (default 10). `npx`/`uvx` servers that
  download on first start may need more.
- A server that cannot start, times out, needs sign-in (HTTP 401/403), or lists no
  tools is printed as `SKIPPED` with the reason, and `verify` says so on its result
  line (`OK: matches agent.lock (12 entries; 1 MCP server not checked)`). Skips do
  not fail `verify`. `lock --mcp-tools` keeps the old pin of a skipped server whose
  config is unchanged.
- On timeout the server's whole process group is stopped, including what it
  started (`node` under `npx`, Python under `uvx`).

`verify --mcp-tools` only starts servers that are pinned and whose config entry is
unchanged from `agent.lock`. A server whose config changed is reported as drift and
not started. A server name defined twice in one file (for example under both
`mcpServers` and `servers`) is never started, because approval of one definition
cannot vouch for the other.

Server `env` values that choose where code comes from (`npm_config_registry`,
`UV_INDEX_URL`, `PIP_INDEX_URL`, `GIT_SSH_COMMAND`, `NODE_PATH`, ...) and every
`${VAR}` reference are part of the pinned entry, so changing them is drift. Literal
secret values are still left out of `agent.lock`, so rotating a token is not.

## Network and CI

`--mcp-tools` is one of the few things in execlock that may use the network: package
runners download, remote servers are contacted. Everything else works offline.

Tool pins are meant for your machine and for `guard`. CI runners usually lack the
secrets servers need to start, so the workflow from `execlock ci init` does not use
`--mcp-tools`.
