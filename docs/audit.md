# execlock audit

`execlock audit` runs every check and prints one report:

1. **Auto-run files:** what `execlock scan` finds.
2. **agent.lock:** drift from the lockfile, if there is one (file contents only;
   MCP tool definitions need `execlock verify --mcp-tools`).
3. **Secrets:** `execlock secrets` on the working tree.
4. **Dependencies:** `execlock deps` (online, or `--offline` with a downloaded
   database).
5. **Score:** `execlock score`, including dependency advisories.

```bash
execlock audit
execlock audit --offline              # no network; needs `execlock deps update-db`
execlock audit --json
execlock audit --sarif audit.sarif    # one SARIF run per part
execlock audit --fail-on high         # default: medium
```

Exit codes: 2 if a part could not run (it is shown as not checked; an incomplete
audit is never a pass), otherwise 1 on drift or anything at or above
`--fail-on`, otherwise 0.

The SARIF file has three runs, `execlock/scan/`, `execlock/secrets/` and
`execlock/deps/` (as `automationDetails.id`), so GitHub code scanning keeps them
as separate categories.

## In CI

```yaml
- uses: gkganesh12/execlock@v0.5.0
  with:
    mode: audit          # default: verify
    fail-on: high
    version: v0.5.0
```
