# execlock score

`execlock score` gives a 0–100 number for how exposed a repository is to files
that AI tools run on their own. Every point lost is listed, with the command that
wins it back. There is no hidden weighting.

```bash
execlock score                    # this folder
execlock score --home             # user-level config under your home directory
execlock score --json             # value, deductions, notes, weights_version
execlock score --badge badge.json # also write a shields.io endpoint file
```

## Deductions (weights version 2)

| Deduction | Points | Fix |
|---|---|---|
| High finding | 15 each, at most 45 | `execlock scan`, then `execlock fix` |
| Medium `suspicious/*` finding | 8 each, at most 24 | `execlock scan` |
| Broad permission (`bypassPermissions`, `Bash(*)`, Codex `never` + full access) | 5 each, at most 10 | `execlock fix` |
| Literal secret in MCP config | 8 each, at most 16 | `execlock fix` (manual steps) |
| Remote MCP server over plain HTTP | 5 each, at most 10 | use `https://` |
| Other medium finding | 5 each, at most 10 | `execlock scan` |
| Package fetched without an exact version | 2 each, at most 10 | `execlock fix --all` |
| Secret committed in the working tree (medium or high) | 10 each, at most 30 | `execlock secrets`; rotate, then remove |
| High dependency advisory (`execlock audit` only) | 8 each, at most 24 | `execlock deps`; upgrade |
| Medium dependency advisory (`execlock audit` only) | 3 each, at most 12 | `execlock deps`; upgrade |
| Project MCP servers start without a prompt | 3 | `execlock fix` |
| No `agent.lock` | 10 | `execlock lock` |
| Files differ from `agent.lock` | 10 | `execlock review` |
| No CI job runs `execlock verify` | 3 | `execlock ci init` |

The last three apply to repositories only, not `--home`. CI counts as verifying
when a `.github/workflows/*.yml` / `*.yaml` file or `.gitlab-ci.yml` mentions both
`execlock` and `verify`. The score never goes below 0.

A folder where nothing runs automatically scores 100, with a note saying so.

The weights live in [src/score.toml](../src/score.toml). Any change to them bumps
`version`, which `--json` prints as `weights_version`, so two scores are only
compared when their versions match.

The score covers auto-run files only: secrets and dependency advisories are not
part of it.

## Badge

`--badge FILE` writes a [shields.io endpoint](https://shields.io/badges/endpoint-badge)
JSON file (`label` "agent surface", `message` "74/100"; green from 90, yellow
from 70, orange from 50, red below). Commit it, or publish it from CI, and point
a badge at its raw URL:

```markdown
![agent surface](https://img.shields.io/endpoint?url=<raw URL of badge.json>)
```

`execlock doctor` prints the score of the current folder.
