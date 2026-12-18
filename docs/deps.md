# execlock deps

`execlock deps` checks the packages a project installs, and the packages its AI
agents run at an exact version (`npx pkg@1.2.3`, `uvx pkg==1.2.3` in MCP
configs and hooks), against known advisories from [OSV](https://osv.dev),
including OSV's reports of malicious packages (`MAL-` IDs).

```bash
execlock deps                     # online: asks api.osv.dev
execlock deps update-db           # download OSV's advisory exports (all six ecosystems)
execlock deps update-db --ecosystem npm --ecosystem PyPI
execlock deps --offline           # use the downloaded database; no network
execlock deps --json | --sarif FILE | --fail-on high
```

Online mode sends the name, ecosystem and version of every package it checks,
including private or internal ones, to api.osv.dev. Use `--offline` if that is
not acceptable.

Exit codes: 0 nothing at or above `--fail-on` (default medium), 1 found, 2 could
not check (OSV unreachable, no offline database). An unanswered query is never
reported as "no advisories".

## Lockfiles

`package-lock.json` / `npm-shrinkwrap.json` (v1-v3), `pnpm-lock.yaml` (v5-v9),
`yarn.lock` (v1 and Berry), `bun.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`,
`requirements*.txt` (`name==version` lines), `go.mod` (`require` lines with
`replace` applied; `go.sum` only where there is no `go.mod`, since it also keeps
versions the build no longer uses), `Gemfile.lock`, `composer.lock`. Workspace,
path, git and URL sources are left out. A lockfile that cannot be read, or that
is a format version execlock does not know, is listed as skipped with the
reason. Lockfiles are parsed, never executed.

## Severity

`MAL-` advisories (malicious packages) are high. Otherwise the CVSS v3 base
score (7.0 and up high, 4.0 and up medium, else low), else the advisory
database's own label, else medium. Each advisory shows the lowest fixed version
above yours, when OSV lists one.

## Offline database

`update-db` downloads `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`
for npm, PyPI, crates.io, Go, RubyGems and Packagist into the user cache folder
(`$XDG_CACHE_HOME`, `~/Library/Caches` or `%LOCALAPPDATA%`, then `execlock/osv`;
`--db DIR` elsewhere). Only plain `<id>.json` entries are extracted, and an
ecosystem is replaced only after its whole export was read. The npm export is
large (hundreds of MB).

## Measured

On a corpus of eleven lockfile formats, execlock and osv-scanner 2.8.0 reported
the same 319 advisory IDs for the same 22 packages:
[evals/deps/RESULTS.md](../evals/deps/RESULTS.md).
