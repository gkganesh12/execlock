# Using execlock in CI and pre-commit

The workflow is the same everywhere:

1. Run `execlock lock` once, review `agent.lock`, and commit it.
2. In CI, run `execlock verify --frozen`. It exits 1 when anything that runs
   automatically was added, removed or changed without an updated `agent.lock`.
3. When a change is intended, the author runs `execlock lock` again and commits the
   new `agent.lock`. Reviewers see exactly which hook, task or MCP server changed in
   the lockfile diff.

Exit codes: `0` clean, `1` drift (or findings at the `--fail-on` level), `2` usage
or setup error.

## The quick way: `execlock ci init`

```bash
execlock ci init            # writes .github/workflows/execlock.yml
execlock ci init --pr       # also commits it on a branch and opens a pull request (needs gh)
execlock ci init --gitlab   # prints a GitLab CI job; add --write to append it to .gitlab-ci.yml
```

If there is no `agent.lock` yet, `ci init` runs `execlock lock` first, so review
the lockfile before you commit it. The generated workflow pins every action to a
full commit SHA, runs `verify --frozen` and `scan --fail-on high`, and uploads the
SARIF to code scanning. It refuses to overwrite an existing workflow without
`--force`. `--pr` is the only part that uses the network, through `git push` and
the GitHub CLI; without `gh` it prints the commands to run by hand.

## GitHub Actions

```yaml
name: execlock
on: [push, pull_request]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only for the SARIF upload
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: gkganesh12/execlock@v0.4.0
        with:
          version: v0.4.0        # download this release (checksum-verified)
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: execlock.sarif
```

- Without `version`, the action builds execlock from source with cargo, which takes
  a minute or two and needs Rust on the runner.
- Pin actions to a full commit SHA for supply-chain safety; tags are shown here for
  readability.
- The SARIF upload puts each drift on the pull request's code scanning tab. Skip that
  step (and `security-events: write`) if you only want a failing check.

### Audit mode

`mode: audit` runs `execlock audit` instead of `verify`: auto-run files,
`agent.lock` drift, committed secrets and dependency advisories (online, from
api.osv.dev), with one SARIF file that has a separate code-scanning category per
part. `fail-on` sets the severity that fails the job (default `medium`). See
[audit.md](audit.md).

```yaml
      - uses: gkganesh12/execlock@v0.5.0
        with:
          version: v0.5.0
          mode: audit
          fail-on: high
```

### Requiring a signed lockfile

Signing stops a pull request from approving its own hook by rewriting
`agent.lock`. The list of allowed keys must come from somewhere the pull request
cannot change, such as the protected base branch:

```yaml
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Allowed signers from the base branch
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
        run: git show "origin/$BASE_REF:.github/allowed_signers" > "$RUNNER_TEMP/allowed_signers"
      - uses: gkganesh12/execlock@v0.4.0
        with:
          version: v0.4.0
          allowed-signers: ${{ runner.temp }}/allowed_signers
```

`.github/allowed_signers` uses the OpenSSH format, one line per key:

```text
alice@example.com namespaces="execlock" ssh-ed25519 AAAAC3Nza...
```

Maintainers sign with `execlock lock --sign ~/.ssh/id_ed25519` and commit both
`agent.lock` and `agent.lock.sig`.

## pre-commit

With [pre-commit](https://pre-commit.com), add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/gkganesh12/execlock
    rev: v0.4.0
    hooks:
      - id: execlock-verify   # fail on unapproved changes
      - id: execlock-scan     # fail on high-severity suspicious commands
```

pre-commit builds execlock with cargo the first time it runs (Rust 1.91 or newer).

Without pre-commit, a plain git hook works too:

```sh
printf '#!/bin/sh\nexec execlock verify --frozen\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## Any other CI (GitLab, Buildkite, Jenkins, ...)

The installer needs `sh`, `curl`, `tar` and `sha256sum` or `shasum`. It checks the
download against the release's `SHA256SUMS` before installing.

```sh
curl -fsSL https://raw.githubusercontent.com/gkganesh12/execlock/v0.4.0/install.sh \
  | EXECLOCK_VERSION=v0.4.0 EXECLOCK_INSTALL_DIR="$PWD/.bin" sh
./.bin/execlock verify --frozen --sarif execlock.sarif
```

For example, as a GitLab CI job:

```yaml
execlock:
  image: alpine:3
  script:
    - apk add --no-cache curl
    - curl -fsSL https://raw.githubusercontent.com/gkganesh12/execlock/v0.4.0/install.sh | EXECLOCK_VERSION=v0.4.0 EXECLOCK_INSTALL_DIR="$PWD/.bin" sh
    - ./.bin/execlock verify --frozen
```

## Checking a whole machine

`execlock scan --home` lists every auto-exec entry under your home directory,
including user-level configs such as `~/.claude.json`, `~/.cursor/mcp.json` and
VS Code's user `tasks.json`. To be warned about changes as they happen:

```sh
execlock lock --home      # approve the current state (stored in ~/.config/execlock)
execlock watch --home --notify
```
