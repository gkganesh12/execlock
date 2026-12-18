# execlock secrets

`execlock secrets` finds tokens, keys and passwords committed to a repository.
It runs offline and never prints a secret: output, JSON, SARIF and baselines
carry the file, line, rule, a 4-character preview and a fingerprint.

```bash
execlock secrets                     # working tree: tracked and untracked-but-not-ignored files
execlock secrets --staged            # only lines added by the staged changes (pre-commit)
execlock secrets --history           # every commit reachable from HEAD; each secret once, with the commit that added it
execlock secrets --history --since v1.2.0
execlock secrets --json | --sarif FILE
execlock secrets --write-baseline secrets-baseline.json   # accept what is there now
execlock secrets --baseline secrets-baseline.json         # report only new ones
execlock secrets --fail-on high      # default: medium
```

Exit codes: 0 nothing at or above `--fail-on`, 1 found, 2 error.

## Rules

17 rules in [`src/secrets.toml`](../src/secrets.toml): GitHub classic and
fine-grained tokens, GitLab tokens, AWS access key IDs and secret keys, GCP
service-account files, Azure storage keys, Slack tokens and webhooks, Stripe live
keys, Anthropic and OpenAI API keys, npm and PyPI tokens, PEM private keys and
JWTs (low), and a generic rule for quoted values after names such as `password`,
`secret`, `token` or `api_key` (medium, with an entropy floor).

Skipped as placeholders: values containing words such as `example`, `your`,
`xxx`, `changeme`, `placeholder`, `dummy` or `fake`; `${VAR}` and `$VAR`
references; template and environment references (`{{ x }}`, `%(x)s`,
`<%= x %>`, `#{x}`, `process.env.X`, `os.environ[...]`); ALL_CAPS names; file paths; Stripe test keys; and values with fewer
than six distinct characters. To accept a real-looking value that is
not a secret, put `execlock:allow-secret` on its line or the line above.

## What is read

- Working tree: `git ls-files --cached --others --exclude-standard` in a git
  repository, otherwise every file. Skipped: binaries (a NUL byte in the first
  8 KiB), files over 2 MiB, `.git`, `target`, `node_modules`.
- `--staged` and `--history`: added lines from `git diff --cached` and
  `git log -p`, streamed. git runs read-only with `core.fsmonitor`, external
  diff drivers, textconv and signature checks (`gpg.program`) turned off, and
  with fixed diff prefixes, so a repository's own config cannot make it run a
  program or change the reported paths.

## Pre-commit

```yaml
- repo: https://github.com/gkganesh12/execlock
  rev: v0.5.0
  hooks:
    - id: execlock-secrets
```

## Measured

On a labelled corpus every planted secret of the 17 rule types was found with
no false positives; on 1,100 real config files no medium or high false positive
was found. gitleaks finds secrets of many more services. Details and the
comparison: [evals/secrets/RESULTS.md](../evals/secrets/RESULTS.md).

Deleting a committed secret does not remove it from history: rotate it.
