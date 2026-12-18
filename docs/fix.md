# execlock fix

`execlock fix` changes the files execlock reports on, one small edit at a time,
and checks each edit before keeping it.

```bash
execlock fix                     # list what can be fixed; changes nothing
execlock fix --all --dry-run     # show the diff of every safe fix
execlock fix --all               # apply the safe fixes
execlock fix --id <ID>           # apply one fix (asks first if it needs approval)
execlock fix --all --online      # look up versions and digests in the registries
```

## Tiers

| Tier | Applied by | Fixes |
|---|---|---|
| Safe | `fix --all` | Pin a package an agent fetches at run time (`npx`, `uvx`, `pipx run`, `bunx`, `docker run` and friends) to an exact version or image digest. Create `agent.lock` if there is none. |
| Needs approval | `fix --id ID` (prompts, or `--yes`) | Turn off project MCP autostart (`enableAllProjectMcpServers`, `enabledMcpjsonServers`). Set Claude Code `permissions.defaultMode` to `"default"` and remove `Bash` / `Bash(*)` / `Bash(*:*)` from `allow`. Set Codex `approval_policy = "on-request"`. Remove a Claude Code hook or a VS Code task that has a high finding. |
| Manual | never applied | Literal secrets in MCP config (execlock prints the steps: move the value to an environment variable, reference it as `${NAME}`, rotate it). Packages from git (pin to a commit). High findings in other files. |

Approval fixes change behaviour you may rely on, which is why they are one at a
time. Secrets are manual because the value has to go somewhere execlock should
not choose, and because a leaked secret needs rotating, which no edit does.

## Where versions come from

Without `--online`, a pin comes from the project's own lockfile:
`package-lock.json` (npm) or `uv.lock` (PyPI). If the package is not there, the
fix is refused and says to use `--online`.

With `--online`, execlock asks the registry for the current version (npm
`/<name>/latest`, PyPI `/pypi/<name>/json`) or the image digest (Docker Hub,
GHCR manifest `HEAD`). Requests are HTTPS only, follow no redirects and time out
after `--timeout` seconds (default 10). A registry that is unreachable, answers
with an error, or returns something that does not look like a version means the
fix is refused, never guessed. A name the registry does not know is reported as
such: anyone could publish it later.

Mirrors: `EXECLOCK_REGISTRY_NPM`, `EXECLOCK_REGISTRY_PYPI`,
`EXECLOCK_REGISTRY_DOCKER_AUTH`, `EXECLOCK_REGISTRY_DOCKER`,
`EXECLOCK_REGISTRY_GHCR` (HTTPS, or HTTP to this machine).

## How an edit is checked

1. The file must not be a symlink, be under a symlinked folder, or be protected
   (`execlock protect`).
2. The edit touches one value: comments, key order, indentation and line endings
   (including CRLF and JSONC trailing commas) are left as they were. A package
   spec that appears more than once in the file is refused.
3. The file is written atomically, then parsed and scanned again. The edit is
   kept only if the file parses, the finding it targets is gone, and no new
   medium or high finding appeared. Otherwise the original bytes are restored
   and the result is `ROLLED BACK`.
4. `fix.apply`, `fix.rollback` and `fix.refused` events go to the hash-chained
   `.execlock/events.jsonl`, without values.

After a fix, `agent.lock` no longer matches the edited file: review it with
`execlock review` and commit both.

Exit codes: 0 when everything selected was applied (or would be, with
`--dry-run`); 1 when anything was refused or rolled back; 2 for a usage problem,
such as an approval fix without a terminal or `--yes`.

Measured on 94 public repositories: [evals/realworld/FIX.md](../evals/realworld/FIX.md).
