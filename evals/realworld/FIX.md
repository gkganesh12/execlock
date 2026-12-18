# `execlock fix` on real repositories

Run on 2026-12-18 with execlock 0.4.0, over the same public sample as
[README.md](README.md) (the layouts `run.py` rebuilds from `sample.tsv`).

Every repository with an `unpinned-package` finding was copied to a temporary
folder and fixed there with `execlock fix --all --online`. For each package it
looks up the newest release that still matches what the config asked for (an
npm range such as `^14.0.0` or `~0.25.0`, a dist-tag such as `beta`, a PEP 440
specifier such as `>=0.4,<0.5`, or the latest release when nothing is given), or
the digest of the image tag, and edits one token. After each edit the engine
re-parses and re-scans the file and keeps the edit only if the finding is gone
and nothing new appeared; otherwise it restores the file. So a FIXED result below
is a verified edit, not a guess.

| | |
|---|---|
| Repositories with an unpinned package | 94 |
| Unpinned packages before | 160 |
| Pinned and verified | 146 |
| Refused | 9 |
| Not attempted: shown as manual steps (4 git sources, 1 invalid npm name, `@angular-cli`) | 5 |
| Unpinned packages after | 14 |
| Edits rolled back | 0 |

Examples of range-respecting pins: `nx-mcp@~0.25.0` → `nx-mcp@0.25.4`,
`@o3r/mcp@^14.0.0` → `@o3r/mcp@14.5.7`, `xcodebuildmcp@beta` →
`xcodebuildmcp@2.5.0-beta.1`.

Why the 9 were refused:

| Count | Reason |
|---|---|
| 3 | The package does not exist on npm (`@anthropic/confluence-mcp-server`, `@anthropic/linear-mcp-server`, `@context7/mcp-server`). A config that runs an unregistered name runs whatever someone publishes under it later, so execlock names this instead of pinning. |
| 4 | The same spec appears more than once in the file, so one edit could not be targeted; pin by hand. |
| 2 | Docker Hub refused the image (a local tag, `pinner-mcp:local`, and an image that is not on Docker Hub). |

Every pin is listed in [results/fix.tsv](results/fix.tsv) with the spec before
and the pin after; the counts are in
[results/fix_summary.json](results/fix_summary.json). Versions are what the
registries returned on the day of the run, so a rerun will pin newer versions.

## Rerun it

```bash
python3 -I evals/realworld/run.py evals/realworld/sample.tsv CACHE target/release/execlock OUT
python3 -I evals/realworld/fix_run.py CACHE/trees target/release/execlock OUT
```

`CACHE` must be outside the repository (the sampled files belong to their
authors). The first command downloads them with `gh`; the second needs network
access to the registries. Nothing in the sample is executed.
