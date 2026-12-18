# `execlock fix` on real repositories

Run on 2026-12-18 with execlock 0.4.0, over the same public sample as
[README.md](README.md) (the layouts `run.py` rebuilds from `sample.tsv`).

Every repository with an `unpinned-package` finding was copied to a temporary
folder and fixed there with `execlock fix --all --online`, which looks up the
current version (npm, PyPI) or digest (Docker Hub, GHCR) and edits one token.
After each edit the engine re-parses and re-scans the file and keeps the edit only
if the finding is gone and nothing new appeared; otherwise it restores the file.
So a FIXED result below is a verified edit, not a guess.

| | |
|---|---|
| Repositories with an unpinned package | 94 |
| Unpinned packages before | 160 |
| Pinned and verified | 146 |
| Refused | 10 |
| Not attempted (git source: needs a commit, shown as a manual step) | 4 |
| Unpinned packages after | 14 |
| Edits rolled back | 0 |

Why the 10 were refused:

| Count | Reason |
|---|---|
| 4 | The package does not exist on npm (for example `@anthropic/confluence-mcp-server`, `@context7/mcp-server`). A config that runs an unregistered name runs whatever someone publishes under it later, so execlock names this instead of pinning. |
| 4 | The same spec appears more than once in the file, so one edit could not be targeted; pin by hand. |
| 2 | Docker Hub refused the image (a local tag, `pinner-mcp:local`, and an image that is not on Docker Hub). |

Every pin is listed in [results/fix.tsv](results/fix.tsv); the counts are in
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
