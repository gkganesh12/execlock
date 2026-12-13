# Evals

Three questions, each with its own evidence:

| Question | Suite | Result |
|---|---|---|
| Does it flag known attack techniques, and only with the right rule? | [Detection](#detection) | [RESULTS.md](RESULTS.md) |
| Does `verify` catch real changes and ignore harmless ones? | [Drift](#drift) | [RESULTS.md](RESULTS.md) |
| How noisy is it on configs people actually commit? | [Real-world sample](realworld/README.md) | 2 false positives in 1,100 files |
| Is it fast enough for CI and pre-commit? | [Performance](#performance) | 0.05 to 0.3 s on large repositories |

## Detection

[`detect/`](detect) holds one folder per case: `case.toml` (description, label,
expected rules) and a `repo/` tree. `scan --json` must report **exactly** the
medium and high rules in `expect`: a missing rule fails, and so does an extra one.

- **malicious**: one attack technique per case, written as a minimal config: pipe-to-shell hooks, base64
  payloads, SSH and cloud credential theft, `.env` upload, reverse shells,
  `NODE_OPTIONS` preloads, `folderOpen` droppers, encoded PowerShell, git
  `core.fsmonitor`, hidden Unicode in instructions, case-variant paths.
- **benign**: configs in the shape the tools' own documentation shows, plus
  near-misses: permission lists that *mention* `curl`, `rm -rf ./dist`,
  `powershell -ExecutionPolicy Bypass -File`, prose in `CLAUDE.md` that warns
  against `curl | sh`.
- **known-false-positive**: real configs where execlock is wrong today. `expect`
  records the current wrong answer, so a fix shows up as a failing case to relabel.

## Drift

[`drift/`](drift) cases approve a `before/` tree with `lock`, lay `after/` on top,
and run `verify --frozen`. The reported changes must match `expect` exactly, and
the exit code must agree. Half the point is what must **not** be reported:
reformatted JSON, reordered keys, JSONC comments, a rotated MCP token, a cosmetic
VS Code setting, an unrelated file.

## Running

```sh
cargo test --test evals                                      # pass/fail, also in CI
EXECLOCK_EVAL_REPORT=evals/RESULTS.md cargo test --test evals  # regenerate RESULTS.md
```

A path component named `_git` in a case is copied as `.git`, since git cannot
track a folder by that name.

## Performance

`execlock scan` on shallow clones of large repositories, measured with
[hyperfine](https://github.com/sharkdp/hyperfine) (`-N --warmup 2 --runs 10`), on
the machine and commits listed. Wall-clock time, warm filesystem cache.

| Repository (commit) | Tracked files | Surfaces found | Entries | `scan` time (mean ± sd) |
|---|---:|---:|---:|---:|
| `microsoft/vscode` (`b282b1ac`) | 22,612 | 93 | 68 | 225 ms ± 31 ms |
| `kubernetes/kubernetes` (`b63bb470`) | 32,119 | 3 | 2 | 279 ms ± 39 ms |
| `facebook/react` (`bd1b10d`) | 7,324 | 29 | 28 | 47 ms ± 1 ms |

Apple M5 (10 cores), macOS, release build of execlock 0.1.0, 2026-12-13. None of
the three produced a finding. `scan` reads only files whose path matches a surface,
so time grows with the number of files and folders walked, not with their size. The real-world
sample above scans a repository with a handful of config files in 11 ms (median).

## Limits, stated plainly

- **The labelled cases are written by the authors**, so a perfect score shows that
  execlock does what it was designed to do on these techniques; it is not an
  independent detection rate. New techniques need new cases: please
  [contribute one](../CONTRIBUTING.md).
- **Signatures are a review aid, not the defence.** The guarantee is the lockfile:
  any change to anything that runs is reported, matched or not. A payload no
  pattern recognises still shows up as drift.
- The real-world sample measures noise on a convenience sample; see
  [its limits](realworld/README.md#limits).
