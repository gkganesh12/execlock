# Contributing to execlock

Thanks for helping. The two most useful contributions are **new surfaces** (a file
some agent or editor runs automatically that execlock does not know yet) and
**false-positive reports** for the suspicious-pattern signatures.

## Setup

```bash
git clone https://github.com/gkganesh12/execlock && cd execlock
cargo test
```

Rust 1.91 or newer. Before opening a pull request, run what CI runs:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Some tests need root on Linux (fanotify attribution, `chattr +i`). They skip
themselves otherwise; CI runs them under `sudo`. To run them locally:

```bash
cargo test --lib --no-run   # prints the test binary path
sudo target/debug/deps/execlock-<hash> --exact attribution::tests::fanotify_attributes_a_write_to_the_writing_process
```

## Adding a surface

1. **Find the source.** Link the tool's official docs or source code that shows the
   file location and its format. A blog post or an example repository is not enough
   on its own; say so in the PR if that is all there is.
2. **Add a `[[surface]]`** to [`src/surfaces.toml`](src/surfaces.toml), with the link in a
   comment. Globs match at any depth; first match wins, so put a specific path (a
   hooks folder) before a broad one (a rules folder that contains it).
3. **Pick a parser.** Reuse one if the format matches (`mcp_json` covers every
   `mcpServers` file, `hooks_file` covers Claude, Cursor, Copilot, Devin and Kiro hook
   shapes). If none fits, add a function in `src/parsers/` and a `ParserKind`.
   Pin only what executes: commands, args, URLs, env var *names* and the values of
   code-loading variables. Never put a secret value into an entry.
4. **Test it.** Add a case to `new_agent_surfaces_and_first_match_order` in
   `src/registry.rs`, and a parser test built from the documented example.
5. If the file lives under `~/Library` (macOS) or `~/AppData` (Windows), add a
   `[[config_dir]]` so `scan --home` reaches it.

## Adding or tuning a signature

Signatures live in [`src/signatures.toml`](src/signatures.toml) and use
[Rust regex syntax](https://docs.rs/regex) (no look-around). Every signature needs a
positive case in `every_builtin_signature_compiles_and_has_a_positive_case` and,
ideally, a realistic negative in `ordinary_commands_are_clean`. Run `execlock scan
--home` on your own machine before and after: if a new signature fires on ordinary
setups, lower its severity or make it more specific. Noise trains people to ignore
the tool.

## Adding an eval case

The suites in [`evals/`](evals/README.md) run in `cargo test --test evals`. A new
attack technique or a false positive you hit is most useful as a case:

- **Detection:** `evals/detect/<name>/case.toml` (`description`, `kind` = `malicious`,
  `benign` or `known-false-positive`, and the expected medium/high rules) plus the
  files under `repo/`. Use `_git` for a `.git` folder.
- **Drift:** `evals/drift/<name>/case.toml` (`description`, expected kinds:
  `added`, `removed`, `changed`, or none) with `before/` and `after/` trees.

Then regenerate the table with `EXECLOCK_EVAL_REPORT=evals/RESULTS.md cargo test
--test evals` and commit it.

## Pull requests

- One topic per PR. Describe what changed and how you checked it.
- Keep the lockfile format backwards compatible; if you must change it, bump
  `version` in `agent.lock` and say so in the PR.
- Add a line to `CHANGELOG.md` under *Unreleased*.

By contributing you agree that your contributions are licensed under Apache-2.0,
the project's license. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
