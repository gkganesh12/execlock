# Roadmap

Done in 0.1.0: scan, lock, verify, watch with revert, SARIF, hash-chained log,
suspicious patterns, signed approvals, protect mode, Linux process attribution,
notifications, doctor, Windows support, release pipeline, pre-commit hooks, evals, and
surfaces for twelve agents and editors (see the README).

Done in 0.2.0: `execlock mcp` (read-only checks for AI agents over MCP), a Homebrew
tap, and notes for packages and images fetched without an exact version or digest.

Done in 0.3.0: `review`, `ci init`, `guard`, MCP tool pinning, config checks
(permissions, remote MCP over HTTP, literal secrets, autostart, injection phrases,
symlinks), and `scan --since` / baselines.

Done in 0.4.0: `score` (listed deductions, badge) and `fix` (verified,
reversible edits: package pins, MCP autostart, permissions, high-finding hooks;
manual steps for secrets).

Done in 0.5.0: `secrets` (working tree, staged, history), `deps` (OSV
advisories and malicious-package reports for eleven lockfile formats and the
packages agents launch, online or offline), `sbom` (CycloneDX 1.6 with MCP
servers and auto-run files), and `audit` to run everything at once. Measured
against gitleaks and osv-scanner on the same inputs.

This file lists what is left, in rough priority order.

## Next

1. **Distribution:** `cargo install execlock` from crates.io.
2. **A larger real-world sample:** more surfaces and a random rather than
   best-match sample, to put a better number on false positives
   ([current sample](evals/realworld/README.md)).
3. **Fewer known false positives:** tell a guard hook that *matches* `rm -rf /`
   from one that runs it ([eval case](evals/detect/known-fp-guard-hook)).
4. **More secret rules,** starting with the services the corpus showed missing
   (Hugging Face, SendGrid, Shopify), each with a corpus case
   ([results](evals/secrets/RESULTS.md)).
5. **More lockfile formats:** `gradle.lockfile`, Maven, NuGet
   `packages.lock.json`, `pubspec.lock`, `mix.lock`.

## Then

- **macOS attribution and pre-write blocking with Endpoint Security.** Needs an
  Apple-granted entitlement and a signed system extension; check the distribution
  requirements first.
- **Linux pre-write blocking** with fanotify permission events
  (`FAN_OPEN_PERM`), as an alternative to `protect` that still lets approved tools
  write.
- **Unprivileged Linux attribution** where possible. Unprivileged fanotify groups
  (Linux 5.13+) cannot mark a mount and only see their own process IDs, so this needs
  a different design; the current listener requires root.
- **Surfaces we could not verify yet:** Cursor and Devin Desktop user
  `settings.json` / `tasks.json` paths, legacy Kiro `.kiro.hook` structure (pinned as
  whole files today), JetBrains settings beyond `PATH_TO_GIT`, Cline and Roo global
  storage paths. Each needs a source before it goes in.
- **nono / Sigstore export.** nono verifies instruction files against a
  `trust-policy.json` plus Sigstore bundles; exporting the approved set in that
  format would let a sandbox enforce it at load time.
- **Explain mode:** an optional local LLM that explains a diff ("this new hook
  downloads and runs a remote script"). It never decides; the lockfile decides.
- **Threat signature feed** for known worm payload patterns, updated during outbreaks.
- **Build-time execution:** sandbox and diff Cargo `build.rs` and proc-macros, then
  pip and npm import-time code.
- **Windows** protect mode and attribution (ETW or a minifilter).

## Product (paid, later)

Fleet console: an org-signed baseline pushed to every developer machine, an inventory
of agents, MCP servers, skills, hooks and extensions across the fleet, an approval
workflow, MDM deployment and SIEM export.
