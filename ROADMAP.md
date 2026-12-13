# Roadmap

Done: scan, lock, verify, watch with revert, SARIF, hash-chained log, suspicious
patterns, signed approvals, protect mode, Linux process attribution, notifications,
doctor, Windows support, release pipeline, and surfaces for twelve agents and editors
(see the README). This file lists what is left, in rough priority order.

## Before a public launch

1. **First release.** Tag `v0.1.0`: the release workflow builds every target, tests
   the installer and creates a *draft* release to review and publish. Then set up a
   Homebrew tap from the generated formula.
2. **Launch dataset.** Scan public repositories for committed `SessionStart` hooks,
   `folderOpen` tasks and unpinned `npx` MCP servers, and publish aggregate results
   responsibly alongside `execlock scan` as the one-command self-check.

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
