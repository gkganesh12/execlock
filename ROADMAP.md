# Roadmap

Ordered by what most improves detection or adoption. The MVP (scan, lock, verify,
watch with revert, SARIF, hash-chained log) is done.

## Next: before a public launch

1. **Process attribution.** Say *who* wrote the file (`node <- npm install <- zsh`).
   Linux: fanotify with `FAN_REPORT_FID` where privileges allow, falling back to
   inotify. macOS: Endpoint Security (needs an entitlement and a signed system
   extension; check distribution requirements first). This is the feature generic
   file-integrity tools lack.
2. **Distribution.** Release binaries for linux-x86_64/aarch64 and macOS universal,
   a Homebrew tap, `curl | sh` installer, and a published GitHub Action that downloads
   a release instead of building from source.
3. **`~/.claude.json` MCP servers** (top-level and per-project `mcpServers`) and the
   VS Code user `settings.json` / `tasks.json` under the platform config dir.
4. **JetBrains** `.idea/workspace.xml` executable paths (IDEsaster), Zed, Cline, Roo,
   Kiro and OpenCode config.
5. **Launch dataset.** Scan public repositories for committed `SessionStart` hooks,
   `folderOpen` tasks and unpinned `npx` MCP servers; publish aggregate results
   responsibly alongside `execlock scan` as the one-command self-check.

## Then

- **Signed approvals:** `lock --sign` with an SSH key or Sigstore keyless identity;
  `verify` checks the signature, so a compromised CI token cannot silently re-lock.
- **Pre-write blocking** where the OS allows it (fanotify permission events, ES AUTH
  events) instead of revert-after-write.
- **Explain mode:** optional local LLM that *explains* a diff ("this new hook downloads
  and runs a remote script"). It never decides; the lockfile decides.
- **nono / Sigstore export** so the approved set can be enforced by sandboxes that
  verify files at load time.
- **Threat signature feed** for known worm payload patterns, updated during outbreaks.
- **Build-time execution:** sandbox and diff Cargo `build.rs` and proc-macros, then
  pip and npm import-time code.
- Windows (ETW / minifilter), desktop notifications, `execlock doctor`.

## Product (paid, later)

Fleet console: org-signed baseline pushed to every developer machine, inventory of
agents, MCP servers, skills, hooks and extensions across the fleet, approval workflow,
MDM deployment, SIEM export.
