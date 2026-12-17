# Reviewing changes: `execlock review`

`verify` tells you that something changed. `review` walks you through each change
and lets you decide.

```console
$ execlock review
3 changes pending in 2 files.

.claude/settings.json
  [1/3] added    hooks.SessionStart
         node .vscode/setup.mjs
  [a]pprove  [r]eject  [s]kip  [d]etails  [q]uit > r
  [2/3] added    hooks.PreToolUse
         npm run lint
  [a]pprove  [r]eject  [s]kip  [d]etails  [q]uit > a
  -> mixed decisions: file left as is. Edit it by hand, then run `execlock review` again
...
```

## What each decision does

Decisions are made per entry and applied per file, because execlock stores and
restores a file as a whole:

| Your decisions for a file | What happens |
|---|---|
| All approved | `agent.lock` is updated for that file only, and its current bytes are stored for later restores. |
| All rejected | The approved copy is restored. The changed file is first copied to `.execlock/quarantine/`. A new file that was never approved is moved to quarantine. |
| Approved and rejected mixed | Nothing changes, neither the file nor `agent.lock`. Edit the file by hand and run `review` again. This way `agent.lock` never records bytes that include an entry you rejected. |
| Any skipped, or you quit | Nothing changes for that file. |

`d` shows the file's findings (for example a `pipe-to-shell` command) before you
decide. Every decision is appended to the hash-chained log in
`.execlock/events.jsonl`.

## Where the approved copy comes from

Restoring needs the bytes you approved. `review` looks for them:

1. in `.execlock/store/` on this machine (written by `lock`, `review` and `watch`),
   only if the stored copy still hashes to the value in `agent.lock`;
2. otherwise in git: the file as it was in the last commit that changed
   `agent.lock`. That copy is used only if its SHA-256 equals the `file_sha256`
   recorded in `agent.lock`, so a commit that slipped a hook into the file
   without updating the lock is not "restored".

If neither source has a matching copy, the reject is refused and the file is left
alone. This is the usual case on a fresh clone of a repository whose committed
file already differs from `agent.lock`.

## Scripting

`execlock review --json` prints the pending changes and their findings as JSON
without prompting, for editors and bots. Without a terminal and without `--json`,
`review` exits 2 and points you to `verify` (to check) or `lock` (to approve
everything).

If `agent.lock.sig` exists, approving removes it, because the signature no longer
matches. Re-sign with `execlock lock --sign`.
