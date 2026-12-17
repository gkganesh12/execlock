# Guarding every repository: `execlock guard`

`watch` covers one folder while a terminal is open. `guard` covers every folder you
add, from a background service that starts at login. It is the answer to "the
drift check has to live outside the pull request too": an npm worm that writes a
hook into ten repositories at 2 a.m. raises a desktop notification at 2 a.m.

```bash
execlock guard add ~/code/api          # needs an agent.lock there (run `execlock lock`)
execlock guard add --discover          # every folder under your home with an agent.lock
execlock guard install                 # start at login; add --revert to restore automatically
execlock guard status                  # drift and last event per folder
```

```console
$ execlock guard status
Service: installed (launchd LaunchAgent)
/Users/me/code/api  clean
/Users/me/code/web  1 unapproved change, last event: drift .claude/settings.json
```

## How it works

- `guard install` writes a user-level service that runs `execlock guard run`:
  a LaunchAgent (`~/Library/LaunchAgents/dev.execlock.guard.plist`, log in
  `~/Library/Logs/execlock-guard.log`) on macOS, a systemd user unit
  (`~/.config/systemd/user/execlock-guard.service`) on Linux, and a Task Scheduler
  task with a logon trigger on Windows. No root or administrator rights.
- `guard run` loads each folder's `agent.lock` once at start, like `watch`, and
  never reloads it: malware that edits `agent.lock` gets a warning, not approval.
  Run `execlock guard install` again after you re-lock or add a folder; it
  restarts the service.
- One filesystem watcher serves all folders. Each change is checked against the
  folder that contains it (the innermost one, if folders are nested).
- Every alert goes to stderr (the log), the folder's `.execlock/events.jsonl`, and a
  desktop notification.
- A folder that cannot be loaded (moved, no `agent.lock`) is skipped with a
  warning; the others keep running.

The folder list is in `~/.config/execlock/guard.toml` (`$XDG_CONFIG_HOME` if set,
`%APPDATA%\execlock` on Windows). `guard remove <path>` and `guard uninstall` undo
everything.

## Limits

- Process attribution (who wrote the file, Linux only) is used by `watch` on a
  single folder, not by `guard`.
- `guard` alerts and can revert; it does not block a write. For blocking, see
  `execlock protect`.
- The service files are written and tested as text on all three systems; the
  registration commands (`launchctl`, `systemctl --user`, `schtasks`) run only when
  you call `guard install`.
