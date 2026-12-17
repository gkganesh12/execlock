//! Run `execlock guard run` at login: a LaunchAgent on macOS, a systemd user
//! unit on Linux, a Task Scheduler task on Windows. No root or admin needed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

pub const LABEL: &str = "dev.execlock.guard";
const UNIT: &str = "execlock-guard.service";
const TASK: &str = "execlock-guard";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    LaunchAgent,
    SystemdUser,
    TaskScheduler,
}

impl ServiceKind {
    pub fn current() -> Option<Self> {
        if cfg!(target_os = "macos") {
            Some(Self::LaunchAgent)
        } else if cfg!(target_os = "linux") {
            Some(Self::SystemdUser)
        } else if cfg!(windows) {
            Some(Self::TaskScheduler)
        } else {
            None
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::LaunchAgent => "launchd LaunchAgent",
            Self::SystemdUser => "systemd user unit",
            Self::TaskScheduler => "Task Scheduler task",
        }
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Where the service definition is written. `home` is the user's home directory.
pub fn file_path(kind: ServiceKind, home: &Path) -> PathBuf {
    match kind {
        ServiceKind::LaunchAgent => home.join(format!("Library/LaunchAgents/{LABEL}.plist")),
        ServiceKind::SystemdUser => std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"))
            .join("systemd/user")
            .join(UNIT),
        ServiceKind::TaskScheduler => crate::guard::config_dir()
            .unwrap_or_else(|| home.join("AppData/Roaming/execlock"))
            .join("execlock-guard.xml"),
    }
}

/// The service definition that runs `<exe> guard run`.
pub fn render(kind: ServiceKind, exe: &Path, home: &Path) -> String {
    let exe_s = exe.display().to_string();
    match kind {
        ServiceKind::LaunchAgent => {
            let log = home.join("Library/Logs/execlock-guard.log");
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>guard</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
                xml_escape(&exe_s),
                log = xml_escape(&log.display().to_string()),
            )
        }
        ServiceKind::SystemdUser => format!(
            "[Unit]\nDescription=execlock guard: alert on unapproved AI agent auto-exec changes\n\n[Service]\nExecStart=\"{}\" guard run\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
            exe_s
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "$$")
        ),
        ServiceKind::TaskScheduler => format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>execlock guard: alert on unapproved AI agent auto-exec changes</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>guard run</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
            xml_escape(&exe_s)
        ),
    }
}

fn run_cmd(args: &[&str]) -> Result<()> {
    let out = Command::new(args[0])
        .args(&args[1..])
        .output()
        .with_context(|| format!("running {}", args[0]))?;
    if !out.status.success() {
        bail!(
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn uid() -> Result<String> {
    let out = Command::new("id")
        .arg("-u")
        .output()
        .context("running id -u")?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Write the service definition and start it. Returns the file written.
pub fn install(kind: ServiceKind, exe: &Path, home: &Path) -> Result<PathBuf> {
    let path = file_path(kind, home);
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    if kind == ServiceKind::LaunchAgent {
        // Replace a running instance so the new definition takes effect.
        let _ = run_cmd(&["launchctl", "bootout", &format!("gui/{}/{LABEL}", uid()?)]);
        let _ = fs::create_dir_all(home.join("Library/Logs"));
    }
    let body = render(kind, exe, home);
    if kind == ServiceKind::TaskScheduler {
        // schtasks expects UTF-16 for an XML that declares it.
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(body.encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(&path, bytes)?;
    } else {
        fs::write(&path, body)?;
    }
    let p = path.to_string_lossy().into_owned();
    match kind {
        ServiceKind::LaunchAgent => {
            run_cmd(&["launchctl", "bootstrap", &format!("gui/{}", uid()?), &p])?
        }
        ServiceKind::SystemdUser => {
            run_cmd(&["systemctl", "--user", "daemon-reload"])?;
            run_cmd(&["systemctl", "--user", "enable", UNIT])?;
            // restart, not start: re-installing must reload the folder list.
            run_cmd(&["systemctl", "--user", "restart", UNIT])?;
        }
        ServiceKind::TaskScheduler => {
            let _ = run_cmd(&["schtasks", "/End", "/TN", TASK]);
            run_cmd(&["schtasks", "/Create", "/XML", &p, "/TN", TASK, "/F"])?;
            run_cmd(&["schtasks", "/Run", "/TN", TASK])?;
        }
    }
    Ok(path)
}

/// Stop the service and delete its definition.
pub fn uninstall(kind: ServiceKind, home: &Path) -> Result<PathBuf> {
    let path = file_path(kind, home);
    match kind {
        ServiceKind::LaunchAgent => {
            let _ = run_cmd(&["launchctl", "bootout", &format!("gui/{}/{LABEL}", uid()?)]);
        }
        ServiceKind::SystemdUser => {
            let _ = run_cmd(&["systemctl", "--user", "disable", "--now", UNIT]);
        }
        ServiceKind::TaskScheduler => {
            let _ = run_cmd(&["schtasks", "/End", "/TN", TASK]);
            let _ = run_cmd(&["schtasks", "/Delete", "/TN", TASK, "/F"]);
        }
    }
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
    }
    if kind == ServiceKind::SystemdUser {
        let _ = run_cmd(&["systemctl", "--user", "daemon-reload"]);
    }
    Ok(path)
}

pub fn is_installed(kind: ServiceKind, home: &Path) -> bool {
    file_path(kind, home).exists()
}

/// The path a service should run. A Homebrew keg path
/// (`<prefix>/Cellar/execlock/<version>/bin/execlock`) disappears on upgrade, so
/// the service runs `<prefix>/bin/execlock`, the link Homebrew keeps current.
pub fn stable_exe(exe: &Path) -> PathBuf {
    let s = exe.to_string_lossy();
    if let Some(i) = s.find("/Cellar/execlock/") {
        return PathBuf::from(format!("{}/bin/execlock", &s[..i]));
    }
    exe.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The log path is joined with the host's separator; LaunchAgents are macOS-only.
    #[cfg(unix)]
    #[test]
    fn render_launch_agent_is_valid_plist_with_absolute_exe() {
        let t = render(
            ServiceKind::LaunchAgent,
            Path::new("/opt/homebrew/bin/execlock"),
            Path::new("/Users/a&b"),
        );
        assert!(t.contains("<key>ProgramArguments</key>"));
        assert!(t.contains("<string>/opt/homebrew/bin/execlock</string>\n    <string>guard</string>\n    <string>run</string>"));
        assert!(t.contains("/Users/a&amp;b/Library/Logs/execlock-guard.log"));
        assert!(!t.contains("a&b"));
        assert_eq!(t.matches("<dict>").count(), t.matches("</dict>").count());
    }

    #[test]
    fn render_systemd_unit_has_execstart() {
        let t = render(
            ServiceKind::SystemdUser,
            Path::new("/home/u/.cargo/bin/execlock"),
            Path::new("/home/u"),
        );
        assert!(t.contains("ExecStart=\"/home/u/.cargo/bin/execlock\" guard run\n"));
        assert!(t.contains("WantedBy=default.target"));
        assert!(t.contains("Restart=on-failure"));
    }

    #[test]
    fn render_task_scheduler_has_logon_trigger() {
        let t = render(
            ServiceKind::TaskScheduler,
            Path::new(r"C:\Users\u\bin\execlock.exe"),
            Path::new(r"C:\Users\u"),
        );
        assert!(t.contains("<LogonTrigger>"));
        assert!(t.contains(r"<Command>C:\Users\u\bin\execlock.exe</Command>"));
        assert!(t.contains("<Arguments>guard run</Arguments>"));
        assert!(t.contains("LeastPrivilege"));
    }

    #[test]
    fn service_uses_the_stable_homebrew_link() {
        let p = stable_exe(Path::new(
            "/opt/homebrew/Cellar/execlock/0.3.0/bin/execlock",
        ));
        assert_eq!(p, Path::new("/opt/homebrew/bin/execlock"));
        let p = stable_exe(Path::new("/home/me/.cargo/bin/execlock"));
        assert_eq!(p, Path::new("/home/me/.cargo/bin/execlock"));
    }

    #[test]
    fn launchd_does_not_respawn_a_clean_exit() {
        let t = render(
            ServiceKind::LaunchAgent,
            Path::new("/x/execlock"),
            Path::new("/h"),
        );
        assert!(t.contains("<key>SuccessfulExit</key>\n    <false/>"), "{t}");
    }

    #[test]
    fn systemd_escapes_percent_and_dollar() {
        let t = render(
            ServiceKind::SystemdUser,
            Path::new("/x/100%/$HOME/execlock"),
            Path::new("/h"),
        );
        assert!(t.contains("/x/100%%/$$HOME/execlock"), "{t}");
    }
}
