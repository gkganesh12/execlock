//! Desktop notifications for `watch --notify`. Best effort: failures are ignored.
//!
//! Text is passed as process arguments, never spliced into a script, so a file path
//! chosen by an attacker cannot inject AppleScript or shell code.

use std::process::{Command, Stdio};

/// Whether a notifier is available, with the program name.
pub fn availability() -> Result<&'static str, String> {
    let prog = if cfg!(target_os = "macos") {
        "osascript"
    } else if cfg!(target_os = "linux") {
        "notify-send"
    } else {
        return Err("not supported on this platform".into());
    };
    let found = Command::new("which")
        .arg(prog)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if found {
        Ok(prog)
    } else {
        Err(format!("{prog} not found"))
    }
}

pub fn send(title: &str, body: &str) {
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.args([
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            title,
            body,
        ]);
        c
    } else if cfg!(target_os = "linux") {
        let mut c = Command::new("notify-send");
        c.args(["--app-name=execlock", "--", title, body]);
        c
    } else {
        return;
    };
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    // Reap the child off the watch loop so no zombie is left per notification.
    if let Ok(mut child) = child {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}
