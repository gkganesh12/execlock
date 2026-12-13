//! Process attribution: which process wrote a surface file.
//!
//! Linux: a fanotify listener (classic mode, `FAN_CLOSE_WRITE` on the mount that holds
//! the watched root) records the writer's PID for every file closed after writing,
//! then walks `/proc` for its parent chain while the process is still alive. Classic
//! fanotify needs `CAP_SYS_ADMIN`, so attribution is only available when `watch` runs
//! as root.
//!
//! macOS: the only API that reports the writing process is Endpoint Security, which
//! requires an entitlement Apple grants per developer. Without it there is no reliable
//! unprivileged source, so macOS reports attribution as unavailable rather than guess.
//!
//! Known limit: a short-lived writer may exit before its parents are read; the chain
//! is then cut short and says so.

use std::path::Path;

use serde::Serialize;

/// One process in the writer's ancestry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    /// Redacted, truncated command line.
    pub cmdline: String,
}

/// The process that last wrote a file, and its ancestors (writer first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Writer {
    pub chain: Vec<ProcInfo>,
    /// True if the writer exited before its ancestry could be read.
    pub truncated: bool,
}

impl Writer {
    /// `node (pid 412) <- npm (pid 400) <- zsh (pid 12)`.
    pub fn describe(&self) -> String {
        let mut s = self
            .chain
            .iter()
            .map(|p| format!("{} (pid {})", p.name, p.pid))
            .collect::<Vec<_>>()
            .join(" <- ");
        if self.truncated {
            s.push_str(" <- ?");
        }
        s
    }
}

/// Why attribution is or is not available on this machine.
pub fn availability() -> Result<(), String> {
    imp::availability()
}

pub use imp::Attributor;

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::HashMap;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use nix::fcntl::AT_FDCWD;
    use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};

    use super::{ProcInfo, Writer};
    use crate::hash::redact;

    const KEEP: Duration = Duration::from_secs(120);
    const MAX_DEPTH: usize = 8;
    const MAX_CMDLINE: usize = 160;

    type Seen = Arc<Mutex<HashMap<PathBuf, (Instant, Writer)>>>;

    pub struct Attributor {
        seen: Seen,
    }

    pub fn availability() -> Result<(), String> {
        if nix::unistd::geteuid().is_root() {
            Ok(())
        } else {
            Err(
                "needs root (classic fanotify requires CAP_SYS_ADMIN); run `sudo execlock watch`"
                    .into(),
            )
        }
    }

    impl Attributor {
        /// Start listening for writes under `root`. Errors if fanotify is unavailable.
        pub fn start(root: &Path) -> Result<Self> {
            let fan = Fanotify::init(
                InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC,
                EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
            )
            .context("fanotify_init failed (needs root)")?;
            fan.mark(
                MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
                MaskFlags::FAN_CLOSE_WRITE,
                AT_FDCWD,
                Some(root),
            )
            .context("fanotify_mark on the mount failed")?;

            let seen: Seen = Arc::default();
            let sink = Arc::clone(&seen);
            let root = root.to_path_buf();
            let me = std::process::id();
            thread::Builder::new()
                .name("execlock-fanotify".into())
                .spawn(move || listen(fan, root, me, sink))?;
            Ok(Self { seen })
        }

        /// The last writer of `abs`, if one was observed recently.
        pub fn lookup(&self, abs: &Path) -> Option<Writer> {
            let map = self.seen.lock().ok()?;
            map.get(abs).map(|(_, w)| w.clone())
        }
    }

    fn listen(fan: Fanotify, root: PathBuf, me: u32, seen: Seen) {
        while let Ok(events) = fan.read_events() {
            for ev in events {
                let Some(fd) = ev.fd() else { continue };
                let pid = ev.pid();
                if pid <= 0 || pid as u32 == me {
                    continue;
                }
                let Ok(path) = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) else {
                    continue;
                };
                if !path.starts_with(&root)
                    || path.components().any(|c| c.as_os_str() == ".execlock")
                {
                    continue;
                }
                let writer = lineage(pid as u32);
                if let Ok(mut map) = seen.lock() {
                    let now = Instant::now();
                    map.retain(|_, (t, _)| now.duration_since(*t) < KEEP);
                    map.insert(path, (now, writer));
                }
            }
        }
    }

    fn proc_info(pid: u32) -> Option<(ProcInfo, u32)> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Format: "pid (comm) state ppid ..."; comm may contain spaces and parens.
        let open = stat.find('(')?;
        let close = stat.rfind(')')?;
        let name = stat[open + 1..close].to_string();
        let ppid: u32 = stat[close + 1..].split_whitespace().nth(1)?.parse().ok()?;
        let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&raw).replace('\0', " ");
        let cmdline: String = redact(cmd.trim()).chars().take(MAX_CMDLINE).collect();
        Some((ProcInfo { pid, name, cmdline }, ppid))
    }

    pub(super) fn lineage(pid: u32) -> Writer {
        let mut chain = Vec::new();
        let mut cur = pid;
        let mut truncated = false;
        while chain.len() < MAX_DEPTH {
            match proc_info(cur) {
                Some((info, ppid)) => {
                    chain.push(info);
                    if ppid <= 1 {
                        break;
                    }
                    cur = ppid;
                }
                None => {
                    truncated = true;
                    if chain.is_empty() {
                        chain.push(ProcInfo {
                            pid: cur,
                            name: "<exited>".into(),
                            cmdline: String::new(),
                        });
                    }
                    break;
                }
            }
        }
        Writer { chain, truncated }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::Path;

    use anyhow::{Result, bail};

    use super::Writer;

    pub struct Attributor;

    pub fn availability() -> Result<(), String> {
        if cfg!(target_os = "macos") {
            Err("not available on macOS: the writer's identity is only exposed through Endpoint Security, which needs an Apple-granted entitlement".into())
        } else {
            Err("not available on this platform".into())
        }
    }

    impl Attributor {
        pub fn start(_root: &Path) -> Result<Self> {
            bail!("{}", availability().unwrap_err())
        }

        pub fn lookup(&self, _abs: &Path) -> Option<Writer> {
            None
        }
    }
}

/// Convenience for callers that only want a description string.
pub fn describe_writer(attr: Option<&Attributor>, abs: &Path) -> Option<String> {
    attr.and_then(|a| a.lookup(abs)).map(|w| w.describe())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Runs for real only as root (CI runs it under sudo); skips otherwise.
    #[test]
    fn fanotify_attributes_a_write_to_the_writing_process() {
        if availability().is_err() {
            eprintln!("skipping: not root");
            return;
        }
        // Not under /tmp: it may be a tmpfs mount, and we mark the mount.
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let attr = Attributor::start(&root).expect("fanotify start as root");
        let target = root.join("settings.json");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("printf x > \"$1\"; sleep 1")
            .arg("execlock-test-writer")
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success());
        let mut found = None;
        for _ in 0..50 {
            if let Some(w) = attr.lookup(&target) {
                found = Some(w);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let w = found.expect("write was attributed");
        assert_eq!(w.chain[0].name, "sh", "writer chain: {}", w.describe());
        // The test binary itself spawned `sh`, so it appears as an ancestor.
        assert!(
            w.chain.iter().any(|p| p.pid == std::process::id()),
            "{}",
            w.describe()
        );
    }

    #[test]
    fn lineage_of_self_reaches_an_ancestor() {
        let w = imp::lineage(std::process::id());
        assert!(!w.chain.is_empty());
        assert_eq!(w.chain[0].pid, std::process::id());
    }
}
