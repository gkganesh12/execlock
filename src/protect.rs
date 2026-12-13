//! `execlock protect`: block writes *before* they happen by setting the OS
//! immutable flag on approved surface files.
//!
//! - macOS: the user-immutable flag (`UF_IMMUTABLE`, as `chflags uchg`). No root
//!   needed. Writes, renames over the file and deletes fail with `EPERM`.
//! - Linux: the immutable attribute (`chattr +i`). Needs root
//!   (`CAP_LINUX_IMMUTABLE`). Not supported on every filesystem (e.g. tmpfs).
//!
//! Limits, stated plainly: the file's owner can clear a macOS user flag, so malware
//! that knows about execlock can undo it; it stops the common "just write the file"
//! payload. Files that do not exist yet cannot be protected. Tools that legitimately
//! edit a protected file (for example Claude Code saving a permission) will fail
//! until you run `execlock unprotect`.

use std::path::Path;

use anyhow::Result;

/// Set or clear the immutable flag on one file. Returns whether anything changed.
pub fn set(path: &Path, on: bool) -> Result<bool> {
    if imp::is_protected(path)? == on {
        return Ok(false);
    }
    imp::set(path, on)?;
    Ok(true)
}

/// Whether the immutable flag is set.
pub fn is_protected(path: &Path) -> Result<bool> {
    imp::is_protected(path)
}

/// Whether protect mode can work here, with the reason if not.
pub fn availability() -> Result<(), String> {
    imp::availability()
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::os::macos::fs::MetadataExt;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use anyhow::{Context, Result, bail};

    const UF_IMMUTABLE: u32 = libc::UF_IMMUTABLE;

    pub fn availability() -> Result<(), String> {
        Ok(())
    }

    pub fn is_protected(path: &Path) -> Result<bool> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(meta.st_flags() & UF_IMMUTABLE != 0)
    }

    pub fn set(path: &Path, on: bool) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let flags = meta.st_flags();
        let new = if on {
            flags | UF_IMMUTABLE
        } else {
            flags & !UF_IMMUTABLE
        };
        if new == flags {
            return Ok(());
        }
        let c = CString::new(path.as_os_str().as_bytes())?;
        // lchflags: never follow a symlink, so a planted link cannot redirect the flag.
        let rc = unsafe { libc::lchflags(c.as_ptr(), new) };
        if rc != 0 {
            bail!(
                "chflags on {} failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::Path;
    use std::process::Command;

    use anyhow::{Context, Result, bail};

    pub fn availability() -> Result<(), String> {
        if !nix::unistd::geteuid().is_root() {
            return Err(
                "needs root on Linux (chattr +i requires CAP_LINUX_IMMUTABLE); run with sudo"
                    .into(),
            );
        }
        Command::new("chattr")
            .arg("--version")
            .output()
            .map(|_| ())
            .map_err(|_| "chattr not found (install e2fsprogs)".to_string())
    }

    pub fn is_protected(path: &Path) -> Result<bool> {
        let out = Command::new("lsattr")
            .arg("-d")
            .arg(path)
            .output()
            .context("running lsattr")?;
        if !out.status.success() {
            bail!(
                "lsattr failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text
            .split_whitespace()
            .next()
            .is_some_and(|flags| flags.contains('i')))
    }

    pub fn set(path: &Path, on: bool) -> Result<()> {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            bail!("refusing to protect symlink {}", path.display());
        }
        let out = Command::new("chattr")
            .arg(if on { "+i" } else { "-i" })
            .arg("--")
            .arg(path)
            .output()
            .context("running chattr")?;
        if !out.status.success() {
            bail!(
                "chattr on {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use std::path::Path;

    use anyhow::{Result, bail};

    pub fn availability() -> Result<(), String> {
        Err("not supported on this platform".into())
    }

    pub fn is_protected(_path: &Path) -> Result<bool> {
        Ok(false)
    }

    pub fn set(_path: &Path, _on: bool) -> Result<()> {
        bail!("protect mode is not supported on this platform")
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn protected_file_rejects_writes_until_unprotected() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("settings.json");
        fs::write(&f, "{}").unwrap();
        assert!(set(&f, true).unwrap());
        assert!(is_protected(&f).unwrap());
        let write = fs::write(&f, r#"{"hooks":{}}"#);
        let rename_over = {
            let tmp = dir.path().join("tmp.json");
            fs::write(&tmp, "{}").unwrap();
            fs::rename(&tmp, &f)
        };
        assert!(set(&f, false).unwrap());
        assert!(write.is_err(), "write to an immutable file must fail");
        assert!(rename_over.is_err(), "atomic replace must fail too");
        assert!(!is_protected(&f).unwrap());
        fs::write(&f, "{}").unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    use std::fs;

    /// Runs for real only as root (CI runs it under sudo); skips otherwise.
    #[test]
    fn chattr_blocks_writes_until_unprotected() {
        if availability().is_err() {
            eprintln!("skipping: not root or no chattr");
            return;
        }
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let f = dir.path().join("tasks.json");
        fs::write(&f, "{}").unwrap();
        assert!(set(&f, true).unwrap());
        assert!(is_protected(&f).unwrap());
        let write = fs::write(&f, "{\"x\":1}");
        assert!(set(&f, false).unwrap());
        assert!(
            write.is_err(),
            "write to an immutable file must fail, even as root"
        );
        fs::write(&f, "{}").unwrap();
    }
}
