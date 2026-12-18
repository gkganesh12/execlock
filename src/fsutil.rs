//! Filesystem writes that never follow a symlink planted by an attacker.
//!
//! `watch --revert` and the `.execlock/` state directory write into a tree that
//! same-user malware can also write to, and `watch` may run as root (for process
//! attribution). A plain `fs::write` follows a symlink at the target, so a planted
//! link would turn a revert into a write anywhere on disk. Every write here goes to
//! a new temporary file created with `O_EXCL` in the same directory, then is renamed
//! over the target: `rename` replaces a symlink rather than following it.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

/// Fail if any existing directory between `root` and `root/rel` (exclusive of
/// the final component) is a symlink, or if `rel` is not a plain relative path.
pub fn check_no_symlink_parents(root: &Path, rel: &str) -> Result<()> {
    let rel_path = Path::new(rel);
    if !rel_path
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        bail!("refusing unsafe path {rel:?}");
    }
    let mut cur = root.to_path_buf();
    let parts: Vec<_> = rel_path.components().collect();
    for c in &parts[..parts.len().saturating_sub(1)] {
        cur.push(c);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!(
                    "refusing to write through symlinked directory {}",
                    cur.display()
                )
            }
            Ok(m) if !m.is_dir() => bail!("{} is not a directory", cur.display()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e).with_context(|| format!("checking {}", cur.display())),
        }
    }
    Ok(())
}

/// Create `dir` (and parents) unless it exists; refuse if it is a symlink. On Unix
/// the directory is made private (0700) when we create it.
pub fn ensure_real_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing to use {}: it is a symlink", dir.display())
        }
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => bail!("{} exists and is not a directory", dir.display()),
        Err(_) => {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
    }
}

/// Atomically replace `path` with `bytes`, never following a symlink at `path`.
/// `private` makes the file 0600 on Unix.
pub fn atomic_write(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    atomic_write_with(path, bytes, private, None)
}

/// Like `atomic_write`, but gives the new file `perms` before it replaces
/// `path`, so it is never readable more widely than the file it replaces.
pub fn atomic_write_keep_perms(path: &Path, bytes: &[u8], perms: &fs::Permissions) -> Result<()> {
    atomic_write_with(path, bytes, true, Some(perms))
}

fn atomic_write_with(
    path: &Path,
    bytes: &[u8],
    private: bool,
    perms: Option<&fs::Permissions>,
) -> Result<()> {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().context("path has no parent")?;
    let name = path.file_name().context("path has no file name")?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".{}.execlock-tmp-{}-{nanos}-{}",
        name.to_string_lossy(),
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    let _ = private;
    let result = (|| -> Result<()> {
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if let Some(p) = perms {
            fs::set_permissions(&tmp, p.clone())
                .with_context(|| format!("setting permissions on {}", tmp.display()))?;
        }
        fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Open `path` for appending without following a symlink at `path`.
pub fn open_append_nofollow(path: &Path) -> Result<fs::File> {
    if let Ok(m) = fs::symlink_metadata(path)
        && m.file_type().is_symlink()
    {
        bail!("refusing to append to {}: it is a symlink", path.display());
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("opening {}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn atomic_write_replaces_a_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "keep").unwrap();
        let target = dir.path().join("settings.json");
        symlink(&outside, &target).unwrap();
        atomic_write(&target, b"approved", false).unwrap();
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
        assert!(
            !fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "approved");
    }

    #[test]
    fn symlinked_parent_and_traversal_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        symlink(elsewhere.path(), dir.path().join(".claude")).unwrap();
        assert!(check_no_symlink_parents(dir.path(), ".claude/settings.json").is_err());
        assert!(check_no_symlink_parents(dir.path(), "../x").is_err());
        assert!(check_no_symlink_parents(dir.path(), "/etc/passwd").is_err());
        assert!(check_no_symlink_parents(dir.path(), "a/b/c.json").is_ok());
    }

    #[test]
    fn append_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "").unwrap();
        let log = dir.path().join("events.jsonl");
        symlink(&outside, &log).unwrap();
        assert!(open_append_nofollow(&log).is_err());
    }
}
