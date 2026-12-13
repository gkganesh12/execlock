//! Local state under `<root>/.execlock/`: a content-addressed store of approved file
//! copies (for revert) and a quarantine for replaced content. Never committed: the
//! directory carries its own `.gitignore`, and blobs are owner-readable only, since
//! approved copies of settings files can contain secrets.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::hash::sha256_hex;

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        let dir = root.join(".execlock");
        fs::create_dir_all(dir.join("store"))
            .and_then(|_| fs::create_dir_all(dir.join("quarantine")))
            .with_context(|| format!("creating {}", dir.display()))?;
        let ignore = dir.join(".gitignore");
        if !ignore.exists() {
            fs::write(&ignore, "*\n")?;
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Store bytes under their SHA-256 and return the hash.
    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let sha = sha256_hex(bytes);
        let path = self.dir.join("store").join(&sha);
        if !path.exists() {
            write_private(&path, bytes)?;
        }
        Ok(sha)
    }

    pub fn get(&self, sha: &str) -> Option<Vec<u8>> {
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        fs::read(self.dir.join("store").join(sha)).ok()
    }

    /// Keep a copy of replaced content for forensics. Returns where it was written.
    pub fn quarantine(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let name = format!("{ts}-{}", rel.replace(['/', '\\'], "__"));
        let path = self.dir.join("quarantine").join(name);
        write_private(&path, bytes)?;
        Ok(path)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_and_reject_bad_keys() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let sha = s.put(b"hello").unwrap();
        assert_eq!(s.get(&sha).unwrap(), b"hello");
        assert!(s.get("../../etc/passwd").is_none());
        assert!(dir.path().join(".execlock/.gitignore").exists());
    }
}
