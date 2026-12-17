//! Local state under `<root>/.execlock/`: a content-addressed store of approved file
//! copies (for revert) and a quarantine for replaced content. Never committed: the
//! directory carries its own `.gitignore`, and blobs are owner-readable only, since
//! approved copies of settings files can contain secrets.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;

use crate::fsutil;
use crate::hash::sha256_hex;

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        let dir = root.join(".execlock");
        // Each level is checked: a planted `.execlock -> /elsewhere` is refused.
        fsutil::ensure_real_dir(&dir)?;
        fsutil::ensure_real_dir(&dir.join("store"))?;
        fsutil::ensure_real_dir(&dir.join("quarantine"))?;
        let ignore = dir.join(".gitignore");
        if fs::symlink_metadata(&ignore).is_err() {
            fsutil::atomic_write(&ignore, b"*\n", false)?;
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
        if fs::symlink_metadata(&path).is_err() {
            fsutil::atomic_write(&path, bytes, true)?;
        }
        Ok(sha)
    }

    pub fn get(&self, sha: &str) -> Option<Vec<u8>> {
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        // A blob is trusted only if it still hashes to its name: anything that can
        // write here could otherwise plant the "approved" copy a revert restores.
        fs::read(self.dir.join("store").join(sha))
            .ok()
            .filter(|b| sha256_hex(b) == sha)
    }

    /// Keep a copy of replaced content for forensics. Returns where it was written.
    pub fn quarantine(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let name = format!("{ts}-{}", rel.replace(['/', '\\'], "__"));
        let path = self.dir.join("quarantine").join(name);
        fsutil::atomic_write(&path, bytes, true)?;
        Ok(path)
    }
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

    #[test]
    fn get_rejects_a_tampered_blob() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        let sha = s.put(b"approved").unwrap();
        fs::write(dir.path().join(".execlock/store").join(&sha), b"planted").unwrap();
        assert_eq!(s.get(&sha), None);
    }
}
