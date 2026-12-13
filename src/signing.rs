//! Detached SSH signatures for `agent.lock`, using OpenSSH's `ssh-keygen -Y`
//! (OpenSSH 8.0 or newer), the same mechanism git uses for SSH commit signing.
//!
//! `lock --sign KEY` writes `agent.lock.sig`. `verify --allowed-signers FILE` refuses
//! a lockfile that is unsigned or signed by anyone not listed, so a stolen CI token
//! or a worm cannot quietly re-approve its own hook by rewriting `agent.lock`.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// Signature namespace, so an execlock signature cannot be replayed as a git or
/// file signature and vice versa.
pub const NAMESPACE: &str = "execlock";

pub fn sig_path(lock: &Path) -> PathBuf {
    let mut s: OsString = lock.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

fn ssh_keygen() -> Command {
    Command::new("ssh-keygen")
}

/// Sign `lock` with the private key at `key`; returns the signature path.
pub fn sign(lock: &Path, key: &Path) -> Result<PathBuf> {
    let sig = sig_path(lock);
    if sig.exists() {
        fs::remove_file(&sig).with_context(|| format!("removing old {}", sig.display()))?;
    }
    let out = ssh_keygen()
        .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key)
        .arg(lock)
        .stdin(Stdio::null())
        .output()
        .context("running ssh-keygen (OpenSSH 8.0+ is required for signing)")?;
    if !out.status.success() || !sig.exists() {
        bail!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(sig)
}

/// Verify that `data` (the lockfile's bytes, read once by the caller and then
/// parsed from the same buffer) carries a valid signature in `<lock>.sig` from a key
/// in `allowed_signers` (OpenSSH allowed_signers format). Returns the principal.
pub fn verify(lock: &Path, data: &[u8], allowed_signers: &Path) -> Result<String> {
    let sig = sig_path(lock);
    if !sig.exists() {
        bail!(
            "{} is not signed (missing {})",
            lock.display(),
            sig.display()
        );
    }
    let found = ssh_keygen()
        .args(["-Y", "find-principals", "-s"])
        .arg(&sig)
        .arg("-f")
        .arg(allowed_signers)
        .stdin(Stdio::null())
        .output()
        .context("running ssh-keygen (OpenSSH 8.0+ is required)")?;
    if !found.status.success() {
        bail!(
            "signature on {} is not from an allowed signer",
            lock.display()
        );
    }
    for principal in String::from_utf8_lossy(&found.stdout)
        .lines()
        .map(str::trim)
    {
        if principal.is_empty() {
            continue;
        }
        let mut child = ssh_keygen()
            .args(["-Y", "verify", "-n", NAMESPACE, "-f"])
            .arg(allowed_signers)
            .args(["-I", principal, "-s"])
            .arg(&sig)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("running ssh-keygen")?;
        child
            .stdin
            .take()
            .context("ssh-keygen stdin")?
            .write_all(data)?;
        if child.wait()?.success() {
            return Ok(principal.to_string());
        }
    }
    bail!("signature on {} does not verify", lock.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn have_ssh_keygen() -> bool {
        Command::new("ssh-keygen")
            .arg("-?")
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .is_ok()
    }

    #[test]
    fn sign_verify_and_reject_tampering() {
        if !have_ssh_keygen() {
            eprintln!("skipping: ssh-keygen not installed");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "tester", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(ok.success());
        let pubkey = fs::read_to_string(dir.path().join("key.pub")).unwrap();
        let allowed = dir.path().join("allowed_signers");
        fs::write(
            &allowed,
            format!("tester@example.com namespaces=\"{NAMESPACE}\" {pubkey}"),
        )
        .unwrap();

        let lock = dir.path().join("agent.lock");
        fs::write(&lock, "version = 1\n").unwrap();
        sign(&lock, &key).unwrap();
        let signed = fs::read(&lock).unwrap();
        assert_eq!(
            verify(&lock, &signed, &allowed).unwrap(),
            "tester@example.com"
        );

        let tampered = b"version = 1\n# approved by worm\n";
        assert!(verify(&lock, tampered, &allowed).is_err());

        fs::remove_file(sig_path(&lock)).unwrap();
        assert!(
            verify(&lock, &signed, &allowed)
                .unwrap_err()
                .to_string()
                .contains("not signed")
        );
    }
}
