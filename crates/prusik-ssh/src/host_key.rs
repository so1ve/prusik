//! SSH host key loading and Ed25519 key generation.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use russh::keys::PrivateKey;
use russh::keys::ssh_key::{self, LineEnding};

use crate::SshError;

/// Configures how the SSH server obtains its host key.
#[derive(Debug, Clone)]
pub enum HostKeySource {
    /// Load directly from an OpenSSH/PEM private key string.
    Pem(String),
    /// Load from a private key file on disk, auto-generating a `0600` Ed25519
    /// key at that path if the file does not yet exist.
    File(PathBuf),
    /// Generate a fresh in-memory Ed25519 key without touching disk.
    Ephemeral,
}

fn generate_ed25519_key() -> Result<PrivateKey, SshError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| SshError::HostKey {
        path: "<generated>".to_owned(),
        message: format!("OS entropy failed: {err}"),
    })?;
    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed);

    Ok(PrivateKey::from(keypair))
}

/// Atomically writes `bytes` to a new `0600` (on Unix) file at `path` using a
/// sibling temporary file, `sync_all`, `hard_link`, and parent directory sync.
///
/// Never clobbers an existing file: if `path` already exists, the temporary
/// file is removed and `Err(SshError::Io(err))` with
/// [`std::io::ErrorKind::AlreadyExists`] is returned.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), SshError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let temp = unique_temp_path(path);
    write_temp_secret(&temp, bytes)?;

    let link_res = std::fs::hard_link(&temp, path);
    let _ = std::fs::remove_file(&temp);
    link_res?;

    let dir_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = std::fs::File::open(dir_path) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Loads or generates an SSH host key according to `source`, returning the
/// [`PrivateKey`] and a concise human-readable description of its origin.
pub fn load_or_generate_host_key(source: &HostKeySource) -> Result<(PrivateKey, String), SshError> {
    match source {
        HostKeySource::Pem(pem) => {
            let trimmed = pem.trim();
            if trimmed.is_empty() {
                return Err(SshError::HostKey {
                    path: "<env/pem>".to_owned(),
                    message: "host key PEM is empty".to_owned(),
                });
            }
            let key =
                russh::keys::decode_secret_key(trimmed, None).map_err(|err| SshError::HostKey {
                    path: "<env/pem>".to_owned(),
                    message: err.to_string(),
                })?;

            Ok((key, "env/pem".to_owned()))
        }
        HostKeySource::File(path) => load_or_create_file(path),
        HostKeySource::Ephemeral => {
            let key = generate_ed25519_key()?;

            Ok((key, "ephemeral".to_owned()))
        }
    }
}

fn load_or_create_file(path: &Path) -> Result<(PrivateKey, String), SshError> {
    if path.exists() {
        let key = load_key_file(path)?;
        return Ok((key, format!("file:{}", path.display())));
    }

    let key = generate_ed25519_key()?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| host_key_error(path, err.to_string()))?;

    // Use atomic `hard_link` so concurrent startups never clobber a peer's host
    // key; the loser reloads the winner's key.
    match write_secret_file(path, pem.as_bytes()) {
        Ok(()) => Ok((key, format!("generated:{}", path.display()))),
        Err(SshError::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let winner = load_key_file(path)?;
            Ok((winner, format!("file:{}", path.display())))
        }
        Err(err) => Err(host_key_error(path, err.to_string())),
    }
}

fn load_key_file(path: &Path) -> Result<PrivateKey, SshError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:04o}"),
                    "SSH host key file is accessible by group or others; recommend chmod 0600"
                );
            }
        }
    }
    russh::keys::load_secret_key(path, None).map_err(|err| host_key_error(path, err.to_string()))
}

fn host_key_error(path: &Path, message: String) -> SshError {
    SshError::HostKey {
        path: path.display().to_string(),
        message,
    }
}

fn unique_temp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh_host_key");
    path.with_file_name(format!(".{name}.{}.{nonce}.tmp", std::process::id()))
}

fn write_temp_secret(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_secret_file_is_0600_atomic_and_never_clobbers_existing() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("keys").join("signing.key");

        write_secret_file(&nested, b"first-secret\n").unwrap();
        assert_eq!(std::fs::read(&nested).unwrap(), b"first-secret\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(&nested).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let err = write_secret_file(&nested, b"second-secret\n").unwrap_err();
        assert!(matches!(
            err,
            SshError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists
        ));
        assert_eq!(std::fs::read(&nested).unwrap(), b"first-secret\n");

        let entries: Vec<_> = std::fs::read_dir(nested.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("signing.key")]);
    }

    #[test]
    fn host_key_file_generates_0600_and_reloads_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh_host_ed25519");

        let (first, src1) = load_or_generate_host_key(&HostKeySource::File(path.clone())).unwrap();
        assert!(src1.starts_with("generated:"));
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (reloaded, src2) =
            load_or_generate_host_key(&HostKeySource::File(path.clone())).unwrap();
        assert!(src2.starts_with("file:"));
        assert_eq!(
            first.public_key().to_bytes().unwrap(),
            reloaded.public_key().to_bytes().unwrap()
        );

        let pem = std::fs::read_to_string(&path).unwrap();
        let (from_pem, src3) = load_or_generate_host_key(&HostKeySource::Pem(pem)).unwrap();
        assert_eq!(src3, "env/pem");
        assert_eq!(
            first.public_key().to_bytes().unwrap(),
            from_pem.public_key().to_bytes().unwrap()
        );
    }

    #[test]
    fn empty_pem_rejected_and_ephemeral_keys_are_distinct() {
        assert!(load_or_generate_host_key(&HostKeySource::Pem("   ".into())).is_err());

        let (k1, s1) = load_or_generate_host_key(&HostKeySource::Ephemeral).unwrap();
        let (k2, s2) = load_or_generate_host_key(&HostKeySource::Ephemeral).unwrap();
        assert_eq!(s1, "ephemeral");
        assert_eq!(s2, "ephemeral");
        assert_ne!(
            k1.public_key().to_bytes().unwrap(),
            k2.public_key().to_bytes().unwrap()
        );
    }
}
