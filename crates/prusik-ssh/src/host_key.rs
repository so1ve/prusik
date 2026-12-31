//! SSH host key loading and Ed25519 key generation.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use prusik_types::lowercase_hex;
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

/// Describes where a loaded or generated SSH host key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyOrigin {
    /// Loaded from an OpenSSH/PEM string (e.g. environment variable).
    Pem,
    /// Loaded from an existing file on disk.
    File(PathBuf),
    /// Freshly generated and persisted to disk.
    Generated(PathBuf),
    /// Freshly generated in memory without touching disk.
    Ephemeral,
}

impl HostKeyOrigin {
    /// Returns `true` when the key is an unpersisted ephemeral key.
    pub const fn is_ephemeral(&self) -> bool {
        matches!(self, Self::Ephemeral)
    }
}

impl fmt::Display for HostKeyOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem => f.write_str("env/pem"),
            Self::File(path) => write!(f, "file:{}", path.display()),
            Self::Generated(path) => write!(f, "generated:{}", path.display()),
            Self::Ephemeral => f.write_str("ephemeral"),
        }
    }
}

fn generate_ed25519_key(origin: HostKeyOrigin) -> Result<PrivateKey, SshError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| SshError::HostKey {
        origin,
        message: format!("OS entropy failed: {err}"),
    })?;
    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed);

    Ok(PrivateKey::from(keypair))
}

/// Atomically writes `bytes` to a new `0600` (on Unix) file at `path` using a
/// randomly named sibling temporary file, `sync_all`, `hard_link`, and parent
/// directory sync.
///
/// Never clobbers an existing file: if `path` already exists, the temporary
/// file is removed and an [`std::io::Error`] with
/// [`std::io::ErrorKind::AlreadyExists`] is returned. Only `hard_link` can
/// produce `AlreadyExists`; stale temporary files never collide or trigger a
/// false race loss.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let temp = create_temp_secret(path, bytes)?;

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
/// [`PrivateKey`] and its typed [`HostKeyOrigin`].
pub fn load_or_generate_host_key(
    source: &HostKeySource,
) -> Result<(PrivateKey, HostKeyOrigin), SshError> {
    match source {
        HostKeySource::Pem(pem) => {
            let trimmed = pem.trim();
            if trimmed.is_empty() {
                return Err(SshError::HostKey {
                    origin: HostKeyOrigin::Pem,
                    message: "host key PEM is empty".to_owned(),
                });
            }
            let key =
                russh::keys::decode_secret_key(trimmed, None).map_err(|err| SshError::HostKey {
                    origin: HostKeyOrigin::Pem,
                    message: err.to_string(),
                })?;

            Ok((key, HostKeyOrigin::Pem))
        }
        HostKeySource::File(path) => load_or_create_file(path),
        HostKeySource::Ephemeral => {
            let key = generate_ed25519_key(HostKeyOrigin::Ephemeral)?;

            Ok((key, HostKeyOrigin::Ephemeral))
        }
    }
}

fn load_or_create_file(path: &Path) -> Result<(PrivateKey, HostKeyOrigin), SshError> {
    if path.exists() {
        let key = load_key_file(path)?;
        return Ok((key, HostKeyOrigin::File(path.to_path_buf())));
    }

    let generated_origin = HostKeyOrigin::Generated(path.to_path_buf());
    let key = generate_ed25519_key(generated_origin.clone())?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|err| SshError::HostKey {
            origin: generated_origin.clone(),
            message: err.to_string(),
        })?;

    // Use atomic `hard_link` so concurrent startups never clobber a peer's host
    // key; the loser reloads the winner's key.
    match write_secret_file(path, pem.as_bytes()) {
        Ok(()) => Ok((key, generated_origin)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let winner = load_key_file(path)?;
            Ok((winner, HostKeyOrigin::File(path.to_path_buf())))
        }
        Err(err) => Err(SshError::HostKey {
            origin: generated_origin,
            message: err.to_string(),
        }),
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
    russh::keys::load_secret_key(path, None).map_err(|err| SshError::HostKey {
        origin: HostKeyOrigin::File(path.to_path_buf()),
        message: err.to_string(),
    })
}

fn unique_temp_path(path: &Path) -> std::io::Result<PathBuf> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|err| std::io::Error::other(format!("OS entropy failed: {err}")))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ssh_host_key");
    Ok(path.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        lowercase_hex(&random),
    )))
}

fn create_temp_secret(path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    for _ in 0..8 {
        let temp = unique_temp_path(path)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&temp) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(&temp);
                    return Err(err);
                }
                return Ok(temp);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::other(
        "failed to allocate unique temporary secret file",
    ))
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
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&nested).unwrap(), b"first-secret\n");

        let entries: Vec<_> = std::fs::read_dir(nested.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("signing.key")]);
    }

    #[test]
    fn write_secret_file_uses_random_temp_suffix_ignoring_stale_pid_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("ssh_host_ed25519");
        let stale_tmp = dir
            .path()
            .join(format!(".ssh_host_ed25519.{}.0.tmp", std::process::id()));
        std::fs::write(&stale_tmp, b"stale-crash-leftover").unwrap();

        let (key, origin) = load_or_generate_host_key(&HostKeySource::File(key_path.clone()))
            .expect("stale .<pid>.0.tmp must not cause a false AlreadyExists race");
        assert_eq!(origin, HostKeyOrigin::Generated(key_path.clone()));
        assert!(key_path.exists());
        assert_eq!(std::fs::read(&stale_tmp).unwrap(), b"stale-crash-leftover");

        let (reloaded, reloaded_origin) =
            load_or_generate_host_key(&HostKeySource::File(key_path.clone())).unwrap();
        assert_eq!(reloaded_origin, HostKeyOrigin::File(key_path));
        assert_eq!(
            key.public_key().to_bytes().unwrap(),
            reloaded.public_key().to_bytes().unwrap()
        );
    }

    #[test]
    fn host_key_file_generates_0600_and_reloads_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh_host_ed25519");

        let (first, src1) = load_or_generate_host_key(&HostKeySource::File(path.clone())).unwrap();
        assert_eq!(src1, HostKeyOrigin::Generated(path.clone()));
        assert!(!src1.is_ephemeral());
        assert_eq!(src1.to_string(), format!("generated:{}", path.display()));
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (reloaded, src2) =
            load_or_generate_host_key(&HostKeySource::File(path.clone())).unwrap();
        assert_eq!(src2, HostKeyOrigin::File(path.clone()));
        assert_eq!(src2.to_string(), format!("file:{}", path.display()));
        assert_eq!(
            first.public_key().to_bytes().unwrap(),
            reloaded.public_key().to_bytes().unwrap()
        );

        let pem = std::fs::read_to_string(&path).unwrap();
        let (from_pem, src3) = load_or_generate_host_key(&HostKeySource::Pem(pem)).unwrap();
        assert_eq!(src3, HostKeyOrigin::Pem);
        assert_eq!(src3.to_string(), "env/pem");
        assert!(!src3.is_ephemeral());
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
        assert_eq!(s1, HostKeyOrigin::Ephemeral);
        assert_eq!(s2, HostKeyOrigin::Ephemeral);
        assert!(s1.is_ephemeral());
        assert_eq!(s1.to_string(), "ephemeral");
        assert_ne!(
            k1.public_key().to_bytes().unwrap(),
            k2.public_key().to_bytes().unwrap()
        );
    }
}
