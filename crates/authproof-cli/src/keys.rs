//! Minimal Ed25519 key generation, raw base64 encoding, signing, and verification.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest as _, Sha256};

use crate::error::CliError;

const KEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;

/// Raw base64-encoded Ed25519 key material.
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

/// Generate a fresh Ed25519 keypair encoded as raw base64 strings.
pub fn generate_keypair() -> KeyPair {
    let signing_key = SigningKey::generate(&mut OsRng);
    KeyPair {
        private_key: STANDARD.encode(signing_key.to_bytes()),
        public_key: STANDARD.encode(signing_key.verifying_key().to_bytes()),
    }
}

/// Reject key output paths that resolve to the same file.
pub fn ensure_distinct_paths(private: &Path, public: &Path) -> Result<(), CliError> {
    if resolve_path(private) == resolve_path(public) {
        return Err(CliError::KeyPathCollision {
            path: private.to_path_buf(),
        });
    }
    Ok(())
}

fn resolve_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let absolute = lexical_normalize(&absolute);
    let mut suffix: Vec<OsString> = Vec::new();
    let mut current = absolute.as_path();
    loop {
        if let Some(name) = current.file_name() {
            suffix.push(name.to_os_string());
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if let Ok(mut base) = fs::canonicalize(parent) {
            for component in suffix.iter().rev() {
                base.push(component);
            }
            return lexical_normalize(&base);
        }
        current = parent;
    }
    lexical_normalize(&absolute)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Write a private key with owner-only permissions (`0600` on Unix).
pub fn write_private_key(path: &Path, encoded: &str) -> Result<(), CliError> {
    write_key(path, encoded, 0o600)
}

/// Write a public key readable by others (`0644` on Unix).
pub fn write_public_key(path: &Path, encoded: &str) -> Result<(), CliError> {
    write_key(path, encoded, 0o644)
}

fn write_key(path: &Path, encoded: &str, unix_mode: u32) -> Result<(), CliError> {
    reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::KeyWrite {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    let (mut file, temp_path) =
        create_temp_file(path, unix_mode).map_err(|source| CliError::KeyWrite {
            path: path.to_path_buf(),
            source,
        })?;
    let result = write_and_replace(&mut file, &temp_path, path, encoded, unix_mode);
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result.map_err(|source| CliError::KeyWrite {
        path: path.to_path_buf(),
        source,
    })
}

fn reject_symlink(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(CliError::KeyWrite {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write a key through a symlink",
            ),
        }),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::KeyWrite {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn create_temp_file(path: &Path, unix_mode: u32) -> io::Result<(File, PathBuf)> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("key");
    for _ in 0..16 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{name}.tmp.{}.{counter}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(unix_mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        match options.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temporary key file",
    ))
}

fn write_and_replace(
    file: &mut File,
    temp_path: &Path,
    path: &Path,
    encoded: &str,
    unix_mode: u32,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(unix_mode))?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    file.write_all(encoded.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(temp_path, path)
}

/// Load and parse a raw base64 Ed25519 private key.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let source = fs::read_to_string(path).map_err(|source| CliError::KeyRead {
        path: path.to_path_buf(),
        source,
    })?;
    let bytes = decode_key(path, source.trim(), "private").map_err(|message| {
        CliError::InvalidPrivateKey {
            path: path.to_path_buf(),
            message,
        }
    })?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Load and parse a raw base64 Ed25519 public key.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey, CliError> {
    let source = fs::read_to_string(path).map_err(|source| CliError::KeyRead {
        path: path.to_path_buf(),
        source,
    })?;
    let bytes = decode_key(path, source.trim(), "public").map_err(|message| {
        CliError::InvalidPublicKey {
            path: path.to_path_buf(),
            message,
        }
    })?;
    VerifyingKey::from_bytes(&bytes).map_err(|error| CliError::InvalidPublicKey {
        path: path.to_path_buf(),
        message: format!("not a valid Ed25519 public key: {error}"),
    })
}

fn decode_key(path: &Path, encoded: &str, kind: &str) -> Result<[u8; KEY_LEN], String> {
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|error| format!("not valid base64 for an Ed25519 {kind} key: {error}"))?;
    let actual = decoded.len();
    let bytes: [u8; KEY_LEN] = decoded.try_into().map_err(|_| {
        format!(
            "expected a {KEY_LEN}-byte raw Ed25519 {kind} key, found {actual} byte(s) in `{}`",
            path.display()
        )
    })?;
    Ok(bytes)
}

/// Sign `payload` and return the raw Ed25519 signature as base64.
pub fn sign(signing_key: &SigningKey, payload: &[u8]) -> String {
    STANDARD.encode(signing_key.sign(payload).to_bytes())
}

/// Verify a base64 Ed25519 signature over `payload`.
pub fn verify_signature(
    verifying_key: &VerifyingKey,
    payload: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let decoded = STANDARD
        .decode(signature_b64.trim())
        .map_err(|error| format!("signature is not valid base64: {error}"))?;
    if decoded.len() != SIGNATURE_LEN {
        return Err(format!(
            "signature must be {SIGNATURE_LEN} bytes, found {}",
            decoded.len()
        ));
    }
    let signature = Signature::from_slice(&decoded)
        .map_err(|error| format!("malformed Ed25519 signature: {error}"))?;
    verifying_key
        .verify_strict(payload, &signature)
        .map_err(|_| {
            "Ed25519 signature verification failed; the bundle payload or signature was tampered with"
                .to_owned()
        })
}

/// Return the `sha256:<hex>` fingerprint of a public key.
pub fn fingerprint(verifying_key: &VerifyingKey) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(verifying_key.to_bytes()))
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{CliError, ensure_distinct_paths};

    #[test]
    fn equivalent_key_paths_are_rejected() {
        assert!(matches!(
            ensure_distinct_paths(
                Path::new("keys/private.key"),
                Path::new("keys/../keys/private.key")
            ),
            Err(CliError::KeyPathCollision { .. })
        ));
    }

    #[test]
    fn distinct_key_paths_are_accepted() {
        assert!(
            ensure_distinct_paths(Path::new("keys/private.key"), Path::new("keys/public.key"))
                .is_ok()
        );
    }
}
