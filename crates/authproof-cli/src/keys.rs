//! Minimal Ed25519 key generation, raw base64 encoding, signing, and verification.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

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

/// Write a private key with owner-only permissions (`0600` on Unix).
pub fn write_private_key(path: &Path, encoded: &str) -> Result<(), CliError> {
    write_key(path, encoded, 0o600)
}

/// Write a public key readable by others (`0644` on Unix).
pub fn write_public_key(path: &Path, encoded: &str) -> Result<(), CliError> {
    write_key(path, encoded, 0o644)
}

fn write_key(path: &Path, encoded: &str, unix_mode: u32) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::KeyWrite {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(unix_mode);
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    let mut file = options.open(path).map_err(|source| CliError::KeyWrite {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(encoded.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|source| CliError::KeyWrite {
            path: path.to_path_buf(),
            source,
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(unix_mode)).map_err(|source| {
            CliError::KeyWrite {
                path: path.to_path_buf(),
                source,
            }
        })?;
    }
    Ok(())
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
