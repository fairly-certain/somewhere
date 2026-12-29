//! OpenSSH `SSHSIG` parsing, verification, signing, fingerprint validation, and dev key handling.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest as _, Sha256};
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use zeroize::Zeroizing;

const DEV_SIGNER_FINGERPRINT_PREFIX: &str = "SHA256:";
const DEV_SIGNER_FINGERPRINT_LEN: usize = 43;
const MAX_DEV_SIGNING_KEY_BYTES: usize = 64 * 1024;

/// Decoded OpenSSH `SSHSIG` signature envelope.
#[derive(Debug, Clone)]
pub struct ParsedSshSig {
    /// Raw verified `ssh_key::SshSig`.
    pub inner: SshSig,
    /// Public key embedded in the signature envelope.
    pub public_key: PublicKey,
    /// Signature namespace (e.g. `sw-release`, `sw-dev-release`, `sw-suite-catalog`).
    pub namespace: String,
    /// Hash algorithm name (`"sha256"` or `"sha512"`).
    pub hash_algorithm: String,
}

impl ParsedSshSig {
    /// Verifies the signature against `message` and ensures `expected_key` matches the embedded key.
    pub fn verify(&self, message: &[u8], expected_key: &PublicKey) -> CliResult<()> {
        if expected_key.key_data() != self.public_key.key_data() {
            return Err(CliError::new(
                "SW_UPDATE_SIGNATURE_INVALID",
                "signature public key does not match trusted key",
            ));
        }
        expected_key
            .verify(&self.namespace, message, &self.inner)
            .map_err(|e| {
                CliError::new(
                    "SW_UPDATE_SIGNATURE_INVALID",
                    "release manifest signature verification failed",
                )
                .with_cause(e)
            })
    }
}

/// Parses an OpenSSH `SSHSIG` PEM block and enforces `expected_namespace`.
pub fn parse_sshsig(pem: &[u8], expected_namespace: &str) -> CliResult<ParsedSshSig> {
    let parsed = parse_sshsig_any_namespace(pem)?;
    if parsed.namespace != expected_namespace {
        return Err(CliError::new(
            "SW_UPDATE_SIGNATURE_NAMESPACE",
            format!(
                "release signature namespace {:?} does not match {:?}",
                parsed.namespace, expected_namespace
            ),
        ));
    }
    Ok(parsed)
}

/// Parses an OpenSSH `SSHSIG` PEM block without restricting its namespace.
pub fn parse_sshsig_any_namespace(pem: &[u8]) -> CliResult<ParsedSshSig> {
    let text = std::str::from_utf8(pem).map_err(|e| {
        CliError::new(
            "SW_UPDATE_SIGNATURE_INVALID",
            "release signature is not valid UTF-8 PEM",
        )
        .with_cause(e)
    })?;
    let sig = SshSig::from_pem(text).map_err(|e| {
        CliError::new(
            "SW_UPDATE_SIGNATURE_INVALID",
            "release signature is not a valid OpenSSH SSHSIG PEM block",
        )
        .with_cause(e)
    })?;
    if sig.version() != 1 {
        return Err(CliError::new(
            "SW_UPDATE_SIGNATURE_INVALID",
            format!("unsupported SSHSIG version {}", sig.version()),
        ));
    }
    let hash_algorithm = match sig.hash_alg() {
        HashAlg::Sha256 => "sha256".to_owned(),
        HashAlg::Sha512 => "sha512".to_owned(),
        other => {
            return Err(CliError::new(
                "SW_UPDATE_SIGNATURE_INVALID",
                format!("unsupported SSHSIG hash algorithm {other:?}"),
            ));
        }
    };
    let public_key = PublicKey::from(sig.public_key().clone());
    let namespace = sig.namespace().to_owned();
    Ok(ParsedSshSig {
        inner: sig,
        public_key,
        namespace,
        hash_algorithm,
    })
}

/// Generates a fresh Ed25519 OpenSSH [`PrivateKey`] using OS entropy (`/dev/urandom`).
pub fn generate_ed25519_key() -> CliResult<PrivateKey> {
    let mut seed = Zeroizing::new([0u8; Ed25519PrivateKey::BYTE_SIZE]);
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(seed.as_mut()))
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_DEV_KEY_INVALID",
                "cannot read OS entropy for Ed25519 key generation",
            )
            .with_cause(e)
        })?;
    let priv_key = Ed25519PrivateKey::from_bytes(&seed);
    let keypair = Ed25519Keypair::from(priv_key);
    Ok(PrivateKey::from(keypair))
}

/// Signs `message` under `namespace` with an OpenSSH Ed25519 private key PEM, returning an
/// `SSH SIGNATURE` PEM block. Private key bytes are scrubbed with `zeroize::Zeroizing`.
pub fn sign_sshsig(private_key_pem: &[u8], namespace: &str, message: &[u8]) -> CliResult<Vec<u8>> {
    if namespace.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_SIGN_FAILED",
            "signature namespace is required",
        ));
    }
    let key_bytes = Zeroizing::new(private_key_pem.to_vec());
    let key = PrivateKey::from_openssh(key_bytes.as_slice()).map_err(|e| {
        CliError::new("SW_UPDATE_SIGN_FAILED", "cannot parse signing key").with_cause(e)
    })?;
    let sig = key.sign(namespace, HashAlg::Sha512, message).map_err(|e| {
        CliError::new("SW_UPDATE_SIGN_FAILED", "failed to sign release manifest").with_cause(e)
    })?;
    let pem = sig.to_pem(LineEnding::LF).map_err(|e| {
        CliError::new("SW_UPDATE_SIGN_FAILED", "failed to encode SSHSIG PEM").with_cause(e)
    })?;
    Ok(pem.into_bytes())
}

/// Computes the OpenSSH SHA-256 fingerprint `"SHA256:<43-char-unpadded-base64>"`.
pub fn key_fingerprint_sha256(pub_key: &PublicKey) -> String {
    match pub_key.to_bytes() {
        Ok(blob) => format!(
            "{DEV_SIGNER_FINGERPRINT_PREFIX}{}",
            STANDARD_NO_PAD.encode(Sha256::digest(&blob))
        ),
        Err(_) => pub_key.fingerprint(HashAlg::Sha256).to_string(),
    }
}

/// Validates exact OpenSSH SHA-256 fingerprint format: `"SHA256:"` plus 43 unpadded base64 chars.
pub fn validate_dev_signer_fingerprint(fp: &str) -> CliResult<()> {
    let Some(encoded) = fp.strip_prefix(DEV_SIGNER_FINGERPRINT_PREFIX) else {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!(
                "dev signer fingerprint {fp:?} must start with {DEV_SIGNER_FINGERPRINT_PREFIX:?}"
            ),
        ));
    };
    if encoded.len() != DEV_SIGNER_FINGERPRINT_LEN
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!(
                "dev signer fingerprint {fp:?} must be {DEV_SIGNER_FINGERPRINT_PREFIX} followed by {DEV_SIGNER_FINGERPRINT_LEN} base64 chars"
            ),
        ));
    }
    let decoded = STANDARD_NO_PAD.decode(encoded).map_err(|e| {
        CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!("dev signer fingerprint {fp:?} does not decode to a 32-byte SHA-256 digest"),
        )
        .with_cause(e)
    })?;
    if decoded.len() != 32 {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!("dev signer fingerprint {fp:?} does not decode to a 32-byte SHA-256 digest"),
        ));
    }
    Ok(())
}

/// Loads an Ed25519 OpenSSH private key from `path` (scrubbing key bytes after return), or
/// generates and persists one (`0600` key, `0700` dir, `0644` `.pub`) if missing.
pub fn load_or_create_dev_signing_key(path: &Path) -> CliResult<(Zeroizing<Vec<u8>>, String)> {
    if path.as_os_str().is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            "dev signing key path is empty",
        ));
    }
    reject_symlink_key_path(path)?;
    match open_regular_nofollow(path) {
        Ok(file) => {
            validate_existing_key_perms(path, &file)?;
            let mut data = Zeroizing::new(Vec::new());
            file.take((MAX_DEV_SIGNING_KEY_BYTES as u64) + 1)
                .read_to_end(&mut data)
                .map_err(|e| {
                    CliError::new(
                        "SW_UPDATE_DEV_KEY_INVALID",
                        format!("cannot read dev signing key {}", path.display()),
                    )
                    .with_cause(e)
                })?;
            if data.len() > MAX_DEV_SIGNING_KEY_BYTES {
                return Err(CliError::new(
                    "SW_UPDATE_DEV_KEY_INVALID",
                    format!(
                        "dev signing key {} exceeds {MAX_DEV_SIGNING_KEY_BYTES} bytes",
                        path.display()
                    ),
                ));
            }
            let key = PrivateKey::from_openssh(data.as_slice()).map_err(|e| {
                CliError::new(
                    "SW_UPDATE_DEV_KEY_INVALID",
                    format!("cannot parse dev signing key {}", path.display()),
                )
                .with_cause(e)
            })?;
            if key.algorithm() != Algorithm::Ed25519 {
                return Err(CliError::new(
                    "SW_UPDATE_DEV_KEY_INVALID",
                    format!(
                        "dev signing key {} must be Ed25519 (got {})",
                        path.display(),
                        key.algorithm()
                    ),
                ));
            }
            let fp = key_fingerprint_sha256(key.public_key());
            return Ok((data, fp));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_DEV_KEY_INVALID",
                format!("refusing dev signing key {}", path.display()),
            )
            .with_cause(e));
        }
    }

    let pub_path = path.with_file_name(format!(
        "{}.pub",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("key")
    ));
    if let Ok(meta) = fs::symlink_metadata(&pub_path)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!(
                "refusing symlinked dev signing public key {}",
                pub_path.display()
            ),
        ));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    sw_client_cli_core::fs::ensure_dir(parent, 0o700)?;
    reject_symlink_key_path(path)?;
    validate_key_dir_perms(parent)?;

    let key = generate_ed25519_key()?;
    let priv_pem = Zeroizing::new(
        key.to_openssh(LineEnding::LF)
            .map_err(|e| {
                CliError::new("SW_UPDATE_DEV_KEY_INVALID", "cannot marshal OpenSSH key")
                    .with_cause(e)
            })?
            .as_bytes()
            .to_vec(),
    );
    let pub_line = format!(
        "{}\n",
        key.public_key().to_openssh().map_err(|e| {
            CliError::new(
                "SW_UPDATE_DEV_KEY_INVALID",
                "cannot marshal OpenSSH public key",
            )
            .with_cause(e)
        })?
    );
    write_atomic(path, priv_pem.as_slice(), 0o600, 0o700)?;
    write_atomic(&pub_path, pub_line.as_bytes(), 0o644, 0o700)?;
    let fp = key_fingerprint_sha256(key.public_key());
    Ok((priv_pem, fp))
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, rustix::fs::Mode::empty())
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn validate_key_dir_perms(parent: &Path) -> CliResult<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = fs::symlink_metadata(parent).map_err(|e| {
        CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!("stat {}", parent.display()),
        )
        .with_cause(e)
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!(
                "refusing invalid dev signing key directory {}",
                parent.display()
            ),
        ));
    }
    let perm = meta.permissions().mode() & 0o777;
    if perm & 0o077 != 0 {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!(
                "dev signing key directory {} has mode {perm:04o}; expected 0700",
                parent.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_existing_key_perms(path: &Path, file: &File) -> CliResult<()> {
    use std::os::unix::fs::PermissionsExt as _;
    validate_key_dir_perms(path.parent().unwrap_or_else(|| Path::new(".")))?;
    let perm = file
        .metadata()
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_DEV_KEY_INVALID",
                format!("stat {}", path.display()),
            )
            .with_cause(e)
        })?
        .permissions()
        .mode()
        & 0o777;
    if perm & 0o077 != 0 {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!(
                "dev signing key {} has mode {perm:04o}; expected 0600",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn reject_symlink_key_path(path: &Path) -> CliResult<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!(
                "refusing symlinked or non-regular dev signing key {}",
                path.display()
            ),
        ));
    }
    if let Some(parent) = path.parent() {
        reject_symlink_dir(parent, "parent directory")?;
        if parent.file_name().and_then(|s| s.to_str()) == Some("somewhere")
            && let Some(cfg_dir) = parent.parent()
        {
            reject_symlink_dir(cfg_dir, "managed config directory")?;
        }
    }
    Ok(())
}

fn reject_symlink_dir(dir: &Path, label: &str) -> CliResult<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!("refusing invalid dev signing key {label} {}", dir.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::new(
            "SW_UPDATE_DEV_KEY_INVALID",
            format!("cannot inspect dev signing key {label} {}", dir.display()),
        )
        .with_cause(e)),
    }
}
