//! Runtime image, kernel, and VMM bundle manifests and digest verification
//! (`runtime/internal/runtimeimage`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{CoreError, CoreResult};
use crate::fs;
use crate::host::vmm;

/// Image artifact kind constant (`runtimeimage.ImageKind`).
pub const IMAGE_KIND: &str = "image";

/// Kernel artifact kind constant (`runtimeimage.KernelKind`).
pub const KERNEL_KIND: &str = "kernel";

/// VMM artifact kind constant (`runtimeimage.VMMKind`).
pub const VMM_KIND: &str = "vmm";

/// Artifact kind enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Image,
    Kernel,
    Vmm,
}

impl ArtifactKind {
    /// Returns the canonical manifest filename for this kind.
    pub fn manifest_name(self) -> &'static str {
        match self {
            Self::Image => "image.json",
            Self::Kernel => "kernel.json",
            Self::Vmm => "vmm.json",
        }
    }

    /// Returns the wire kind string (`"image"`, `"kernel"`, `"vmm"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => IMAGE_KIND,
            Self::Kernel => KERNEL_KIND,
            Self::Vmm => VMM_KIND,
        }
    }

    /// Parses a wire kind string.
    pub fn parse(value: &str) -> CoreResult<Self> {
        match value {
            IMAGE_KIND => Ok(Self::Image),
            KERNEL_KIND => Ok(Self::Kernel),
            VMM_KIND => Ok(Self::Vmm),
            other => Err(CoreError::invalid(
                "SW_IMAGE_KIND_INVALID",
                format!("unknown artifact kind {other:?}"),
            )),
        }
    }
}

/// File entry in an artifact manifest (`runtimeimage.File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageFile {
    pub path: String,
    pub sha256: String,
    pub bytes: i64,
}

/// Artifact description (`runtimeimage.Description`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Description {
    pub kind: ArtifactKind,
    pub manifest_sha256: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_version: Option<String>,
    pub files: Vec<ImageFile>,
}

/// Minimal image manifest for digest & member verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifest {
    pub schema: u32,
    pub kind: String,
    pub os: String,
    pub architecture: String,
    pub guest_user: String,
    pub guest_uid: u32,
    pub guest_protocol: u32,
    pub root_device: String,
    pub filesystem_uuid: String,
    pub files: BTreeMap<String, ImageFile>,
}

/// Minimal kernel manifest for digest & member verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelManifest {
    pub schema: u32,
    pub kind: String,
    pub architecture: String,
    pub kernel_release: String,
    pub firecracker_min_version: String,
    pub format: String,
    pub files: BTreeMap<String, ImageFile>,
}

fn digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-f0-9]{64}$").unwrap_or_else(|err| unreachable!("static regex: {err}"))
    })
}

/// Validates a lowercase 64-character hex SHA-256 digest.
pub fn is_valid_sha256(value: &str) -> bool {
    digest_re().is_match(value)
}

/// Returns the stored POSIX file mode for a member of `desc` (host execution only
/// for catalog-approved `firecracker` and `jailer` binaries).
pub fn stored_mode(desc: &Description, name: &str) -> CoreResult<u32> {
    if name == desc.kind.manifest_name() || desc.kind != ArtifactKind::Vmm {
        return Ok(0o400);
    }
    let version = desc.runtime_version.as_deref().ok_or_else(|| {
        CoreError::invalid(
            "SW_VMM_VERSION_MISSING",
            "VMM description lacks runtime_version",
        )
    })?;
    let release = vmm::approved_release(&desc.architecture, version)?;
    let member = release.file(name).ok_or_else(|| {
        CoreError::invalid(
            "SW_VMM_MEMBER_UNKNOWN",
            format!("unknown VMM member {name:?}"),
        )
    })?;
    Ok(if member.executable { 0o555 } else { 0o400 })
}

/// Verifies a local bundle directory's manifest digest and every declared file's size/SHA-256.
pub fn verify_bundle_dir(
    dir: &Path,
    kind: ArtifactKind,
    expected_manifest_sha256: Option<&str>,
) -> CoreResult<Description> {
    let manifest_name = kind.manifest_name();
    let manifest_bytes = fs::strictfile::read_strict_file(dir, manifest_name, 1 << 20, None)?;
    let manifest_sha256 = fs::sha256_hex(&manifest_bytes);
    if let Some(expected) = expected_manifest_sha256
        && manifest_sha256 != expected
    {
        return Err(CoreError::invalid(
            "SW_IMAGE_DIGEST_MISMATCH",
            "artifact manifest SHA-256 differs from expected digest",
        ));
    }
    let desc = match kind {
        ArtifactKind::Image => {
            let m: ImageManifest = serde_json::from_slice(&manifest_bytes)?;
            if m.kind != IMAGE_KIND || m.files.is_empty() {
                return Err(CoreError::invalid(
                    "SW_IMAGE_MANIFEST_INVALID",
                    "invalid image manifest kind or empty files map",
                ));
            }
            let files: Vec<ImageFile> = m.files.into_values().collect();
            verify_declared_files(dir, &files)?;
            Description {
                kind,
                manifest_sha256,
                architecture: m.architecture,
                guest_user: Some(m.guest_user),
                kernel_release: None,
                runtime_version: None,
                files,
            }
        }
        ArtifactKind::Kernel => {
            let m: KernelManifest = serde_json::from_slice(&manifest_bytes)?;
            if m.kind != KERNEL_KIND || m.files.is_empty() {
                return Err(CoreError::invalid(
                    "SW_KERNEL_MANIFEST_INVALID",
                    "invalid kernel manifest kind or empty files map",
                ));
            }
            let files: Vec<ImageFile> = m.files.into_values().collect();
            verify_declared_files(dir, &files)?;
            Description {
                kind,
                manifest_sha256,
                architecture: m.architecture,
                guest_user: None,
                kernel_release: Some(m.kernel_release),
                runtime_version: None,
                files,
            }
        }
        ArtifactKind::Vmm => {
            let report = vmm::verify_bundle_dir(dir)?;
            let release = vmm::approved_release(&report.architecture, &report.version)?;
            Description {
                kind,
                manifest_sha256: report.manifest_sha256,
                architecture: release.architecture,
                guest_user: None,
                kernel_release: None,
                runtime_version: Some(release.version),
                files: release
                    .files
                    .into_iter()
                    .map(|f| ImageFile {
                        path: f.path,
                        sha256: f.sha256,
                        bytes: f.bytes,
                    })
                    .collect(),
            }
        }
    };
    Ok(desc)
}

fn verify_declared_files(dir: &Path, files: &[ImageFile]) -> CoreResult<()> {
    for entry in files {
        fs::strictfile::validate_relative_name(&entry.path)?;
        if !is_valid_sha256(&entry.sha256) || entry.bytes < 0 {
            return Err(CoreError::invalid(
                "SW_IMAGE_ENTRY_INVALID",
                format!("invalid manifest entry for {}", entry.path),
            ));
        }
        let path = dir.join(&entry.path);
        let meta = std::fs::symlink_metadata(&path).map_err(|err| {
            CoreError::fs("SW_IMAGE_STAT", format!("lstat {}: {err}", entry.path))
        })?;
        if !meta.is_file() {
            return Err(CoreError::invalid(
                "SW_IMAGE_NOT_REGULAR",
                format!("{} must be a regular file", entry.path),
            ));
        }
        verify_stream_sha256(&path, entry.bytes, &entry.sha256)?;
    }
    Ok(())
}

/// Streams a file verifying exact byte length and lowercase hex SHA-256.
pub fn verify_stream_sha256(
    path: &Path,
    expected_bytes: i64,
    expected_sha256: &str,
) -> CoreResult<()> {
    let mut file =
        File::open(path).map_err(|err| CoreError::io(format!("open {}", path.display()), err))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0i64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| CoreError::io(format!("read {}", path.display()), err))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as i64);
        if total > expected_bytes {
            return Err(CoreError::invalid(
                "SW_IMAGE_SIZE_MISMATCH",
                format!("{} exceeds declared size", path.display()),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let hex = to_hex(hasher.finalize().as_slice());
    if total != expected_bytes || hex != expected_sha256 {
        return Err(CoreError::invalid(
            "SW_IMAGE_DIGEST_MISMATCH",
            format!("{} differs from declared size or SHA-256", path.display()),
        ));
    }
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
