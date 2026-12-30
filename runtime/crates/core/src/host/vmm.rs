//! Embedded Firecracker VMM catalog and SHA-256 verification (`runtime/internal/runtimevmm`).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{CoreError, CoreResult};
use crate::fs;

/// Embedded approved upstream Firecracker release catalog.
pub const RELEASES_JSON: &str = include_str!("../../assets/releases.json");

const REQUIRED_MEMBERS: &[&str] = &[
    "firecracker",
    "jailer",
    "LICENSE",
    "NOTICE",
    "THIRD-PARTY",
    "SHA256SUMS",
    "release.tgz",
];

/// Upstream Firecracker archive pin (`runtimevmm.Archive`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub url: String,
    pub sha256: String,
    pub bytes: i64,
}

/// One member file inside an approved VMM release (`runtimevmm.File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmmFile {
    pub path: String,
    pub archive_path: String,
    pub sha256: String,
    pub bytes: i64,
    pub executable: bool,
}

/// Approved Firecracker release definition (`runtimevmm.Release`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: u32,
    pub kind: String,
    pub version: String,
    pub architecture: String,
    pub archive: Archive,
    pub files: Vec<VmmFile>,
}

/// Top-level release catalog (`runtimevmm.catalog`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: u32,
    pub current: String,
    pub releases: Vec<Release>,
}

/// Verification report (`runtimevmm.Report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmReport {
    pub manifest_sha256: String,
    pub version: String,
    pub architecture: String,
    pub publisher: String,
    pub integrity_verified: bool,
    pub boot_tested: bool,
}

fn version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+$")
            .unwrap_or_else(|err| unreachable!("static regex: {err}"))
    })
}

fn digest_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-f0-9]{64}$").unwrap_or_else(|err| unreachable!("static regex: {err}"))
    })
}

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
            .unwrap_or_else(|err| unreachable!("static regex: {err}"))
    })
}

/// Parses and validates the embedded `releases.json` catalog.
pub fn read_catalog() -> CoreResult<Catalog> {
    let catalog: Catalog = serde_json::from_str(RELEASES_JSON)?;
    validate_catalog(&catalog)?;
    Ok(catalog)
}

/// Validates a parsed VMM catalog.
pub fn validate_catalog(catalog: &Catalog) -> CoreResult<()> {
    if catalog.schema != 1 || !version_re().is_match(&catalog.current) {
        return Err(CoreError::invalid(
            "SW_VMM_CATALOG_INVALID",
            "unsupported host executable catalog",
        ));
    }
    let mut seen = BTreeSet::new();
    for release in &catalog.releases {
        release.validate()?;
        let key = format!("{}/{}", release.architecture, release.version);
        if !seen.insert(key) {
            return Err(CoreError::invalid(
                "SW_VMM_CATALOG_DUPLICATE",
                "duplicate approved VMM release",
            ));
        }
    }
    for arch in ["amd64", "arm64"] {
        let _ = find_release(catalog, arch, &catalog.current)?;
    }
    Ok(())
}

/// Returns the current approved release for `architecture` (`"amd64"` or `"arm64"`).
pub fn current_release(architecture: &str) -> CoreResult<Release> {
    let catalog = read_catalog()?;
    find_release(&catalog, architecture, &catalog.current)
}

/// Returns a specific approved release for `architecture` and `version`.
pub fn approved_release(architecture: &str, version: &str) -> CoreResult<Release> {
    let catalog = read_catalog()?;
    find_release(&catalog, architecture, version)
}

/// Looks up an approved release matching a canonical manifest SHA-256.
pub fn approved_manifest(sha256: &str) -> CoreResult<Release> {
    let catalog = read_catalog()?;
    for release in catalog.releases {
        if release.manifest_sha256()? == sha256 {
            return Ok(release);
        }
    }
    Err(CoreError::invalid(
        "SW_VMM_MANIFEST_UNAPPROVED",
        "host executable manifest is not in the approved catalog",
    ))
}

fn find_release(catalog: &Catalog, architecture: &str, version: &str) -> CoreResult<Release> {
    catalog
        .releases
        .iter()
        .find(|r| r.architecture == architecture && r.version == version)
        .cloned()
        .ok_or_else(|| {
            CoreError::invalid(
                "SW_VMM_RELEASE_MISSING",
                format!(
                    "host release {version} for {architecture} is not in the approved Firecracker catalog"
                ),
            )
        })
}

impl Release {
    /// Validates release invariants, pinned upstream URL, and required members.
    pub fn validate(&self) -> CoreResult<()> {
        let cpu = match self.architecture.as_str() {
            "amd64" => "x86_64",
            "arm64" => "aarch64",
            other => {
                return Err(CoreError::invalid(
                    "SW_VMM_ARCH_INVALID",
                    format!("unsupported VMM architecture {other}"),
                ));
            }
        };
        if self.schema != 1
            || self.kind != "forge-vmm-release"
            || !version_re().is_match(&self.version)
            || !digest_re().is_match(&self.archive.sha256)
            || self.archive.bytes <= 0
            || self.archive.bytes > (32 << 20)
        {
            return Err(CoreError::invalid(
                "SW_VMM_RELEASE_INVALID",
                "invalid approved VMM release",
            ));
        }
        let expected_url = format!(
            "https://github.com/firecracker-microvm/firecracker/releases/download/v{}/firecracker-v{}-{cpu}.tgz",
            self.version, self.version
        );
        if self.archive.url != expected_url {
            return Err(CoreError::invalid(
                "SW_VMM_URL_INVALID",
                "VMM download must use the pinned upstream release URL",
            ));
        }
        let prefix = format!("release-v{}-{cpu}/", self.version);
        let mut seen = BTreeSet::new();
        for file in &self.files {
            if !name_re().is_match(&file.path)
                || !digest_re().is_match(&file.sha256)
                || file.bytes <= 0
                || file.bytes > (32 << 20)
                || !seen.insert(file.path.as_str())
            {
                return Err(CoreError::invalid(
                    "SW_VMM_MEMBER_INVALID",
                    format!("invalid approved VMM member {}", file.path),
                ));
            }
            let executable = file.path == "firecracker" || file.path == "jailer";
            if file.executable != executable {
                return Err(CoreError::invalid(
                    "SW_VMM_EXECUTABLE_MISMATCH",
                    format!("unexpected executable role for {}", file.path),
                ));
            }
            if file.path == "release.tgz" {
                if !file.archive_path.is_empty()
                    || file.sha256 != self.archive.sha256
                    || file.bytes != self.archive.bytes
                {
                    return Err(CoreError::invalid(
                        "SW_VMM_ARCHIVE_MISMATCH",
                        "VMM archive provenance differs from its source pin",
                    ));
                }
            } else {
                let expected = if executable {
                    format!("{prefix}{}-v{}-{cpu}", file.path, self.version)
                } else {
                    format!("{prefix}{}", file.path)
                };
                if file.archive_path != expected {
                    return Err(CoreError::invalid(
                        "SW_VMM_MEMBER_PATH",
                        format!("VMM member {} path differs from its release", file.path),
                    ));
                }
            }
        }
        for name in REQUIRED_MEMBERS {
            if !seen.contains(name) {
                return Err(CoreError::invalid(
                    "SW_VMM_MEMBER_MISSING",
                    format!("required VMM member {name} is absent"),
                ));
            }
        }
        Ok(())
    }

    /// Returns the canonical pretty-printed manifest JSON bytes (with trailing newline).
    pub fn manifest_bytes(&self) -> CoreResult<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Returns the lowercase hex SHA-256 of the canonical manifest bytes.
    pub fn manifest_sha256(&self) -> CoreResult<String> {
        Ok(fs::sha256_hex(&self.manifest_bytes()?))
    }

    /// Finds a file entry by name.
    pub fn file(&self, name: &str) -> Option<&VmmFile> {
        self.files.iter().find(|f| f.path == name)
    }
}

/// Parses and validates a `vmm.json` manifest against the embedded approved catalog.
pub fn parse_manifest(data: &[u8]) -> CoreResult<Release> {
    if data.len() > (1 << 20) {
        return Err(CoreError::invalid(
            "SW_VMM_MANIFEST_TOO_LARGE",
            "VMM manifest exceeds its size limit",
        ));
    }
    let requested: Release = serde_json::from_slice(data)?;
    let approved = approved_release(&requested.architecture, &requested.version)?;
    let expected = approved.manifest_bytes()?;
    if data != expected.as_slice() {
        return Err(CoreError::invalid(
            "SW_VMM_MANIFEST_DIFFERS",
            "host executable manifest differs from the approved catalog",
        ));
    }
    Ok(approved)
}

/// Verifies every member file inside `dir` against its approved size and SHA-256.
pub fn verify_bundle_dir(dir: &Path) -> CoreResult<VmmReport> {
    let manifest_bytes = fs::strictfile::read_strict_file(dir, "vmm.json", 1 << 20, None)?;
    let release = parse_manifest(&manifest_bytes)?;
    for member in &release.files {
        verify_member_file(&dir.join(&member.path), member)?;
    }
    Ok(VmmReport {
        manifest_sha256: fs::sha256_hex(&manifest_bytes),
        version: release.version,
        architecture: release.architecture,
        publisher: "embedded-upstream-catalog".to_owned(),
        integrity_verified: true,
        boot_tested: false,
    })
}

/// Verifies a single file on disk against its expected size and SHA-256 digest.
pub fn verify_member_file(path: &Path, expected: &VmmFile) -> CoreResult<()> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| CoreError::fs("SW_VMM_STAT", format!("lstat {}: {err}", path.display())))?;
    if !meta.is_file() {
        return Err(CoreError::invalid(
            "SW_VMM_NOT_REGULAR",
            format!("VMM member {} must be a regular file", expected.path),
        ));
    }
    let mut file =
        File::open(path).map_err(|err| CoreError::io(format!("open {}", path.display()), err))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut count = 0i64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| CoreError::io(format!("read {}", path.display()), err))?;
        if n == 0 {
            break;
        }
        count = count.saturating_add(n as i64);
        if count > expected.bytes {
            return Err(CoreError::invalid(
                "SW_VMM_SIZE_MISMATCH",
                format!("{} exceeds its approved size", expected.path),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = digest_to_hex(hasher.finalize().as_slice());
    if count != expected.bytes || actual_hex != expected.sha256 {
        return Err(CoreError::invalid(
            "SW_VMM_DIGEST_MISMATCH",
            format!(
                "{} differs from its approved size or SHA-256",
                expected.path
            ),
        ));
    }
    Ok(())
}

/// Returns the SHA-256 of a `release.tgz` gzip stream header check + full archive verification.
pub fn verify_gzip_archive(
    path: &Path,
    expected_bytes: i64,
    expected_sha256: &str,
) -> CoreResult<()> {
    let expected = VmmFile {
        path: "release.tgz".to_owned(),
        archive_path: String::new(),
        sha256: expected_sha256.to_owned(),
        bytes: expected_bytes,
        executable: false,
    };
    verify_member_file(path, &expected)?;
    let file =
        File::open(path).map_err(|err| CoreError::io(format!("open {}", path.display()), err))?;
    let mut gz = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(&mut gz);
    let _ = archive
        .entries()
        .map_err(|err| CoreError::invalid("SW_VMM_ARCHIVE_INVALID", format!("tar header: {err}")))?
        .count();
    Ok(())
}

fn digest_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
