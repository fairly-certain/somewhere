//! Archive extraction, SHA-256 hashing, and ELF/Mach-O binary verification.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::Path;

use flate2::read::GzDecoder;
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::error::{CliError, CliResult};
use tar::Archive;

use crate::manifest::{MAX_COMPONENT_BINARY_BYTES, hex_lower, is_valid_sha256_hex};

/// Returns `<component>_<os>_<arch>.tar.gz`.
pub fn component_archive_name(component: &str, platform: &str) -> String {
    format!("{component}_{}.tar.gz", platform.replace('-', "_"))
}

/// Computes lowercase hex SHA-256 and byte length of `path`.
pub fn file_sha256_and_size(path: &Path) -> CliResult<(String, i64)> {
    let mut file = File::open(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ASSET_MISSING",
            format!("cannot open {}", path.display()),
        )
        .with_cause(e)
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: i64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            CliError::new(
                "SW_UPDATE_CHECKSUM_FAILED",
                format!("cannot hash {}", path.display()),
            )
            .with_cause(e)
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
    }
    Ok((hex_lower(&hasher.finalize()), total))
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// Verifies `path`'s SHA-256 matches `want_hex`.
pub fn verify_file_digest(path: &Path, want_hex: &str, label: &str) -> CliResult<()> {
    let (got, _) = file_sha256_and_size(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ASSET_MISSING",
            format!("release asset {label} is missing"),
        )
        .with_cause(e)
    })?;
    if !is_valid_sha256_hex(want_hex) || got != want_hex {
        return Err(CliError::new(
            "SW_UPDATE_CHECKSUM_MISMATCH",
            format!("checksum verification failed for {label}"),
        ));
    }
    Ok(())
}

/// Extracts the single regular `component` entry from a `.tar.gz` archive to `destination`.
pub fn extract_component(archive: &Path, component: &str, destination: &Path) -> CliResult<()> {
    let file = File::open(archive).map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").with_cause(e)
    })?;
    let mut tar = Archive::new(GzDecoder::new(file));
    let mut found = false;
    for entry_res in tar.entries().map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
    })? {
        let mut entry = entry_res.map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
        })?;
        let name = entry
            .path()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_default();
        if name != component || !entry.header().entry_type().is_file() || found {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("release archive must contain exactly one {component} binary"),
            ));
        }
        let size = entry.header().size().unwrap_or(0);
        if size == 0 || size > MAX_COMPONENT_BINARY_BYTES {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "invalid binary size",
            ));
        }
        let parent = destination.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| CliError::new("SW_UPDATE_INSTALL_FAILED", "mkdir failed").with_cause(e))?;
        let mut out = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
            CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot create extracted binary")
                .with_cause(e)
        })?;
        io::copy(&mut (&mut entry).take(size), &mut out).map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot extract binary").with_cause(e)
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(out.path(), fs::Permissions::from_mode(0o755));
        }
        out.persist_noclobber(destination).map_err(|e| {
            CliError::new(
                "SW_UPDATE_INSTALL_FAILED",
                "cannot persist extracted binary",
            )
            .with_cause(e.error)
        })?;
        found = true;
    }
    if !found {
        return Err(CliError::new(
            "SW_UPDATE_ARCHIVE_INVALID",
            format!("release archive does not contain {component}"),
        ));
    }
    Ok(())
}

/// Computes `(sha256_hex, size)` of the single `component` entry inside a `.tar.gz` archive.
pub fn archive_component_digest_and_size(
    archive: &Path,
    component: &str,
) -> CliResult<(String, i64)> {
    let file = File::open(archive).map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot open release archive").with_cause(e)
    })?;
    let mut tar = Archive::new(GzDecoder::new(file));
    let mut found: Option<(String, i64)> = None;
    for entry_res in tar.entries().map_err(|e| {
        CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
    })? {
        let mut entry = entry_res.map_err(|e| {
            CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot read release archive").with_cause(e)
        })?;
        let name = entry
            .path()
            .ok()
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_default();
        if name != component || !entry.header().entry_type().is_file() || found.is_some() {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("release archive must contain exactly one {component} binary"),
            ));
        }
        let size = entry.header().size().unwrap_or(0);
        if size == 0 || size > MAX_COMPONENT_BINARY_BYTES {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "invalid binary size",
            ));
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        let mut limited = (&mut entry).take(size);
        loop {
            let n = limited.read(&mut buf).map_err(|e| {
                CliError::new("SW_UPDATE_ARCHIVE_INVALID", "cannot hash archived binary")
                    .with_cause(e)
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        if total != size {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                "truncated archived binary",
            ));
        }
        found = Some((
            hex_lower(&hasher.finalize()),
            i64::try_from(total).unwrap_or(i64::MAX),
        ));
    }
    found.ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_ARCHIVE_INVALID",
            format!("archive missing {component}"),
        )
    })
}

/// Verifies executable format and CPU architecture magic headers for `platform`.
pub fn verify_architecture(path: &Path, platform: &str) -> CliResult<()> {
    let mut header = [0u8; 20];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut header))
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_BINARY_INVALID",
                format!("cannot read {}", path.display()),
            )
            .with_cause(e)
        })?;
    match platform {
        "darwin-arm64" => {
            if n < 8
                || u32::from_le_bytes([header[0], header[1], header[2], header[3]]) != 0xfeed_facf
            {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    "Darwin asset is not Mach-O",
                ));
            }
            if u32::from_le_bytes([header[4], header[5], header[6], header[7]]) != 0x0100_000c {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_MISMATCH",
                    "Darwin asset is not ARM64",
                ));
            }
        }
        "linux-amd64" | "linux-arm64" => {
            if n < 20 || &header[..4] != b"\x7fELF" {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_INVALID",
                    "Linux asset is not ELF",
                ));
            }
            let machine = if header[5] == 2 {
                u16::from_be_bytes([header[18], header[19]])
            } else {
                u16::from_le_bytes([header[18], header[19]])
            };
            let want = if platform == "linux-amd64" {
                62u16
            } else {
                183u16
            };
            if machine != want {
                return Err(CliError::new(
                    "SW_UPDATE_BINARY_MISMATCH",
                    "Linux ELF arch mismatch",
                ));
            }
        }
        _ => {
            return Err(CliError::new(
                "SW_UPDATE_PLATFORM_UNSUPPORTED",
                "unsupported platform",
            ));
        }
    }
    Ok(())
}

/// Verifies a release CLI binary (`somewhere`/`sw`), skipping Go buildinfo for Rust binaries.
pub fn verify_release_binary(path: &Path, platform: &str) -> CliResult<()> {
    verify_architecture(path, platform)
}

/// Verifies a Linux guest control agent (`sw-guestd`).
pub fn verify_release_guest_agent(path: &Path, platform: &str) -> CliResult<()> {
    if platform != "linux-amd64" && platform != "linux-arm64" {
        return Err(CliError::new(
            "SW_AGENT_PLATFORM_UNSUPPORTED",
            "guest control artifacts require Linux amd64 or arm64",
        ));
    }
    verify_architecture(path, platform)
}

/// Verifies any host release component (`somewhere`, `sw`, `sw-guestd`, or companions).
pub fn verify_release_component(path: &Path, platform: &str, component: &str) -> CliResult<()> {
    match component {
        "somewhere" | "sw" => verify_release_binary(path, platform),
        "sw-guestd" => verify_release_guest_agent(path, platform),
        _ => verify_architecture(path, platform),
    }
}
