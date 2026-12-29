//! ELF / Mach-O header and architecture verification for release binaries.

use std::io::Read as _;
use std::path::Path;

use anyhow::{Result, bail};

/// Verification kind for release binary checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinaryKind {
    RuntimeBinary,
    BootstrapReceiver,
    GuestAgent,
}

impl BinaryKind {
    fn label(self) -> &'static str {
        match self {
            Self::RuntimeBinary => "release runtime binary",
            Self::BootstrapReceiver => "bootstrap receiver binary",
            Self::GuestAgent => "release guest agent binary",
        }
    }

    fn linux_only(self) -> bool {
        matches!(self, Self::BootstrapReceiver | Self::GuestAgent)
    }
}

/// Validates that `path` is a regular executable binary whose header matches `platform`.
pub(crate) fn verify_binary(path: &Path, platform: &str, kind: BinaryKind) -> Result<String> {
    let platform = platform.trim();
    if platform.is_empty() {
        bail!(
            "SW_UPDATE_PLATFORM_REQUIRED: {} verification requires --platform",
            kind.label()
        );
    }
    if kind.linux_only() && !matches!(platform, "linux-amd64" | "linux-arm64") {
        bail!(
            "SW_UPDATE_PLATFORM_INVALID: {} requires linux-amd64 or linux-arm64, got {platform}",
            kind.label()
        );
    }
    if !matches!(
        platform,
        "linux-amd64" | "linux-arm64" | "darwin-amd64" | "darwin-arm64"
    ) {
        bail!("SW_UPDATE_PLATFORM_INVALID: unsupported platform {platform}");
    }

    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| anyhow::anyhow!("inspect {} {}: {err}", kind.label(), path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "{} must be a regular file and not a symlink: {}",
            kind.label(),
            path.display()
        );
    }
    if meta.len() < 64 {
        bail!(
            "{} is too small to be a valid executable: {}",
            kind.label(),
            path.display()
        );
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, openat};
        let fd = openat(
            rustix::fs::CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| anyhow::anyhow!("open {} {}: {err}", kind.label(), path.display()))?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|err| anyhow::anyhow!("open {} {}: {err}", kind.label(), path.display()))?;

    let mut header = [0u8; 64];
    file.take(64)
        .read_exact(&mut header)
        .map_err(|err| anyhow::anyhow!("read {} header: {err}", kind.label()))?;

    let detected = detect_platform(&header)?;
    if detected != platform {
        bail!(
            "{} architecture mismatch: expected {platform}, found {detected}",
            kind.label()
        );
    }
    Ok(detected.to_owned())
}

/// Identifies OS/architecture from the first 64 bytes of an ELF or Mach-O binary.
pub(crate) fn detect_platform(header: &[u8]) -> Result<&'static str> {
    if header.len() < 20 {
        bail!("binary header too short");
    }
    // 64-bit little-endian ELF
    if &header[0..4] == b"\x7fELF" {
        let ei_class = header[4];
        let ei_data = header[5];
        if ei_class != 2 || ei_data != 1 {
            bail!("unsupported ELF class/endianness (expected 64-bit little-endian)");
        }
        let e_type = u16::from_le_bytes([header[16], header[17]]);
        if !matches!(e_type, 2 | 3) {
            bail!("ELF file is not an executable or PIE binary (e_type={e_type})");
        }
        let e_machine = u16::from_le_bytes([header[18], header[19]]);
        return match e_machine {
            62 => Ok("linux-amd64"),
            183 => Ok("linux-arm64"),
            other => bail!("unsupported ELF machine architecture: {other}"),
        };
    }
    // 64-bit little-endian Mach-O (MH_MAGIC_64 = 0xFEEDFACF)
    let magic_le = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic_le == 0xfeed_facf {
        let cpu_type = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        return match cpu_type {
            0x0100_0007 => Ok("darwin-amd64"),
            0x0100_000c => Ok("darwin-arm64"),
            other => bail!("unsupported Mach-O CPU type: 0x{other:x}"),
        };
    }
    bail!("unrecognised executable format (expected ELF64 or Mach-O 64-bit)")
}
