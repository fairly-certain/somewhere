//! Structured output formatting, build identity, and embedded Linux installer assets.

use std::io::Write;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::Serialize;
use sw_machined_core::fs::sha256_hex;
use sw_machined_core::protocol::Status;

/// Embedded identity marker inspected offline by the updater when verifying release binaries.
pub(crate) const RELEASE_IDENTITY_MARKER: &[u8] = b"\0SW_RELEASE_IDENTITY:v1:sw-machined\0";

/// Embedded Linux host runtime installer script.
pub(crate) const EMBEDDED_INSTALL_RUNTIME_LINUX: &[u8] =
    include_bytes!("../../../../clients/assets/host/install-runtime-linux.sh");

/// Embedded Ubuntu 24.04 prerequisite verification/installation script.
pub(crate) const EMBEDDED_PREREQUISITES_LINUX: &[u8] =
    include_bytes!("../../../../clients/assets/host/prerequisites-linux.sh");

/// Supported output formats matching Go `runtimecli`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OutputFormat {
    #[default]
    Table,
    Json,
    Yaml,
    Quiet,
}

impl OutputFormat {
    /// Returns true for JSON and YAML structured serialization.
    pub(crate) fn is_structured(self) -> bool {
        matches!(self, Self::Json | Self::Yaml)
    }
}

impl FromStr for OutputFormat {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "table" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            "quiet" => Ok(Self::Quiet),
            other => bail!("unsupported output format {other:?}; expected table|json|yaml|quiet"),
        }
    }
}

/// Build identity JSON/YAML schema matching `clients/cli-core::version::VersionInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VersionInfo {
    pub(crate) product: String,
    pub(crate) command: String,
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) build_date: String,
    pub(crate) go_version: String,
    pub(crate) os: String,
    pub(crate) arch: String,
}

impl VersionInfo {
    /// Returns this binary's compile-time build identity.
    pub(crate) fn current() -> Self {
        std::hint::black_box(RELEASE_IDENTITY_MARKER.as_ptr());
        let os = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        Self {
            product: "somewhere".to_owned(),
            command: "somewhere".to_owned(),
            version: option_env!("SOMEWHERE_VERSION").unwrap_or("dev").to_owned(),
            commit: option_env!("SOMEWHERE_COMMIT").unwrap_or("none").to_owned(),
            build_date: option_env!("SOMEWHERE_BUILD_DATE")
                .unwrap_or("unknown")
                .to_owned(),
            go_version: option_env!("SOMEWHERE_RUSTC_VERSION")
                .unwrap_or("rust")
                .to_owned(),
            os: os.to_owned(),
            arch: arch.to_owned(),
        }
    }
}

/// Payload for `sw-machined host runtime release-info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReleaseInfo {
    pub(crate) version: VersionInfo,
    pub(crate) runtime: Status,
    pub(crate) installer_sha256: String,
    pub(crate) prerequisites_sha256: String,
}

impl ReleaseInfo {
    /// Builds `ReleaseInfo` purely from embedded constants without host access.
    pub(crate) fn current() -> Self {
        Self {
            version: VersionInfo::current(),
            runtime: sw_machined_core::protocol::release_status(),
            installer_sha256: sha256_hex(EMBEDDED_INSTALL_RUNTIME_LINUX),
            prerequisites_sha256: sha256_hex(EMBEDDED_PREREQUISITES_LINUX),
        }
    }
}

/// Writes a single line to `out`.
pub(crate) fn write_line<W: Write + ?Sized>(out: &mut W, text: &str) -> Result<()> {
    writeln!(out, "{text}")?;
    Ok(())
}

/// Writes `value` formatted as JSON or YAML (falling back to pretty JSON for Table/Quiet).
pub(crate) fn write_structured<W: Write + ?Sized, T: Serialize>(
    out: &mut W,
    format: OutputFormat,
    value: &T,
) -> Result<()> {
    match format {
        OutputFormat::Yaml => {
            let text = serde_saphyr::to_string(value)?;
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
        }
        OutputFormat::Json | OutputFormat::Table | OutputFormat::Quiet => {
            serde_json::to_writer_pretty(&mut *out, value)?;
            out.write_all(b"\n")?;
        }
    }
    Ok(())
}
