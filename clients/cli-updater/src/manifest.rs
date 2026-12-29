//! Schema v2 release manifest types, canonicalization, parsing, and encoding.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;

/// Canonical release manifest filename.
pub const MANIFEST_FILENAME: &str = "release-manifest.json";
/// Canonical detached signature filename.
pub const MANIFEST_SIGNATURE_FILENAME: &str = "release-manifest.sig";
/// Current release manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: i32 = 2;
/// OpenSSH SSHSIG namespace for official releases.
pub const RELEASE_NAMESPACE: &str = "sw-release";
/// OpenSSH SSHSIG namespace for local dev builds.
pub const DEV_RELEASE_NAMESPACE: &str = "sw-dev-release";

/// Local dev channel name.
pub const CHANNEL_LOCAL: &str = "local";
/// Canary channel name.
pub const CHANNEL_CANARY: &str = "canary";
/// Beta channel name.
pub const CHANNEL_BETA: &str = "beta";
/// Stable channel name.
pub const CHANNEL_STABLE: &str = "stable";

/// Maximum accepted release manifest size (8 MiB).
pub const MAX_MANIFEST_BYTES: usize = 8 << 20;
/// Maximum accepted single component binary size (256 MiB).
pub const MAX_COMPONENT_BINARY_BYTES: u64 = 256 << 20;
/// Maximum accepted bundle archive size (256 MiB).
pub const MAX_BUNDLE_ARCHIVE_BYTES: usize = 256 << 20;

/// Supported release platforms.
pub const PLATFORMS: &[&str] = &["darwin-arm64", "linux-arm64", "linux-amd64"];

/// Rust binaries that skip Go buildinfo inspection during release verification.
pub const RUST_BINARIES: &[&str] = &[
    "swd",
    "sw-broker",
    "sw-conform",
    "sw-guestd",
    "sw-kind-docker",
    "somewhere",
    "sw",
    "sw-machined",
];

/// Returns true if `goos-goarch` is a supported release host platform.
pub fn supported_host(goos: &str, goarch: &str) -> bool {
    let key = format!("{goos}-{goarch}");
    PLATFORMS.contains(&key.as_str())
}

/// Schema v2 release manifest describing a full Somewhere host release unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Embedded CLI version retained across promotion.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub build_version: String,
    /// Manifest schema version (`2`).
    pub schema_version: i32,
    /// Release version string.
    pub version: String,
    /// Release channel (`local`, `canary`, `beta`, or `stable`).
    pub channel: String,
    /// Git commit SHA.
    pub commit: String,
    /// True if built from a dirty working tree.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dirty: bool,
    /// RFC 3339 build timestamp.
    pub build_date: String,
    /// Protocol version ranges spoken by this release.
    pub protocols: ProtocolRanges,
    /// Platform-keyed release assets.
    pub platforms: BTreeMap<String, PlatformRelease>,
    /// Optional companion desktop/GUI client artifacts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<String, ClientRelease>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Inclusive protocol version ranges spoken by the release unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolRanges {
    /// Daemon HTTP API version range.
    pub daemon_api: VersionRange,
    /// Bundle RPC version range.
    pub bundle_rpc: VersionRange,
    /// Guest control protocol version range.
    pub guest_control: VersionRange,
    /// Federation protocol version range.
    pub federation: VersionRange,
}

/// Inclusive minimum/maximum protocol version pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    /// Minimum supported version.
    pub min: i32,
    /// Maximum supported version.
    pub max: i32,
}

/// Components and optional bundles shipped for a single OS/arch platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformRelease {
    /// Host binaries shipped for this platform.
    pub components: BTreeMap<String, ComponentRelease>,
    /// Optional staged first-party bundles.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, BundleReleaseEntry>,
}

/// Optional staged first-party bundle shipped alongside host components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleReleaseEntry {
    /// Bundle identifier.
    pub bundle: String,
    /// Bundle version string.
    pub version: String,
    /// `sha256:...` digest of `manifest.json`.
    pub digest: String,
    /// Optional release archive filename.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive: String,
    /// Optional `sha256:...` digest of the archive.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive_sha256: String,
    /// Optional bundle executable filename.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub executable_name: String,
    /// Optional `sha256:...` digest of the executable.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub executable_sha256: String,
    /// Archive or executable byte size.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub size: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// Metadata for a single host release binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentRelease {
    /// Optional `.tar.gz` archive filename.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive: String,
    /// Optional lowercase hex SHA-256 of the archive.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub archive_sha256: String,
    /// Binary filename.
    pub binary: String,
    /// Lowercase hex SHA-256 of the binary.
    pub binary_sha256: String,
    /// Binary size in bytes.
    pub size: i64,
    /// True if this binary requires root installation (`sw-machined` on Linux).
    pub privileged: bool,
}

/// Optional companion desktop/GUI client artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRelease {
    /// Client version string.
    pub version: String,
    /// Archive filename.
    pub archive: String,
    /// Archive lowercase hex SHA-256.
    pub archive_sha256: String,
    /// Optional Sparkle appcast filename.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub appcast: String,
    /// Minimum required daemon API version.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_daemon_api: i32,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

/// Expected component in the canonical host release unit inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSpec {
    /// Binary name.
    pub name: &'static str,
    /// True if root-owned installation is required.
    pub privileged: bool,
}

/// Options for `write_release_manifest`.
#[derive(Debug, Clone, Default)]
pub struct WriteManifestOptions {
    /// Directory containing release binaries (`dist`) or archives (`release-assets`).
    pub dir: String,
    /// Input layout: `"dist"` or `"release-assets"`.
    pub layout: String,
    /// Release version string.
    pub version: String,
    /// Channel: `local`, `canary`, `beta`, or `stable`.
    pub channel: String,
    /// Git commit SHA.
    pub commit: String,
    /// True if built from a dirty working tree.
    pub dirty: bool,
    /// RFC 3339 build timestamp.
    pub build_date: String,
    /// Output path for `release-manifest.json`.
    pub out: String,
    /// Optional macOS app zip archive path.
    pub mac_app: String,
    /// Optional macOS Sparkle appcast XML path.
    pub mac_appcast: String,
}

/// Options for `promote_release_manifest`.
#[derive(Debug, Clone, Default)]
pub struct PromoteOptions {
    /// Source `release-manifest.json`.
    pub input: String,
    /// Directory holding the published component archives.
    pub dir: String,
    /// Promoted release version.
    pub version: String,
    /// Target channel (`beta` or `stable`).
    pub channel: String,
    /// Output `release-manifest.json`.
    pub out: String,
}

/// Returns the canonical host release unit inventory for `platform`.
pub fn host_components(platform: &str) -> &'static [ComponentSpec] {
    const LINUX: &[ComponentSpec] = &[
        ComponentSpec {
            name: "somewhere",
            privileged: false,
        },
        ComponentSpec {
            name: "sw",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-netd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-vpnd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-machined",
            privileged: true,
        },
        ComponentSpec {
            name: "swd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-broker",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-conform",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-guestd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-kind-docker",
            privileged: false,
        },
    ];
    const DARWIN: &[ComponentSpec] = &[
        ComponentSpec {
            name: "somewhere",
            privileged: false,
        },
        ComponentSpec {
            name: "sw",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-netd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-vpnd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-machined",
            privileged: false,
        },
        ComponentSpec {
            name: "swd",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-broker",
            privileged: false,
        },
        ComponentSpec {
            name: "sw-conform",
            privileged: false,
        },
    ];
    match platform {
        "linux-amd64" | "linux-arm64" => LINUX,
        "darwin-arm64" => DARWIN,
        _ => &[],
    }
}

/// Returns true if `component` is a Rust binary that skips Go buildinfo checks.
pub fn is_rust_binary(component: &str) -> bool {
    RUST_BINARIES.contains(&component)
}

/// Default Stage 0 protocol ranges.
pub fn default_protocols() -> ProtocolRanges {
    ProtocolRanges {
        daemon_api: VersionRange { min: 8, max: 8 },
        bundle_rpc: VersionRange { min: 1, max: 1 },
        guest_control: VersionRange { min: 1, max: 1 },
        federation: VersionRange { min: 1, max: 1 },
    }
}

/// Returns the channel promotion rank (`canary` = 1, `beta` = 2, `stable` = 3).
pub fn channel_rank(channel: &str) -> i32 {
    match channel {
        CHANNEL_CANARY => 1,
        CHANNEL_BETA => 2,
        CHANNEL_STABLE => 3,
        _ => 0,
    }
}

/// Canonicalizes `raw` JSON per RFC 8785 and returns `(canonical, "sha256:<hex>", digest12)`.
pub fn canonicalize_manifest(raw: &[u8]) -> CliResult<(Vec<u8>, String, String)> {
    let text = std::str::from_utf8(raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "release manifest is not valid UTF-8",
        )
        .with_cause(e)
    })?;
    let canonical = sw_digest::canonicalize(text).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "release manifest is not valid canonical JSON",
        )
        .with_cause(e)
    })?;
    let digest = sw_digest::digest::<sw_digest::Payload>(&canonical)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                "cannot digest release manifest",
            )
            .with_cause(e)
        })?
        .to_string();
    let hex_part = digest.strip_prefix("sha256:").unwrap_or("");
    if hex_part.len() < 12 {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "manifest digest is malformed",
        ));
    }
    Ok((
        canonical.into_bytes(),
        digest.clone(),
        hex_part[..12].to_owned(),
    ))
}

/// Parses, canonicalizes, and validates a Schema v2 release manifest.
pub fn parse_release_manifest(raw: &[u8]) -> CliResult<(ReleaseManifest, Vec<u8>, String, String)> {
    let (canonical, digest, digest12) = canonicalize_manifest(raw)?;
    let manifest: ReleaseManifest = serde_json::from_slice(&canonical).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "cannot decode release manifest",
        )
        .with_cause(e)
    })?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_VERSION",
            format!(
                "unsupported release manifest schema version {} (expected {MANIFEST_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        ));
    }
    validate_manifest_metadata(&manifest)?;
    Ok((manifest, canonical, digest, digest12))
}

fn validate_manifest_metadata(manifest: &ReleaseManifest) -> CliResult<()> {
    if !matches!(
        manifest.channel.as_str(),
        CHANNEL_LOCAL | CHANNEL_CANARY | CHANNEL_BETA | CHANNEL_STABLE
    ) {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("invalid release channel {:?}", manifest.channel),
        ));
    }
    if manifest.version.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "release manifest version is empty",
        ));
    }
    let ch_ok = match manifest.channel.as_str() {
        CHANNEL_STABLE => version::is_stable_release(&manifest.version),
        CHANNEL_BETA => version::is_beta_release(&manifest.version),
        CHANNEL_CANARY => version::is_canary_release(&manifest.version),
        _ => true,
    };
    if !ch_ok {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "{} release manifest version {:?} is invalid",
                manifest.channel, manifest.version
            ),
        ));
    }
    if manifest.platforms.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "release manifest defines no platforms",
        ));
    }
    for (platform, plat) in &manifest.platforms {
        if plat.components.is_empty() {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("platform {platform} has no components"),
            ));
        }
        for (name, comp) in &plat.components {
            if comp.binary.is_empty() || !is_valid_sha256_hex(&comp.binary_sha256) || comp.size <= 0
            {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("component {platform}/{name} has invalid binary metadata"),
                ));
            }
            if manifest.channel != CHANNEL_LOCAL
                && (comp.archive.is_empty() || !is_valid_sha256_hex(&comp.archive_sha256))
            {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("component {platform}/{name} is missing archive metadata"),
                ));
            }
        }
        for (id, entry) in &plat.bundles {
            validate_bundle_entry(platform, id, entry)?;
        }
    }
    Ok(())
}

fn validate_bundle_entry(platform: &str, id: &str, entry: &BundleReleaseEntry) -> CliResult<()> {
    if !is_valid_slug_id(id) || entry.bundle != id || entry.version.trim().is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("bundle {platform}/{id} has invalid identity"),
        ));
    }
    if !is_valid_prefixed_sha256(&entry.digest) {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "bundle {platform}/{id} digest {:?} must be sha256:<64-hex>",
                entry.digest
            ),
        ));
    }
    if (!entry.archive.is_empty() || !entry.archive_sha256.is_empty())
        && (!plain_file_name(&entry.archive)
            || !is_valid_prefixed_sha256(&entry.archive_sha256)
            || entry.size <= 0)
    {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("bundle {platform}/{id} has invalid archive metadata"),
        ));
    }
    if (!entry.executable_name.is_empty() || !entry.executable_sha256.is_empty())
        && (!plain_file_name(&entry.executable_name)
            || !is_valid_prefixed_sha256(&entry.executable_sha256)
            || entry.size <= 0)
    {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("bundle {platform}/{id} has invalid executable metadata"),
        ));
    }
    Ok(())
}

/// Encodes `manifest` as RFC 8785 canonical JSON.
pub fn encode_release_manifest(manifest: &ReleaseManifest) -> CliResult<Vec<u8>> {
    let raw = serde_json::to_string(manifest).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "cannot encode release manifest",
        )
        .with_cause(e)
    })?;
    let canonical = sw_digest::canonicalize(&raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "cannot canonicalize release manifest",
        )
        .with_cause(e)
    })?;
    Ok(canonical.into_bytes())
}

/// Validates a 64-character lowercase hex SHA-256 string.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a `sha256:<64-lowercase-hex>` string.
pub fn is_valid_prefixed_sha256(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(is_valid_sha256_hex)
}

/// Validates a plain basename without directory separators or dots.
pub fn plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
}

/// Validates a lowercase hyphenated slug identifier (`^[a-z][a-z0-9-]*$`).
pub fn is_valid_slug_id(id: &str) -> bool {
    let mut chars = id.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
