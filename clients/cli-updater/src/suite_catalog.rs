//! Schema v1 suite catalog types, canonicalization, validation, and verification.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;
use url::Url;

use crate::layout::UpdaterClock;
use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, RELEASE_NAMESPACE, VersionRange,
    default_protocols, is_valid_sha256_hex, is_valid_slug_id,
};
use crate::sshsig::parse_sshsig;
pub use crate::suite_catalog_ops::{promote_suite_catalog, write_suite_catalog};
use crate::trust_roots::{VerifyManifestOptions, verify_signer_and_key};

/// Current suite catalog schema version.
pub const SUITE_CATALOG_SCHEMA_VERSION: i32 = 1;
/// OpenSSH `SSHSIG` namespace for suite catalogs.
pub const SUITE_CATALOG_NAMESPACE: &str = "sw-suite-catalog";

/// Schema v1 signed catalog describing a channel cut across the Somewhere suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteCatalog {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Release channel (`canary`, `beta`, or `stable`).
    pub channel: String,
    /// Canonical release version matching `channel`.
    pub version: String,
    /// RFC 3339 UTC publication timestamp.
    pub published_at: String,
    /// Protocol compatibility ranges.
    pub compatibility: SuiteCompatibility,
    /// Suite components keyed by component identifier.
    pub components: BTreeMap<String, SuiteComponentRelease>,
}

/// Inclusive protocol version ranges supported by a suite cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteCompatibility {
    /// Daemon HTTP API version range.
    pub daemon_api: VersionRange,
    /// Bundle RPC version range.
    pub bundle_rpc: VersionRange,
    /// Guest control protocol version range.
    pub guest_control: VersionRange,
    /// Seat Wire Protocol version range.
    pub seat_wire_protocol: VersionRange,
}

/// One signed component manifest referenced by a suite catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteComponentRelease {
    /// Component version.
    pub version: String,
    /// GitHub `owner/repo`.
    pub repo: String,
    /// Release tag.
    pub tag: String,
    /// HTTPS URL to the component's manifest.
    pub manifest_url: String,
    /// 64 lowercase hex SHA-256 of the manifest bytes.
    pub manifest_sha256: String,
    /// Optional HTTPS URL to the component's detached signature.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature_url: String,
    /// Optional minimum daemon API version.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub min_daemon_api: i32,
    /// Whether this component is required for the suite cut.
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

/// Verified suite catalog with canonical bytes, digest, and signing principal.
#[derive(Debug, Clone)]
pub struct VerifiedSuiteCatalog {
    /// Parsed catalog.
    pub catalog: SuiteCatalog,
    /// RFC 8785 canonical JSON bytes.
    pub canonical_bytes: Vec<u8>,
    /// Full `sha256:<64-hex>` digest.
    pub digest: String,
    /// Verified signer principal.
    pub signer_principal: String,
}

/// Options for [`write_suite_catalog`].
#[derive(Debug, Clone, Default)]
pub struct WriteSuiteCatalogOptions {
    /// Channel (`canary`, `beta`, or `stable`).
    pub channel: String,
    /// Canonical suite tag matching `channel`.
    pub version: String,
    /// Optional RFC 3339 UTC timestamp (defaults to clock now).
    pub published_at: String,
    /// Optional path to `somewhere` `release-manifest.json`.
    pub somewhere_manifest: String,
    /// GitHub `owner/repo` for `somewhere` (default `fairly-certain/somewhere`).
    pub repo: String,
    /// Optional `manifest_url` override.
    pub manifest_url: String,
    /// Optional `signature_url` override.
    pub signature_url: String,
    /// Optional seat wire protocol range override.
    pub seat_wire_protocol: Option<VersionRange>,
    /// Additional suite component entries.
    pub components: BTreeMap<String, SuiteComponentRelease>,
    /// Output path for `suite-channel-<channel>.json`.
    pub out: String,
}

/// Options for [`promote_suite_catalog`].
#[derive(Debug, Clone, Default)]
pub struct PromoteSuiteCatalogOptions {
    /// Source `suite-channel-<source>.json`.
    pub input: String,
    /// Target channel (`beta` or `stable`).
    pub channel: String,
    /// Promoted suite tag matching `channel`.
    pub version: String,
    /// Optional RFC 3339 UTC timestamp (defaults to clock now).
    pub published_at: String,
    /// Source `somewhere` `release-manifest.json` to bind against.
    pub source_somewhere_manifest: String,
    /// Promoted `somewhere` `release-manifest.json`.
    pub promoted_somewhere_manifest: String,
    /// Optional repo override for `components.somewhere`.
    pub somewhere_repo: String,
    /// Optional `manifest_url` override.
    pub somewhere_manifest_url: String,
    /// Optional `signature_url` override.
    pub somewhere_signature_url: String,
    /// Output path for promoted catalog.
    pub out: String,
}

/// Returns `suite-channel-<channel>.json`.
pub fn suite_catalog_filename(channel: &str) -> String {
    format!("suite-channel-{channel}.json")
}

/// Returns `suite-channel-<channel>.json.sig`.
pub fn suite_catalog_signature_filename(channel: &str) -> String {
    format!("{}.sig", suite_catalog_filename(channel))
}

/// Default protocol compatibility ranges.
pub fn default_suite_compatibility() -> SuiteCompatibility {
    let p = default_protocols();
    SuiteCompatibility {
        daemon_api: p.daemon_api,
        bundle_rpc: p.bundle_rpc,
        guest_control: p.guest_control,
        seat_wire_protocol: VersionRange { min: 2, max: 2 },
    }
}

/// Canonicalizes `raw` JSON per RFC 8785 and returns `(canonical, "sha256:<hex>")`.
pub fn canonicalize_suite_catalog(raw: &[u8]) -> CliResult<(Vec<u8>, String)> {
    let text = std::str::from_utf8(raw).map_err(|e| {
        CliError::new("SW_UPDATE_SUITE_CATALOG_INVALID", "not valid UTF-8").with_cause(e)
    })?;
    let canonical = sw_digest::canonicalize(text).map_err(|e| {
        CliError::new("SW_UPDATE_SUITE_CATALOG_INVALID", "invalid canonical JSON").with_cause(e)
    })?;
    let digest = sw_digest::digest::<sw_digest::Payload>(&canonical)
        .map_err(|e| {
            CliError::new("SW_UPDATE_SUITE_CATALOG_INVALID", "digest failed").with_cause(e)
        })?
        .to_string();
    Ok((canonical.into_bytes(), digest))
}

/// Parses, canonicalizes, and strictly validates a Schema v1 suite catalog.
pub fn parse_suite_catalog(raw: &[u8]) -> CliResult<(SuiteCatalog, Vec<u8>, String)> {
    let (canonical, digest) = canonicalize_suite_catalog(raw)?;
    let catalog: SuiteCatalog = serde_json::from_slice(&canonical).map_err(|e| {
        CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            "cannot decode suite catalog",
        )
        .with_cause(e)
    })?;
    if catalog.schema_version != SUITE_CATALOG_SCHEMA_VERSION {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_VERSION",
            format!("unsupported schema version {}", catalog.schema_version),
        ));
    }
    validate_suite_catalog(&catalog)?;
    Ok((catalog, canonical, digest))
}

fn validate_suite_catalog(catalog: &SuiteCatalog) -> CliResult<()> {
    validate_channel_version(&catalog.channel, &catalog.version)?;
    validate_rfc3339_utc(&catalog.published_at, "published_at")?;
    validate_compatibility(&catalog.compatibility)?;
    if catalog.components.is_empty() || !catalog.components.contains_key("somewhere") {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            "suite catalog must include the \"somewhere\" component",
        ));
    }
    for (id, comp) in &catalog.components {
        if !is_valid_slug_id(id) {
            return Err(CliError::new(
                "SW_UPDATE_SUITE_CATALOG_INVALID",
                format!("invalid component key {id:?}"),
            ));
        }
        validate_component(id, comp, catalog.compatibility.daemon_api)?;
    }
    Ok(())
}

fn validate_channel_version(channel: &str, ver: &str) -> CliResult<()> {
    let ok = match channel {
        CHANNEL_CANARY => version::is_canary_release(ver),
        CHANNEL_BETA => version::is_beta_release(ver),
        CHANNEL_STABLE => version::is_stable_release(ver),
        _ => {
            return Err(CliError::new(
                "SW_UPDATE_SUITE_CATALOG_INVALID",
                format!("invalid suite catalog channel {channel:?}"),
            ));
        }
    };
    if ok {
        Ok(())
    } else {
        Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("{channel} suite catalog version {ver:?} is invalid"),
        ))
    }
}

pub(crate) fn validate_rfc3339_utc(value: &str, field: &str) -> CliResult<()> {
    let _ = value.parse::<Timestamp>().map_err(|e| {
        CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("invalid {field} {value:?}"),
        )
        .with_cause(e)
    })?;
    if !value.ends_with('Z') && !value.ends_with("+00:00") {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("{field} {value:?} must be UTC"),
        ));
    }
    Ok(())
}

fn validate_compatibility(c: &SuiteCompatibility) -> CliResult<()> {
    for (name, r) in [
        ("daemon_api", c.daemon_api),
        ("bundle_rpc", c.bundle_rpc),
        ("guest_control", c.guest_control),
        ("seat_wire_protocol", c.seat_wire_protocol),
    ] {
        if r.min < 1 || r.max < r.min {
            return Err(CliError::new(
                "SW_UPDATE_SUITE_CATALOG_INVALID",
                format!("invalid compatibility.{name} range [{}, {}]", r.min, r.max),
            ));
        }
    }
    Ok(())
}

fn validate_component(
    id: &str,
    comp: &SuiteComponentRelease,
    daemon_api: VersionRange,
) -> CliResult<()> {
    if comp.version.trim().is_empty() || comp.tag.trim().is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("component {id:?} version or tag is empty"),
        ));
    }
    if !is_valid_owner_repo(&comp.repo) {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("component {id:?} repo {:?} must be owner/repo", comp.repo),
        ));
    }
    validate_https_url(
        &comp.manifest_url,
        &format!("component {id:?} manifest_url"),
    )?;
    if !is_valid_sha256_hex(&comp.manifest_sha256) {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("component {id:?} manifest_sha256 must be 64 lowercase hex"),
        ));
    }
    if !comp.signature_url.is_empty() {
        validate_https_url(
            &comp.signature_url,
            &format!("component {id:?} signature_url"),
        )?;
    }
    if comp.min_daemon_api < 0 || comp.min_daemon_api > daemon_api.max {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("component {id:?} min_daemon_api out of range"),
        ));
    }
    Ok(())
}

fn is_valid_owner_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.contains("..") || name.contains("..") {
        return false;
    }
    let valid_part = |s: &str| {
        let mut bytes = s.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_part(owner) && valid_part(name)
}

fn validate_https_url(raw: &str, label: &str) -> CliResult<()> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("{label} is invalid"),
        ));
    }
    let parsed = Url::parse(raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("{label} invalid URL"),
        )
        .with_cause(e)
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            format!("{label} must be https:// without userinfo or fragment"),
        ));
    }
    Ok(())
}

/// Verifies a suite catalog and its detached `sw-suite-catalog` SSHSIG signature.
pub fn verify_suite_catalog(
    catalog_raw: &[u8],
    sig_raw: &[u8],
    opts: &VerifyManifestOptions<'_>,
) -> CliResult<VerifiedSuiteCatalog> {
    let (catalog, canonical, digest) = parse_suite_catalog(catalog_raw)?;
    if sig_raw.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_SIGNATURE_MISSING",
            "suite catalog signature missing",
        ));
    }
    let parsed_sig = parse_sshsig(sig_raw, SUITE_CATALOG_NAMESPACE)?;
    let now_ms = opts
        .clock
        .map_or_else(|| crate::layout::RealClock.now_ms(), UpdaterClock::now_ms);
    let now = Timestamp::from_millisecond(now_ms).unwrap_or(Timestamp::UNIX_EPOCH);
    let principal = verify_signer_and_key(
        &canonical,
        &parsed_sig,
        opts,
        &[RELEASE_NAMESPACE, SUITE_CATALOG_NAMESPACE],
        SUITE_CATALOG_NAMESPACE,
        now,
    )?;
    Ok(VerifiedSuiteCatalog {
        catalog,
        canonical_bytes: canonical,
        digest,
        signer_principal: principal,
    })
}
