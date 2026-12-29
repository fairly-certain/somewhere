//! Suite catalog writing and zero-rebuild promotion.

use std::fs;
use std::io;
use std::path::Path;

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::version;

use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME,
    channel_rank, parse_release_manifest,
};
use crate::manifest_binary::sha256_bytes_hex;
use crate::suite_catalog::{
    PromoteSuiteCatalogOptions, SUITE_CATALOG_SCHEMA_VERSION, SuiteCatalog, SuiteComponentRelease,
    WriteSuiteCatalogOptions, default_suite_compatibility, parse_suite_catalog,
    validate_rfc3339_utc,
};

/// Builds a validated Schema v1 suite catalog and writes canonical JSON to `opts.out`.
pub fn write_suite_catalog(opts: &WriteSuiteCatalogOptions) -> CliResult<(SuiteCatalog, String)> {
    if opts.out.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            "write-suite-catalog requires --out",
        ));
    }
    let published_at = if opts.published_at.is_empty() {
        crate::layout::now_rfc3339(&crate::layout::RealClock)
    } else {
        opts.published_at.clone()
    };
    let mut compat = default_suite_compatibility();
    if let Some(seat) = opts.seat_wire_protocol
        && (seat.min != 0 || seat.max != 0)
    {
        compat.seat_wire_protocol = seat;
    }
    let mut components = opts.components.clone();
    if !opts.somewhere_manifest.is_empty() {
        let manifest_raw = read_file_or(&opts.somewhere_manifest, "SW_UPDATE_MANIFEST_MISSING")?;
        let (manifest, _, _, _) = parse_release_manifest(&manifest_raw)?;
        compat.daemon_api = manifest.protocols.daemon_api;
        compat.bundle_rpc = manifest.protocols.bundle_rpc;
        compat.guest_control = manifest.protocols.guest_control;
        let repo = if opts.repo.is_empty() {
            "fairly-certain/somewhere"
        } else {
            &opts.repo
        };
        let tag = if opts.version.is_empty() {
            &manifest.version
        } else {
            &opts.version
        };
        let base = format!("https://github.com/{repo}/releases/download/{tag}");
        let manifest_url = if opts.manifest_url.is_empty() {
            format!("{base}/{MANIFEST_FILENAME}")
        } else {
            opts.manifest_url.clone()
        };
        let signature_url = if opts.signature_url.is_empty() {
            format!("{base}/{MANIFEST_SIGNATURE_FILENAME}")
        } else {
            opts.signature_url.clone()
        };
        components.insert(
            "somewhere".to_owned(),
            SuiteComponentRelease {
                version: tag.strip_prefix('v').unwrap_or(tag).to_owned(),
                repo: repo.to_owned(),
                tag: tag.to_owned(),
                manifest_url,
                manifest_sha256: sha256_bytes_hex(&manifest_raw),
                signature_url,
                min_daemon_api: manifest.protocols.daemon_api.min,
                required: true,
            },
        );
    }
    let catalog = SuiteCatalog {
        schema_version: SUITE_CATALOG_SCHEMA_VERSION,
        channel: opts.channel.clone(),
        version: opts.version.clone(),
        published_at,
        compatibility: compat,
        components,
    };
    let encoded = serde_json::to_vec(&catalog).map_err(|e| {
        CliError::new(
            "SW_UPDATE_SUITE_CATALOG_INVALID",
            "cannot encode suite catalog",
        )
        .with_cause(e)
    })?;
    let (parsed, canonical, digest) = parse_suite_catalog(&encoded)?;
    write_atomic(Path::new(&opts.out), &canonical, 0o644, 0o755)?;
    Ok((parsed, digest))
}

/// Promotes a suite catalog from `canary -> beta -> stable`, binding both source and promoted
/// `somewhere` manifests and preserving companion entries and unknown fields.
pub fn promote_suite_catalog(
    opts: &PromoteSuiteCatalogOptions,
) -> CliResult<(SuiteCatalog, String)> {
    if opts.input.is_empty()
        || opts.out.is_empty()
        || opts.version.is_empty()
        || opts.channel.is_empty()
        || opts.source_somewhere_manifest.is_empty()
        || opts.promoted_somewhere_manifest.is_empty()
    {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            "promote-suite-catalog requires --in, --channel, --version, --out, --source-manifest, and --somewhere-manifest",
        ));
    }
    let valid = (opts.channel == CHANNEL_BETA && version::is_beta_release(&opts.version))
        || (opts.channel == CHANNEL_STABLE && version::is_stable_release(&opts.version));
    if !valid {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            format!(
                "invalid target channel/version {:?}/{:?}",
                opts.channel, opts.version
            ),
        ));
    }
    let published_at = if opts.published_at.is_empty() {
        crate::layout::now_rfc3339(&crate::layout::RealClock)
    } else {
        opts.published_at.clone()
    };
    validate_rfc3339_utc(&published_at, "published_at")?;

    let raw = read_file_or(&opts.input, "SW_UPDATE_SUITE_CATALOG_MISSING")?;
    let (source, canonical_source, _) = parse_suite_catalog(&raw)?;
    if channel_rank(&source.channel) >= channel_rank(&opts.channel)
        || channel_rank(&source.channel) < channel_rank(CHANNEL_CANARY)
    {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            format!(
                "a {} suite catalog cannot be promoted to {}",
                source.channel, opts.channel
            ),
        ));
    }
    let src_raw = read_file_or(
        &opts.source_somewhere_manifest,
        "SW_UPDATE_MANIFEST_MISSING",
    )?;
    let (src_manifest, _, _, _) = parse_release_manifest(&src_raw)?;
    if source.channel != src_manifest.channel || source.version != src_manifest.version {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            "source suite catalog channel/version mismatch",
        ));
    }
    let src_sw = &source.components["somewhere"];
    if src_sw.tag != src_manifest.version {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            "source somewhere tag mismatch",
        ));
    }
    if src_sw.manifest_sha256 != sha256_bytes_hex(&src_raw) {
        return Err(CliError::new(
            "SW_UPDATE_CHECKSUM_MISMATCH",
            "source somewhere manifest_sha256 mismatch",
        ));
    }
    let promo_raw = read_file_or(
        &opts.promoted_somewhere_manifest,
        "SW_UPDATE_MANIFEST_MISSING",
    )?;
    let (promo_manifest, _, _, _) = parse_release_manifest(&promo_raw)?;
    if promo_manifest.channel != opts.channel || promo_manifest.version != opts.version {
        return Err(CliError::new(
            "SW_UPDATE_SUITE_PROMOTE_INVALID",
            "promoted release manifest mismatch",
        ));
    }
    let mut generic: serde_json::Value =
        serde_json::from_slice(&canonical_source).map_err(|e| {
            CliError::new("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot decode catalog").with_cause(e)
        })?;
    let repo = if opts.somewhere_repo.is_empty() {
        &src_sw.repo
    } else {
        &opts.somewhere_repo
    };
    let base = format!(
        "https://github.com/{repo}/releases/download/{}",
        opts.version
    );
    let manifest_url = if opts.somewhere_manifest_url.is_empty() {
        format!("{base}/{MANIFEST_FILENAME}")
    } else {
        opts.somewhere_manifest_url.clone()
    };
    let signature_url = if opts.somewhere_signature_url.is_empty() {
        format!("{base}/{MANIFEST_SIGNATURE_FILENAME}")
    } else {
        opts.somewhere_signature_url.clone()
    };
    if let Some(obj) = generic.as_object_mut() {
        obj.insert("channel".to_owned(), serde_json::json!(opts.channel));
        obj.insert("version".to_owned(), serde_json::json!(opts.version));
        obj.insert("published_at".to_owned(), serde_json::json!(published_at));
        if let Some(sw) = obj
            .get_mut("components")
            .and_then(|c| c.get_mut("somewhere"))
            .and_then(|v| v.as_object_mut())
        {
            sw.insert(
                "version".to_owned(),
                serde_json::json!(opts.version.strip_prefix('v').unwrap_or(&opts.version)),
            );
            sw.insert("tag".to_owned(), serde_json::json!(opts.version));
            sw.insert("repo".to_owned(), serde_json::json!(repo));
            sw.insert("manifest_url".to_owned(), serde_json::json!(manifest_url));
            sw.insert("signature_url".to_owned(), serde_json::json!(signature_url));
            sw.insert(
                "manifest_sha256".to_owned(),
                serde_json::json!(sha256_bytes_hex(&promo_raw)),
            );
        }
    }
    let promoted_raw = serde_json::to_vec(&generic).map_err(|e| {
        CliError::new("SW_UPDATE_SUITE_CATALOG_INVALID", "cannot encode catalog").with_cause(e)
    })?;
    let (promoted, canonical, digest) = parse_suite_catalog(&promoted_raw)?;
    write_atomic(Path::new(&opts.out), &canonical, 0o644, 0o755)?;
    Ok((promoted, digest))
}

fn read_file_or(path: &str, missing_code: &'static str) -> CliResult<Vec<u8>> {
    fs::read(path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            missing_code
        } else {
            "SW_UPDATE_SUITE_CATALOG_INVALID"
        };
        CliError::new(code, format!("cannot read {path}")).with_cause(e)
    })
}
