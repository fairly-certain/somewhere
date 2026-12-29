//! Release manifest writing and zero-rebuild promotion.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use jiff::Timestamp;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::version;

use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_LOCAL, CHANNEL_STABLE, ClientRelease, ComponentRelease,
    MANIFEST_SCHEMA_VERSION, MAX_BUNDLE_ARCHIVE_BYTES, PLATFORMS, PlatformRelease, PromoteOptions,
    ReleaseManifest, WriteManifestOptions, canonicalize_manifest, channel_rank, default_protocols,
    encode_release_manifest, host_components, is_valid_sha256_hex, parse_release_manifest,
    plain_file_name,
};
pub use crate::manifest_binary::{
    archive_component_digest_and_size, component_archive_name, extract_component,
    file_sha256_and_size, sha256_bytes_hex, verify_architecture, verify_file_digest,
    verify_release_binary, verify_release_component, verify_release_guest_agent,
};
use crate::manifest_bundles::{scan_dist_bundles, scan_release_assets_bundles};
use crate::trust_roots::{VerifiedManifest, VerifyManifestOptions, verify_signed_manifest};

/// Scans `opts.dir` (`dist` or `release-assets`), writes canonical `release-manifest.json`,
/// and returns `(manifest, "sha256:<hex>")`.
pub fn write_release_manifest(opts: &WriteManifestOptions) -> CliResult<(ReleaseManifest, String)> {
    if opts.dir.is_empty()
        || opts.out.is_empty()
        || opts.version.is_empty()
        || opts.commit.is_empty()
        || opts.build_date.is_empty()
    {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "write-release-manifest requires --dir, --version, --commit, --build-date, and --out",
        ));
    }
    opts.build_date.parse::<Timestamp>().map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("invalid --build-date {:?}", opts.build_date),
        )
        .with_cause(e)
    })?;
    if !matches!(
        opts.channel.as_str(),
        CHANNEL_LOCAL | CHANNEL_CANARY | CHANNEL_BETA | CHANNEL_STABLE
    ) {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("invalid --channel {:?}", opts.channel),
        ));
    }
    let dir = Path::new(&opts.dir);
    let mut platforms = BTreeMap::new();
    match opts.layout.as_str() {
        "dist" => scan_dist_layout(dir, &mut platforms)?,
        "release-assets" => scan_release_assets_layout(dir, &mut platforms)?,
        other => {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("invalid --layout {other:?} (expected dist or release-assets)"),
            ));
        }
    }
    if platforms.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("no release components found under {}", opts.dir),
        ));
    }
    let mut clients = BTreeMap::new();
    if !opts.mac_app.is_empty() {
        clients.insert(
            "mac-app".to_owned(),
            build_mac_client_release(&opts.version, Path::new(&opts.mac_app), &opts.mac_appcast)?,
        );
    }
    let manifest = ReleaseManifest {
        build_version: opts.version.clone(),
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: opts.version.clone(),
        channel: opts.channel.clone(),
        commit: opts.commit.clone(),
        dirty: opts.dirty,
        build_date: opts.build_date.clone(),
        protocols: default_protocols(),
        platforms,
        clients,
    };
    let canonical = encode_release_manifest(&manifest)?;
    let (_, digest, _) = canonicalize_manifest(&canonical)?;
    write_atomic(Path::new(&opts.out), &canonical, 0o644, 0o755)?;
    Ok((manifest, digest))
}

/// Verifies a signed `release-manifest.json` + `release-manifest.sig` pair from disk.
pub fn verify_release_manifest(
    manifest_path: &Path,
    sig_path: &Path,
    opts: &VerifyManifestOptions<'_>,
) -> CliResult<VerifiedManifest> {
    let manifest_raw = fs::read(manifest_path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "SW_UPDATE_MANIFEST_MISSING"
        } else {
            "SW_UPDATE_MANIFEST_INVALID"
        };
        CliError::new(
            code,
            format!("cannot read release manifest {}", manifest_path.display()),
        )
        .with_cause(e)
    })?;
    let sig_raw = fs::read(sig_path).map_err(|e| {
        let code = if e.kind() == io::ErrorKind::NotFound {
            "SW_UPDATE_SIGNATURE_MISSING"
        } else {
            "SW_UPDATE_SIGNATURE_INVALID"
        };
        CliError::new(
            code,
            format!("cannot read release signature {}", sig_path.display()),
        )
        .with_cause(e)
    })?;
    verify_signed_manifest(&manifest_raw, &sig_raw, opts)
}

/// Promotes a release manifest to `beta` or `stable` without rebuilding archives.
pub fn promote_release_manifest(opts: &PromoteOptions) -> CliResult<(ReleaseManifest, String)> {
    if opts.input.is_empty()
        || opts.dir.is_empty()
        || opts.version.is_empty()
        || opts.out.is_empty()
    {
        return Err(CliError::new(
            "SW_UPDATE_PROMOTE_INVALID",
            "promote-release-manifest requires --in, --dir, --version, --channel and --out",
        ));
    }
    let valid = (opts.channel == CHANNEL_BETA && version::is_beta_release(&opts.version))
        || (opts.channel == CHANNEL_STABLE && version::is_stable_release(&opts.version));
    if !valid {
        return Err(CliError::new(
            "SW_UPDATE_PROMOTE_INVALID",
            format!(
                "version {:?} is not valid for promotion channel {:?}",
                opts.version, opts.channel
            ),
        ));
    }
    let raw = fs::read(&opts.input).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_MISSING",
            format!("cannot read {}", opts.input),
        )
        .with_cause(e)
    })?;
    let (source, canonical_source, _, _) = parse_release_manifest(&raw)?;
    if channel_rank(&source.channel) >= channel_rank(&opts.channel)
        || channel_rank(&source.channel) < channel_rank(CHANNEL_CANARY)
    {
        return Err(CliError::new(
            "SW_UPDATE_PROMOTE_INVALID",
            format!(
                "a {} release cannot be promoted to {}",
                source.channel, opts.channel
            ),
        ));
    }
    verify_promotion_assets(&source, Path::new(&opts.dir))?;
    let mut generic: serde_json::Value =
        serde_json::from_slice(&canonical_source).map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                "cannot decode source manifest",
            )
            .with_cause(e)
        })?;
    if let Some(obj) = generic.as_object_mut() {
        obj.insert(
            "version".to_owned(),
            serde_json::Value::String(opts.version.clone()),
        );
        obj.insert(
            "channel".to_owned(),
            serde_json::Value::String(opts.channel.clone()),
        );
    }
    let promoted_raw = serde_json::to_vec(&generic).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "cannot encode promoted manifest",
        )
        .with_cause(e)
    })?;
    let (promoted, canonical, digest, _) = parse_release_manifest(&promoted_raw)?;
    write_atomic(Path::new(&opts.out), &canonical, 0o644, 0o755)?;
    Ok((promoted, digest))
}

fn verify_promotion_assets(manifest: &ReleaseManifest, dir: &Path) -> CliResult<()> {
    for (platform, plat) in &manifest.platforms {
        for (name, comp) in &plat.components {
            if !plain_file_name(&comp.archive) {
                return Err(CliError::new(
                    "SW_UPDATE_PROMOTE_INVALID",
                    format!("component {platform}/{name} names no archive to promote"),
                ));
            }
            let archive_path = dir.join(&comp.archive);
            verify_file_digest(&archive_path, &comp.archive_sha256, &comp.archive)?;
            let (bin_sha, bin_size) =
                archive_component_digest_and_size(&archive_path, &comp.binary)?;
            if bin_sha != comp.binary_sha256 || bin_size != comp.size {
                return Err(CliError::new(
                    "SW_UPDATE_CHECKSUM_MISMATCH",
                    format!("binary verification failed for {platform}/{name}"),
                ));
            }
        }
        for (id, bundle) in &plat.bundles {
            let want_hex = bundle.archive_sha256.strip_prefix("sha256:").unwrap_or("");
            if !plain_file_name(&bundle.archive) {
                return Err(CliError::new(
                    "SW_UPDATE_PROMOTE_INVALID",
                    format!("bundle {platform}/{id} names no valid archive to promote"),
                ));
            }
            if !is_valid_sha256_hex(want_hex) {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!(
                        "bundle {platform}/{id} has invalid archive_sha256 {:?}",
                        bundle.archive_sha256
                    ),
                ));
            }
            if bundle.size <= 0 || bundle.size > MAX_BUNDLE_ARCHIVE_BYTES as i64 {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("bundle {platform}/{id} has invalid size {}", bundle.size),
                ));
            }
            let archive_path = dir.join(&bundle.archive);
            let meta = fs::symlink_metadata(&archive_path).map_err(|e| {
                let code = if e.kind() == io::ErrorKind::NotFound {
                    "SW_UPDATE_ASSET_MISSING"
                } else {
                    "SW_UPDATE_PROMOTE_INVALID"
                };
                CliError::new(
                    code,
                    format!("bundle archive {} cannot be opened safely", bundle.archive),
                )
                .with_cause(e)
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::new(
                    "SW_UPDATE_PROMOTE_INVALID",
                    format!("bundle archive for {platform}/bundle/{id} is not a regular file"),
                ));
            }
            let (got_hex, got_size) = file_sha256_and_size(&archive_path)?;
            if got_size != bundle.size || got_hex != want_hex {
                return Err(CliError::new(
                    "SW_UPDATE_CHECKSUM_MISMATCH",
                    format!("checksum verification failed for {platform}/bundle/{id}"),
                ));
            }
        }
    }
    Ok(())
}

/// Scans a `dist/` directory (`<platform>/<component>`) into `out`.
pub(crate) fn scan_dist_layout(
    dir: &Path,
    out: &mut BTreeMap<String, PlatformRelease>,
) -> CliResult<()> {
    for platform in PLATFORMS {
        let mut components = BTreeMap::new();
        for spec in host_components(platform) {
            let bin_path = dir.join(platform).join(spec.name);
            let meta = match fs::metadata(&bin_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(CliError::new(
                        "SW_UPDATE_MANIFEST_INVALID",
                        format!("cannot inspect {}", bin_path.display()),
                    )
                    .with_cause(e));
                }
            };
            if !meta.is_file() {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("{} is not a regular file", bin_path.display()),
                ));
            }
            let (digest, size) = file_sha256_and_size(&bin_path)?;
            components.insert(
                spec.name.to_owned(),
                ComponentRelease {
                    archive: String::new(),
                    archive_sha256: String::new(),
                    binary: spec.name.to_owned(),
                    binary_sha256: digest,
                    size,
                    privileged: spec.privileged,
                },
            );
        }
        if !components.is_empty() {
            let bundles = scan_dist_bundles(&dir.join(platform).join("bundles"))?;
            out.insert(
                (*platform).to_owned(),
                PlatformRelease {
                    components,
                    bundles,
                },
            );
        }
    }
    Ok(())
}

fn scan_release_assets_layout(
    dir: &Path,
    out: &mut BTreeMap<String, PlatformRelease>,
) -> CliResult<()> {
    for platform in PLATFORMS {
        let mut components = BTreeMap::new();
        for spec in host_components(platform) {
            let archive_name = component_archive_name(spec.name, platform);
            let archive_path = dir.join(&archive_name);
            let meta = match fs::metadata(&archive_path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(CliError::new(
                        "SW_UPDATE_MANIFEST_INVALID",
                        format!("cannot inspect {}", archive_path.display()),
                    )
                    .with_cause(e));
                }
            };
            if !meta.is_file() {
                return Err(CliError::new(
                    "SW_UPDATE_MANIFEST_INVALID",
                    format!("{} is not a regular file", archive_path.display()),
                ));
            }
            let (archive_sha, _) = file_sha256_and_size(&archive_path)?;
            let (bin_sha, bin_size) = archive_component_digest_and_size(&archive_path, spec.name)?;
            components.insert(
                spec.name.to_owned(),
                ComponentRelease {
                    archive: archive_name,
                    archive_sha256: archive_sha,
                    binary: spec.name.to_owned(),
                    binary_sha256: bin_sha,
                    size: bin_size,
                    privileged: spec.privileged,
                },
            );
        }
        if !components.is_empty() {
            let bundles = scan_release_assets_bundles(dir, platform)?;
            out.insert(
                (*platform).to_owned(),
                PlatformRelease {
                    components,
                    bundles,
                },
            );
        }
    }
    Ok(())
}

fn build_mac_client_release(
    ver: &str,
    zip_path: &Path,
    appcast_path: &str,
) -> CliResult<ClientRelease> {
    let (digest, _) = file_sha256_and_size(zip_path)?;
    let archive = zip_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let appcast = if appcast_path.is_empty() {
        String::new()
    } else {
        let p = Path::new(appcast_path);
        let meta = fs::metadata(p).map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot inspect {appcast_path}"),
            )
            .with_cause(e)
        })?;
        if !meta.is_file() {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("mac-appcast {appcast_path} is not a regular file"),
            ));
        }
        p.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned()
    };
    Ok(ClientRelease {
        version: ver.strip_prefix('v').unwrap_or(ver).to_owned(),
        archive,
        archive_sha256: digest,
        appcast,
        min_daemon_api: default_protocols().daemon_api.min,
    })
}
