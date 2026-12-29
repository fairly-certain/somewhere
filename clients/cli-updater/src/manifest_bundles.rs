//! First-party provider bundle discovery for `dist/` and `release-assets/` manifest scans.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use serde::Deserialize;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_digest::{Bundle as BundleKind, digest};
use tar::Archive;

use crate::layout::read_regular_nofollow_opt;
use crate::manifest::{
    BundleReleaseEntry, MAX_BUNDLE_ARCHIVE_BYTES, host_components, is_valid_slug_id,
    plain_file_name,
};
use crate::manifest_binary::{file_sha256_and_size, sha256_bytes_hex};
use crate::release_bundle_hello::is_exec;

#[derive(Debug, Deserialize)]
struct BundleManifestHeader {
    #[serde(default)]
    bundle: String,
    #[serde(default)]
    version: String,
}

fn parse_bundle_manifest_header(
    raw: &[u8],
    bundle_id: &str,
    label: &str,
) -> CliResult<(String, String)> {
    let text = std::str::from_utf8(raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("{label} is not valid UTF-8"),
        )
        .with_cause(e)
    })?;
    let manifest_digest = digest::<BundleKind>(text)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot digest {label}"),
            )
            .with_cause(e)
        })?
        .to_string();
    let parsed: BundleManifestHeader = serde_json::from_slice(raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("cannot parse {label}"),
        )
        .with_cause(e)
    })?;
    if parsed.bundle != bundle_id {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "{label} declares bundle {:?}, expected {bundle_id:?}",
                parsed.bundle
            ),
        ));
    }
    if parsed.version.trim().is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("{label} is missing version"),
        ));
    }
    Ok((parsed.version, manifest_digest))
}

/// Discovers optional staged first-party bundles under `dist/<platform>/bundles/<bundle-id>/`.
pub(crate) fn scan_dist_bundles(
    bundles_dir: &Path,
) -> CliResult<BTreeMap<String, BundleReleaseEntry>> {
    let mut out = BTreeMap::new();
    let read_dir = match fs::read_dir(bundles_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read {}", bundles_dir.display()),
            )
            .with_cause(e));
        }
    };
    let mut names = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read {}", bundles_dir.display()),
            )
            .with_cause(e)
        })?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for bundle_id in names {
        if bundle_id.starts_with('.') {
            continue;
        }
        let bundle_path = bundles_dir.join(&bundle_id);
        let meta = match fs::symlink_metadata(&bundle_path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        if !is_valid_slug_id(&bundle_id) {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!(
                    "invalid staged bundle directory name {bundle_id:?} under {}",
                    bundles_dir.display()
                ),
            ));
        }
        let manifest_path = bundle_path.join("manifest.json");
        let Some(manifest_raw) =
            read_regular_nofollow_opt(&manifest_path, MAX_BUNDLE_ARCHIVE_BYTES)?
        else {
            continue;
        };
        let (bundle_version, manifest_digest) = parse_bundle_manifest_header(
            &manifest_raw,
            &bundle_id,
            &manifest_path.display().to_string(),
        )?;
        let (exe_name, exe_path) = find_single_bundle_executable(&bundle_path).map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("staged bundle {bundle_id}: {}", e.message),
            )
        })?;
        let (exe_hex, exe_size) = file_sha256_and_size(&exe_path)?;
        out.insert(
            bundle_id.clone(),
            BundleReleaseEntry {
                bundle: bundle_id,
                version: bundle_version,
                digest: manifest_digest,
                archive: String::new(),
                archive_sha256: String::new(),
                executable_name: exe_name,
                executable_sha256: format!("sha256:{exe_hex}"),
                size: exe_size,
            },
        );
    }
    Ok(out)
}

fn find_single_bundle_executable(dir: &Path) -> CliResult<(String, PathBuf)> {
    let mut found: Option<(String, PathBuf)> = None;
    let mut count = 0usize;
    for entry in fs::read_dir(dir).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("cannot read {}", dir.display()),
        )
        .with_cause(e)
    })? {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read {}", dir.display()),
            )
            .with_cause(e)
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = dir.join(&name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || !is_exec(&meta) {
            continue;
        }
        if !plain_file_name(&name) {
            return Err(CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("unsafe executable name {name:?}"),
            ));
        }
        found = Some((name, path));
        count += 1;
    }
    if count != 1 {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("expected exactly 1 executable file, found {count}"),
        ));
    }
    found.ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            "expected exactly 1 executable file, found 0",
        )
    })
}

/// Discovers optional `<bundle>_<os>_<arch>.tar.gz` archives in a flat `release-assets/` dir.
pub(crate) fn scan_release_assets_bundles(
    dir: &Path,
    platform: &str,
) -> CliResult<BTreeMap<String, BundleReleaseEntry>> {
    let mut out = BTreeMap::new();
    let host_comps: BTreeSet<&str> = host_components(platform).iter().map(|s| s.name).collect();
    let suffix = format!("_{}.tar.gz", platform.replace('-', "_"));
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| {
        CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!("cannot read {}", dir.display()),
        )
        .with_cause(e)
    })? {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read {}", dir.display()),
            )
            .with_cause(e)
        })?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let Some(bundle_id) = name.strip_suffix(&suffix) else {
            continue;
        };
        if host_comps.contains(bundle_id) || !is_valid_slug_id(bundle_id) || !plain_file_name(&name)
        {
            continue;
        }
        let archive_path = dir.join(&name);
        let Ok(meta) = fs::symlink_metadata(&archive_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if let Some(entry) = inspect_release_asset_bundle_archive(&archive_path, &name, bundle_id)?
        {
            out.insert(bundle_id.to_owned(), entry);
        }
    }
    Ok(out)
}

fn inspect_release_asset_bundle_archive(
    archive_path: &Path,
    archive_name: &str,
    bundle_id: &str,
) -> CliResult<Option<BundleReleaseEntry>> {
    let Some(archive_bytes) = read_regular_nofollow_opt(archive_path, MAX_BUNDLE_ARCHIVE_BYTES)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_MANIFEST_INVALID",
                format!("cannot read bundle archive {}", archive_path.display()),
            )
            .with_cause(e)
        })?
    else {
        return Ok(None);
    };
    let mut tar = Archive::new(GzDecoder::new(io::Cursor::new(&archive_bytes)));
    let mut manifest_raw: Option<Vec<u8>> = None;
    let mut exe_name = String::new();
    let mut exe_bytes: Vec<u8> = Vec::new();
    let mut exe_count = 0usize;
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for entry_res in tar.entries().map_err(|e| {
        CliError::new(
            "SW_UPDATE_ARCHIVE_INVALID",
            format!("cannot read bundle archive {archive_name}"),
        )
        .with_cause(e)
    })? {
        let mut entry = entry_res.map_err(|e| {
            CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("cannot read bundle archive {archive_name}"),
            )
            .with_cause(e)
        })?;
        let etype = entry.header().entry_type();
        if etype.is_symlink() || etype.is_hard_link() {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("refusing symlink or hardlink entry in bundle archive {archive_name}"),
            ));
        }
        if !etype.is_file() {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("refusing non-regular entry in bundle archive {archive_name}"),
            ));
        }
        let raw_bytes = entry.path_bytes();
        let raw_name = std::str::from_utf8(raw_bytes.as_ref()).map_err(|_| {
            CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("non-UTF-8 entry in bundle archive {archive_name}"),
            )
        })?;
        if raw_name.contains("..") || !plain_file_name(raw_name) {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("unsafe entry {raw_name:?} in bundle archive {archive_name}"),
            ));
        }
        let name = raw_name.to_owned();
        if !seen.insert(name.clone()) {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("duplicate entry {name:?} in bundle archive {archive_name}"),
            ));
        }
        let size = entry.header().size().map_err(|e| {
            CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("invalid entry {name:?} size in bundle archive {archive_name}"),
            )
            .with_cause(e)
        })?;
        total = total.checked_add(size).ok_or_else(|| {
            CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("bundle archive {archive_name} exceeds size limit"),
            )
        })?;
        if total > MAX_BUNDLE_ARCHIVE_BYTES as u64 {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("bundle archive {archive_name} exceeds size limit"),
            ));
        }
        let mode = entry.header().mode().unwrap_or(0);
        let mut body = Vec::new();
        (&mut entry)
            .take(size.saturating_add(1))
            .read_to_end(&mut body)
            .map_err(|e| {
                CliError::new(
                    "SW_UPDATE_ARCHIVE_INVALID",
                    format!("invalid entry {name:?} in bundle archive {archive_name}"),
                )
                .with_cause(e)
            })?;
        if body.len() as u64 != size {
            return Err(CliError::new(
                "SW_UPDATE_ARCHIVE_INVALID",
                format!("invalid entry {name:?} in bundle archive {archive_name}"),
            ));
        }
        if name == "manifest.json" {
            manifest_raw = Some(body.clone());
        }
        if mode & 0o111 != 0 && name != "install.json" {
            exe_count += 1;
            exe_name = name;
            exe_bytes = body;
        }
    }
    let Some(manifest_bytes) = manifest_raw.filter(|b| !b.is_empty()) else {
        return Ok(None);
    };
    let (bundle_version, manifest_digest) = parse_bundle_manifest_header(
        &manifest_bytes,
        bundle_id,
        &format!("{archive_name} manifest.json"),
    )?;
    if exe_count != 1 {
        return Err(CliError::new(
            "SW_UPDATE_MANIFEST_INVALID",
            format!(
                "bundle archive {archive_name} must contain exactly 1 executable file, found {exe_count}"
            ),
        ));
    }
    Ok(Some(BundleReleaseEntry {
        bundle: bundle_id.to_owned(),
        version: bundle_version,
        digest: manifest_digest,
        archive: archive_name.to_owned(),
        archive_sha256: format!("sha256:{}", sha256_bytes_hex(&archive_bytes)),
        executable_name: exe_name,
        executable_sha256: format!("sha256:{}", sha256_bytes_hex(&exe_bytes)),
        size: i64::try_from(archive_bytes.len()).unwrap_or(i64::MAX),
    }))
}
