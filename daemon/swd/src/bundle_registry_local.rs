use std::path::Path;

use sw_extensions::installed::{self, INSTALL, MANIFEST, SCHEMAS};
use sw_extensions::signature::{CONFORMANCE_SIGNATURE, SIGNATURE};
use sw_extensions::upgrade::{FetchError, FetchedBundle};

use super::sha256_hex;

fn validate_local_bundle_filename(name: &str) -> Result<(), FetchError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains(['/', '\\', '\0'])
    {
        return Err(FetchError::FetchFailed(format!(
            "invalid bundle filename {name:?}"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err(FetchError::FetchFailed(format!(
            "invalid bundle filename {name:?}"
        ))),
    }
}

fn read_local_bundle_bytes(
    dir: &Path,
    dir_canon: &Path,
    name: &str,
) -> Result<Vec<u8>, FetchError> {
    validate_local_bundle_filename(name)?;
    let path = dir.join(name);
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FetchError::FetchFailed(format!(
            "{}: must be a regular file, not a symlink or directory",
            path.display()
        )));
    }
    let canon = std::fs::canonicalize(&path)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))?;
    if !canon.starts_with(dir_canon) {
        return Err(FetchError::FetchFailed(format!(
            "{}: escapes bundle directory {}",
            path.display(),
            dir.display()
        )));
    }
    std::fs::read(&canon).map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))
}

fn read_local_bundle_string(
    dir: &Path,
    dir_canon: &Path,
    name: &str,
) -> Result<String, FetchError> {
    let bytes = read_local_bundle_bytes(dir, dir_canon, name)?;
    String::from_utf8(bytes).map_err(|e| {
        FetchError::FetchFailed(format!("{}: invalid UTF-8: {e}", dir.join(name).display()))
    })
}

pub(super) fn fetch_local_dir(dir: &Path, reference: &str) -> Result<FetchedBundle, FetchError> {
    let dir_meta = std::fs::symlink_metadata(dir)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.display())))?;
    if !dir_meta.is_dir() {
        return Err(FetchError::FetchFailed(format!(
            "{}: bundle source is not a directory",
            dir.display()
        )));
    }
    let dir_canon = std::fs::canonicalize(dir)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.display())))?;
    let manifest_json = read_local_bundle_string(dir, &dir_canon, MANIFEST)?;
    let schemas_json = read_local_bundle_string(dir, &dir_canon, SCHEMAS)?;
    let mut executable_name = None;
    let mut signer = None;
    if dir.join(INSTALL).exists() {
        let install_str = read_local_bundle_string(dir, &dir_canon, INSTALL)?;
        let install: installed::Install = serde_json::from_str(&install_str)
            .map_err(|e| FetchError::FetchFailed(format!("install.json: {e}")))?;
        executable_name = Some(install.executable);
        signer = install.signer;
    }
    let exe_name = executable_name.ok_or_else(|| {
        FetchError::FetchFailed(format!(
            "{}: missing install.json executable",
            dir.display()
        ))
    })?;
    validate_local_bundle_filename(&exe_name)?;
    let executable_bytes = read_local_bundle_bytes(dir, &dir_canon, &exe_name)?;
    let executable_sha256 = sha256_hex(&executable_bytes);
    let parsed_manifest: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| FetchError::FetchFailed(format!("manifest.json: {e}")))?;
    let version = parsed_manifest["version"]
        .as_str()
        .unwrap_or("0.0.0")
        .to_owned();
    let read_opt = |name: &str| read_local_bundle_string(dir, &dir_canon, name).ok();
    Ok(FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name: exe_name,
        executable_sha256,
        executable_bytes,
        bundle_sig: read_opt(SIGNATURE),
        conformance_json: read_opt(sw_extensions::class::CONFORMANCE),
        conformance_sig: read_opt(CONFORMANCE_SIGNATURE),
        signer,
        version,
        resolved_reference: Some(reference.to_owned()),
    })
}
