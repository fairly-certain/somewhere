//! Artifact store, bounded tar/tar.gz artifact import, and trusted VMM status routes.

use std::fs::{self, File};
use std::io::{Cursor, Read as _, Write as _};
use std::path::{Component, Path as StdPath, PathBuf};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{Extensions, HeaderMap, header};
use axum::response::Response;
use axum::routing::{get, post};
use flate2::read::GzDecoder;
use sha2::{Digest as _, Sha256};
use sw_machined_core::fs::{open_private_file, rename_atomic, sha256_hex, write_atomic};
use sw_machined_core::protocol::MAX_MESSAGE_SIZE;
use sw_machined_core::wire::{ArtifactDescription, ArtifactReceipt, VmmStatusRecord};
use sw_machined_store::is_sha256_hex;
use tar::{Archive, EntryType};

use crate::error::{ServerError, ServerResult};
use crate::routes::{extract_peer_uid, json_ok, run_blocking, strict_json};
use crate::state::AppState;

/// Maximum raw artifact upload body size (64 MiB).
const MAX_ARTIFACT_UPLOAD_BYTES: usize = 64 << 20;
/// Maximum total extracted bytes allowed from a tar/tar.gz artifact bundle (256 MiB).
const MAX_EXTRACTED_BYTES: u64 = 256 << 20;
/// Maximum accepted size for `manifest.json` inside an artifact bundle (1 MiB).
const MAX_MANIFEST_BYTES: usize = 1 << 20;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/artifacts", get(list_artifacts))
        .route("/v1/artifacts/imports", get(list_artifact_imports))
        .route("/v1/runtime/vmm", get(get_vmm_status))
        .route("/v1/artifacts/{kind}/{digest}", post(import_artifact))
}

/// Returns the canonical on-disk directory `<state_dir>/artifacts/<kind>/<digest>`.
pub(crate) fn artifact_dir(state_dir: &StdPath, kind: &str, digest: &str) -> PathBuf {
    state_dir.join("artifacts").join(kind).join(digest)
}

async fn list_artifacts(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_artifacts()?;
    json_ok(&items)
}

async fn list_artifact_imports(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_artifact_imports()?;
    json_ok(&items)
}

async fn get_vmm_status(State(state): State<AppState>) -> ServerResult<Response> {
    let artifacts = state.store.list_artifacts()?;
    let vmm = artifacts.into_iter().find(|a| a.description.kind == "vmm");
    let status = match vmm {
        Some(record) => VmmStatusRecord {
            version: record
                .description
                .runtime_version
                .unwrap_or_else(|| "unknown".to_owned()),
            architecture: record.description.architecture,
            manifest_sha256: record.description.manifest_sha256,
            installed: true,
            integrity_verified: true,
            boot_tested: record.boot_tested,
            error_code: None,
        },
        None => VmmStatusRecord {
            version: String::new(),
            architecture: std::env::consts::ARCH.to_owned(),
            manifest_sha256: String::new(),
            installed: false,
            integrity_verified: false,
            boot_tested: false,
            error_code: Some("vmm-not-installed".to_owned()),
        },
    };
    json_ok(&status)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        })
}

fn clean_archive_rel_path(raw: &StdPath) -> ServerResult<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => clean.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ServerError::bad_request(
                    "invalid-artifact-archive",
                    format!("unsafe path in artifact archive: {}", raw.display()),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ServerError::bad_request(
            "invalid-artifact-archive",
            "artifact archive entry has an empty path",
        ));
    }
    Ok(clean)
}

fn unpack_tar_bounded(body: &[u8], staging: &StdPath) -> ServerResult<()> {
    let is_gzip = body.len() >= 2 && body[0] == 0x1f && body[1] == 0x8b;
    let cursor = Cursor::new(body);
    let reader: Box<dyn std::io::Read> = if is_gzip {
        Box::new(GzDecoder::new(cursor))
    } else {
        Box::new(cursor)
    };
    let mut archive = Archive::new(reader);
    let entries = archive.entries().map_err(|err| {
        ServerError::bad_request(
            "invalid-artifact-archive",
            format!("read tar entries: {err}"),
        )
    })?;
    let mut total_bytes: u64 = 0;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| {
            ServerError::bad_request(
                "invalid-artifact-archive",
                format!("corrupt tar entry: {err}"),
            )
        })?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|err| {
                ServerError::bad_request(
                    "invalid-artifact-archive",
                    format!("tar entry path: {err}"),
                )
            })?
            .into_owned();
        if entry_type == EntryType::Directory && raw_path == StdPath::new(".") {
            continue;
        }
        let rel = clean_archive_rel_path(&raw_path)?;
        let dst = staging.join(&rel);

        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&dst).map_err(|err| {
                    ServerError::internal(
                        "artifact-stage-failed",
                        format!("mkdir {}: {err}", dst.display()),
                    )
                })?;
            }
            EntryType::Regular => {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).map_err(|err| {
                        ServerError::internal(
                            "artifact-stage-failed",
                            format!("mkdir {}: {err}", parent.display()),
                        )
                    })?;
                }
                let mut out = open_private_file(&dst, 0o600, true, true).map_err(|err| {
                    ServerError::internal(
                        "artifact-stage-failed",
                        format!("create {}: {err}", dst.display()),
                    )
                })?;
                let mut buf = [0u8; 32 << 10];
                loop {
                    let n = entry.read(&mut buf).map_err(|err| {
                        ServerError::bad_request(
                            "invalid-artifact-archive",
                            format!("read tar payload {}: {err}", rel.display()),
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_EXTRACTED_BYTES {
                        return Err(ServerError::new(
                            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                            "artifact-size-limit",
                            "extracted artifact exceeds 256 MiB limit",
                        ));
                    }
                    out.write_all(&buf[..n]).map_err(|err| {
                        ServerError::internal(
                            "artifact-stage-failed",
                            format!("write {}: {err}", dst.display()),
                        )
                    })?;
                }
                out.flush().map_err(|err| {
                    ServerError::internal(
                        "artifact-stage-failed",
                        format!("flush {}: {err}", dst.display()),
                    )
                })?;
            }
            _ => {
                return Err(ServerError::bad_request(
                    "invalid-artifact-archive",
                    format!(
                        "artifact archive contains forbidden entry type {:?} at {}",
                        entry_type,
                        rel.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn verify_extracted_bundle(
    staging: &StdPath,
    kind: &str,
    digest: &str,
) -> ServerResult<ArtifactDescription> {
    let manifest_path = staging.join("manifest.json");
    let meta = fs::symlink_metadata(&manifest_path).map_err(|_| {
        ServerError::bad_request(
            "artifact-manifest-missing",
            "artifact archive must contain manifest.json",
        )
    })?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(ServerError::bad_request(
            "artifact-manifest-invalid",
            "manifest.json must be a regular file within 1 MiB",
        ));
    }
    let manifest_bytes = fs::read(&manifest_path).map_err(|err| {
        ServerError::internal(
            "artifact-manifest-read",
            format!("read manifest.json: {err}"),
        )
    })?;
    let actual_manifest_sha = sha256_hex(&manifest_bytes);
    if actual_manifest_sha != digest {
        return Err(ServerError::bad_request(
            "artifact-digest-mismatch",
            "manifest.json SHA-256 does not match request URL digest",
        ));
    }
    let raw_manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|err| {
            ServerError::bad_request(
                "artifact-manifest-invalid",
                "manifest.json is not valid JSON",
            )
            .with_detail(err.to_string())
        })?;
    let m_kind = raw_manifest
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if m_kind != kind {
        return Err(ServerError::bad_request(
            "artifact-digest-mismatch",
            "artifact manifest kind does not match request URL",
        ));
    }
    if let Some(embedded) = raw_manifest
        .get("manifest_sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        && embedded != digest
    {
        return Err(ServerError::bad_request(
            "artifact-digest-mismatch",
            "artifact manifest digest does not match request URL",
        ));
    }
    let arch = raw_manifest
        .get("architecture")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    if arch.trim().is_empty() {
        return Err(ServerError::bad_request(
            "artifact-manifest-invalid",
            "artifact manifest requires non-empty architecture",
        ));
    }
    let mut files = Vec::new();
    if let Some(arr) = raw_manifest
        .get("files")
        .and_then(serde_json::Value::as_array)
    {
        for item in arr {
            files.push(serde_json::from_value::<
                sw_machined_core::wire::ArtifactFileRecord,
            >(item.clone())?);
        }
    } else if let Some(map) = raw_manifest
        .get("files")
        .and_then(serde_json::Value::as_object)
    {
        for item in map.values() {
            files.push(serde_json::from_value::<
                sw_machined_core::wire::ArtifactFileRecord,
            >(item.clone())?);
        }
    }
    let description = ArtifactDescription {
        kind: kind.to_owned(),
        manifest_sha256: actual_manifest_sha,
        architecture: arch,
        guest_user: raw_manifest
            .get("guest_user")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        kernel_release: raw_manifest
            .get("kernel_release")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        runtime_version: raw_manifest
            .get("runtime_version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        files,
    };
    for file in &description.files {
        let rel = clean_archive_rel_path(StdPath::new(&file.path))?;
        let full = staging.join(&rel);
        let fmeta = fs::symlink_metadata(&full).map_err(|_| {
            ServerError::bad_request(
                "artifact-file-missing",
                format!("manifest file missing from archive: {}", rel.display()),
            )
        })?;
        if !fmeta.is_file() {
            return Err(ServerError::bad_request(
                "artifact-file-invalid",
                format!("manifest file is not a regular file: {}", rel.display()),
            ));
        }
        let mut reader = File::open(&full).map_err(|err| {
            ServerError::internal(
                "artifact-file-read",
                format!("open {}: {err}", full.display()),
            )
        })?;
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hasher = Sha256::new();
        let mut seen: i64 = 0;
        let mut buf = [0u8; 32 << 10];
        loop {
            let n = reader.read(&mut buf).map_err(|err| {
                ServerError::internal(
                    "artifact-file-read",
                    format!("read {}: {err}", full.display()),
                )
            })?;
            if n == 0 {
                break;
            }
            seen += n as i64;
            hasher.update(&buf[..n]);
        }
        if file.bytes > 0 && seen != file.bytes {
            return Err(ServerError::bad_request(
                "artifact-file-size-mismatch",
                format!("manifest file size mismatch for {}", rel.display()),
            ));
        }
        let got_sha: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if got_sha != file.sha256 {
            return Err(ServerError::bad_request(
                "artifact-digest-mismatch",
                format!("manifest file SHA-256 mismatch for {}", rel.display()),
            ));
        }
    }
    Ok(description)
}

fn commit_staging_dir(staging: &StdPath, final_dir: &StdPath) -> ServerResult<()> {
    if final_dir.exists() {
        let _ = fs::remove_dir_all(staging);
        return Ok(());
    }
    rename_atomic(staging, final_dir).map_err(|err| {
        ServerError::internal(
            "artifact-commit-failed",
            format!(
                "rename {} -> {}: {err}",
                staging.display(),
                final_dir.display()
            ),
        )
    })
}

async fn import_artifact(
    State(state): State<AppState>,
    ext: Extensions,
    headers: HeaderMap,
    Path((kind, digest)): Path<(String, String)>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    if !matches!(kind.as_str(), "image" | "kernel" | "vmm") {
        return Err(ServerError::bad_request(
            "invalid-artifact-kind",
            "artifact kind must be image, kernel, or vmm",
        ));
    }
    if !is_sha256_hex(&digest) {
        return Err(ServerError::bad_request(
            "invalid-artifact-digest",
            "artifact digest must be 64 lowercase hex characters",
        ));
    }
    if body.is_empty() {
        return Err(ServerError::bad_request(
            "empty-artifact",
            "artifact upload body must not be empty",
        ));
    }
    if body.len() > MAX_ARTIFACT_UPLOAD_BYTES {
        return Err(ServerError::new(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            "artifact-size-limit",
            "artifact upload exceeds 64 MiB limit",
        ));
    }
    let json_mode = is_json_content_type(&headers);
    let receipt = run_blocking(move || {
        import_artifact_blocking(&state, actor, &kind, &digest, &body, json_mode)
    })
    .await?;
    json_ok(&receipt)
}

fn import_artifact_blocking(
    state: &AppState,
    actor: u32,
    kind: &str,
    digest: &str,
    body: &Bytes,
    json_mode: bool,
) -> ServerResult<ArtifactReceipt> {
    if let Some(existing) = state.store.get_artifact(kind, digest)? {
        let final_dir = artifact_dir(&state.state_dir, kind, digest);
        if final_dir.is_dir() {
            let imp = state
                .store
                .begin_artifact_import(None, &existing.description, actor)?;
            let _ = state.store.advance_artifact_import(&imp.id, "verified")?;
            let artifact = state.store.complete_artifact_import(&imp.id)?;
            return Ok(ArtifactReceipt {
                import_id: imp.id,
                artifact,
                already_present: true,
            });
        }
    }

    let kind_dir = state.state_dir.join("artifacts").join(kind);
    fs::create_dir_all(&kind_dir).map_err(|err| {
        ServerError::internal(
            "artifact-stage-failed",
            format!("mkdir {}: {err}", kind_dir.display()),
        )
    })?;
    let final_dir = artifact_dir(&state.state_dir, kind, digest);

    if json_mode {
        let description: ArtifactDescription = strict_json(
            body,
            MAX_MESSAGE_SIZE,
            "invalid-artifact-request",
            "expected a valid artifact description JSON body",
        )?;
        if description.kind != kind
            || description.manifest_sha256 != digest
            || description.architecture.trim().is_empty()
        {
            return Err(ServerError::bad_request(
                "artifact-digest-mismatch",
                "artifact payload kind, digest, and non-empty architecture must match request URL",
            ));
        }
        let imp = state
            .store
            .begin_artifact_import(None, &description, actor)?;
        let staging = kind_dir.join(format!(".staging-{}", imp.id));
        let res = (|| -> ServerResult<ArtifactReceipt> {
            fs::create_dir_all(&staging).map_err(|err| {
                ServerError::internal("artifact-stage-failed", format!("mkdir staging: {err}"))
            })?;
            let manifest_bytes = serde_json::to_vec(&description)?;
            write_atomic(
                &staging.join("manifest.json"),
                &manifest_bytes,
                0o600,
                0o700,
            )
            .map_err(|err| {
                ServerError::internal(
                    "artifact-stage-failed",
                    format!("write manifest.json: {err}"),
                )
            })?;
            let _ = state.store.advance_artifact_import(&imp.id, "verified")?;
            commit_staging_dir(&staging, &final_dir)?;
            let artifact = state.store.complete_artifact_import(&imp.id)?;
            Ok(ArtifactReceipt {
                import_id: imp.id.clone(),
                artifact,
                already_present: false,
            })
        })();
        if res.is_err() {
            let _ = fs::remove_dir_all(&staging);
            let _ = state
                .store
                .fail_artifact_import(&imp.id, "artifact-import-failed");
        }
        return res;
    }

    // Raw tar / tar.gz upload path.
    let placeholder = ArtifactDescription {
        kind: kind.to_owned(),
        manifest_sha256: digest.to_owned(),
        architecture: std::env::consts::ARCH.to_owned(),
        guest_user: None,
        kernel_release: None,
        runtime_version: None,
        files: Vec::new(),
    };
    let imp = state
        .store
        .begin_artifact_import(None, &placeholder, actor)?;
    let staging = kind_dir.join(format!(".staging-{}", imp.id));
    let res = (|| -> ServerResult<ArtifactReceipt> {
        fs::create_dir_all(&staging).map_err(|err| {
            ServerError::internal("artifact-stage-failed", format!("mkdir staging: {err}"))
        })?;
        unpack_tar_bounded(body, &staging)?;
        let verified_desc = verify_extracted_bundle(&staging, kind, digest)?;
        // Persist verified description on the import row before completing.
        let desc_bytes = serde_json::to_vec(&verified_desc)?;
        state.store.with_write_tx(|tx| {
            tx.execute(
                "UPDATE artifact_imports SET description=?1 WHERE id=?2",
                (&desc_bytes, &imp.id),
            )?;
            Ok(())
        })?;
        let _ = state.store.advance_artifact_import(&imp.id, "verified")?;
        commit_staging_dir(&staging, &final_dir)?;
        let artifact = state.store.complete_artifact_import(&imp.id)?;
        Ok(ArtifactReceipt {
            import_id: imp.id.clone(),
            artifact,
            already_present: false,
        })
    })();
    if res.is_err() {
        let _ = fs::remove_dir_all(&staging);
        let _ = state
            .store
            .fail_artifact_import(&imp.id, "artifact-import-failed");
    }
    res
}
