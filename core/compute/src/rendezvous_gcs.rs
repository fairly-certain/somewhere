//! Concrete Google Cloud Storage JSON resumable rendezvous adapter over [`RendezvousHttp`].

use std::collections::BTreeMap;
use std::io::Read;

use sha2::{Digest as _, Sha256};

use crate::error::{ProviderError, ProviderRefusal};
use crate::identity::Action;
use crate::rendezvous::{
    CompletedPart, RendezvousCoordinator, RendezvousHttpRequest, RendezvousResumeState,
    RendezvousUploadReceipt, RendezvousUploadRequest, part_sha256, read_exact_or_eof,
};
use crate::rendezvous_sigv4::{RendezvousCredentials, parse_url_origin, percent_encode};
use crate::transfer::reason as transfer_reason;

fn bearer_cred<'a>(
    creds: &'a RendezvousCredentials,
    resource: &str,
) -> Result<&'a str, ProviderError> {
    match creds {
        RendezvousCredentials::Bearer { token } => Ok(token.as_str()),
        RendezvousCredentials::SigV4 { .. } => Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            "GCS rendezvous requires Bearer credentials",
        )
        .action(Action::EXEC)
        .resource(resource)
        .into()),
    }
}

fn validate_same_origin(
    endpoint: &str,
    candidate: &str,
    resource: &str,
) -> Result<(), ProviderError> {
    let expected = parse_url_origin(endpoint.trim());
    let actual = parse_url_origin(candidate.trim());
    if expected.is_none() || expected != actual {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN,
            "GCS resumable session URI origin does not match configured endpoint",
        )
        .action(Action::EXEC)
        .resource(resource)
        .into());
    }
    Ok(())
}

fn parse_gcs_committed_end(range_hdr: &str) -> Option<u64> {
    let tail = range_hdr.trim().strip_prefix("bytes=")?;
    let (_, end) = tail.split_once('-')?;
    end.trim().parse::<u64>().ok()
}

pub(crate) async fn gcs_upload_stream<R: Read>(
    coord: &RendezvousCoordinator<'_>,
    req: &mut RendezvousUploadRequest<'_>,
    object_key: &str,
    expected_sha: &str,
    reader: &mut R,
) -> Result<RendezvousUploadReceipt, ProviderError> {
    let token = bearer_cred(coord.credentials, req.resource)?;
    let base = coord.config.endpoint.trim().trim_end_matches('/');

    let (mut state, mut committed_offset) = match req.checkpoint.take() {
        Some(prev)
            if prev.provider == coord.config.kind
                && prev.bucket == coord.config.bucket
                && prev.object_key == object_key
                && prev.generation == req.generation
                && prev.total_size_bytes == req.total_size_bytes
                && prev.expected_sha256 == expected_sha
                && prev.part_size_bytes == coord.config.part_size_bytes =>
        {
            validate_same_origin(base, &prev.remote_session, req.resource)?;
            let mut hdrs = BTreeMap::new();
            hdrs.insert("authorization".into(), format!("Bearer {token}"));
            hdrs.insert("content-range".into(), "bytes */*".into());
            let probe = coord
                .http
                .send(RendezvousHttpRequest {
                    method: "PUT".into(),
                    url: prev.remote_session.clone(),
                    headers: hdrs,
                    body: Vec::new(),
                })
                .await?;
            if probe.status == 308 {
                let next_off = probe
                    .header("range")
                    .and_then(parse_gcs_committed_end)
                    .map_or(0, |end| end.saturating_add(1));
                (prev, next_off)
            } else if (200..300).contains(&probe.status) {
                (prev, req.total_size_bytes)
            } else if probe.status == 404 || probe.status == 410 {
                (
                    gcs_start_resumable(coord, req, object_key, expected_sha, token).await?,
                    0,
                )
            } else {
                return Err(ProviderError::Failed {
                    reason: crate::error::reason::SW_PROVIDER_FAILED,
                    message: format!(
                        "GCS resumable status probe failed with HTTP {}",
                        probe.status
                    ),
                });
            }
        }
        _ => (
            gcs_start_resumable(coord, req, object_key, expected_sha, token).await?,
            0,
        ),
    };

    if let Some(cb) = req.on_checkpoint.as_deref_mut() {
        cb(&state);
    }

    let part_size = coord.config.part_size_bytes as usize;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let mut part_num = 1u32;
    let mut parts_uploaded = 0u32;
    let mut parts_reused = 0u32;

    let outcome: Result<(), ProviderError> = async {
        loop {
            let chunk = read_exact_or_eof(reader, part_size, req.resource)?;
            if chunk.is_empty() && offset > 0 {
                break;
            }
            let chunk_len = chunk.len() as u64;
            let chunk_end = offset.saturating_add(chunk_len);
            let chunk_sha = part_sha256(&chunk);
            hasher.update(&chunk);

            if chunk_len > 0 && chunk_end <= committed_offset {
                parts_reused += 1;
            } else if chunk_len == 0 {
                let mut hdrs = BTreeMap::new();
                hdrs.insert("authorization".into(), format!("Bearer {token}"));
                hdrs.insert("content-type".into(), "application/octet-stream".into());
                hdrs.insert("content-length".into(), "0".into());
                hdrs.insert("content-range".into(), "bytes */0".into());
                let resp = coord
                    .http
                    .send(RendezvousHttpRequest {
                        method: "PUT".into(),
                        url: state.remote_session.clone(),
                        headers: hdrs,
                        body: Vec::new(),
                    })
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(ProviderError::Failed {
                        reason: crate::error::reason::SW_PROVIDER_FAILED,
                        message: format!(
                            "rendezvous gcs empty upload failed with HTTP {}",
                            resp.status
                        ),
                    });
                }
                parts_uploaded += 1;
            } else {
                let mut sent_from = committed_offset.max(offset);
                let mut sub_attempts = 0u32;
                while sent_from < chunk_end {
                    sub_attempts += 1;
                    if sub_attempts > 32 {
                        return Err(ProviderError::Failed {
                            reason: crate::error::reason::SW_PROVIDER_FAILED,
                            message: "rendezvous gcs chunk exceeded partial-ack retry budget".into(),
                        });
                    }
                    let slice_start = (sent_from - offset) as usize;
                    let sub_body = chunk[slice_start..].to_vec();
                    let mut hdrs = BTreeMap::new();
                    hdrs.insert("authorization".into(), format!("Bearer {token}"));
                    hdrs.insert("content-type".into(), "application/octet-stream".into());
                    hdrs.insert(
                        "content-range".into(),
                        format!(
                            "bytes {sent_from}-{}/{}",
                            chunk_end - 1,
                            req.total_size_bytes
                        ),
                    );
                    let resp = coord
                        .http
                        .send(RendezvousHttpRequest {
                            method: "PUT".into(),
                            url: state.remote_session.clone(),
                            headers: hdrs,
                            body: sub_body,
                        })
                        .await?;
                    let expected_final = chunk_end >= req.total_size_bytes;
                    if (200..300).contains(&resp.status) {
                        committed_offset = chunk_end;
                        sent_from = chunk_end;
                        break;
                    }
                    if resp.status == 308 {
                        let acked_next = resp
                            .header("range")
                            .and_then(parse_gcs_committed_end)
                            .map_or(sent_from, |end| end.saturating_add(1));
                        if acked_next <= sent_from || acked_next > chunk_end {
                            return Err(ProviderRefusal::new(
                                transfer_reason::SW_TRANSFER_INTEGRITY,
                                format!(
                                    "GCS 308 Range acknowledged invalid offset {acked_next} (expected within {}..={chunk_end})",
                                    sent_from + 1
                                ),
                            )
                            .action(Action::EXEC)
                            .resource(req.resource)
                            .into());
                        }
                        committed_offset = acked_next;
                        sent_from = acked_next;
                        if expected_final && sent_from >= chunk_end {
                            return Err(ProviderError::Failed {
                                reason: crate::error::reason::SW_PROVIDER_FAILED,
                                message: "GCS final chunk returned 308 instead of 2xx completion"
                                    .into(),
                            });
                        }
                        continue;
                    }
                    return Err(ProviderError::Failed {
                        reason: crate::error::reason::SW_PROVIDER_FAILED,
                        message: format!(
                            "rendezvous gcs resumable chunk failed with HTTP {}",
                            resp.status
                        ),
                    });
                }
                state.completed_parts.insert(
                    part_num,
                    CompletedPart {
                        part_number: part_num,
                        etag: String::new(),
                        size_bytes: chunk_len,
                        sha256: chunk_sha,
                    },
                );
                parts_uploaded += 1;
                if let Some(cb) = req.on_checkpoint.as_deref_mut() {
                    cb(&state);
                }
            }
            offset = chunk_end;
            part_num = part_num.saturating_add(1);
            if chunk_len == 0 || offset >= req.total_size_bytes {
                break;
            }
        }

        let mut actual_sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(actual_sha, "{b:02x}");
        }
        if offset != req.total_size_bytes || actual_sha != expected_sha {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "GCS rendezvous stream length or SHA-256 mismatch",
            )
            .action(Action::EXEC)
            .resource(req.resource)
            .into());
        }
        Ok(())
    }
    .await;

    if let Err(err) = outcome {
        let is_integrity = matches!(
            &err,
            ProviderError::Refused(r)
                if r.reason == transfer_reason::SW_TRANSFER_INTEGRITY
                    || r.reason == transfer_reason::SW_TRANSFER_REVOKED
        );
        if is_integrity || req.on_checkpoint.is_none() {
            let _ = gcs_abort_resumable(coord, &state.remote_session, req.resource).await;
            let _ = gcs_delete_object(coord, object_key, req.resource).await;
        }
        return Err(err);
    }

    Ok(RendezvousUploadReceipt {
        provider: coord.config.kind,
        bucket: coord.config.bucket.clone(),
        object_key: object_key.to_owned(),
        size_bytes: offset,
        sha256: expected_sha.to_owned(),
        parts_uploaded,
        parts_reused,
    })
}

async fn gcs_start_resumable(
    coord: &RendezvousCoordinator<'_>,
    req: &RendezvousUploadRequest<'_>,
    object_key: &str,
    expected_sha: &str,
    token: &str,
) -> Result<RendezvousResumeState, ProviderError> {
    let base = coord.config.endpoint.trim().trim_end_matches('/');
    let url = format!(
        "{base}/upload/storage/v1/b/{}/o?uploadType=resumable&name={}",
        percent_encode(&coord.config.bucket, false),
        percent_encode(object_key, false),
    );
    let mut hdrs = BTreeMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {token}"));
    hdrs.insert(
        "x-upload-content-type".into(),
        "application/octet-stream".into(),
    );
    hdrs.insert(
        "x-upload-content-length".into(),
        req.total_size_bytes.to_string(),
    );
    let resp = coord
        .http
        .send(RendezvousHttpRequest {
            method: "POST".into(),
            url,
            headers: hdrs,
            body: Vec::new(),
        })
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("GCS resumable init failed with HTTP {}", resp.status),
        });
    }
    let session_uri = resp
        .header("location")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "GCS resumable init missing Location header",
            )
            .action(Action::EXEC)
            .resource(req.resource)
        })?;
    validate_same_origin(base, session_uri, req.resource)?;
    Ok(RendezvousResumeState {
        transfer_id: req.transfer_id.to_owned(),
        provider: coord.config.kind,
        bucket: coord.config.bucket.clone(),
        object_key: object_key.to_owned(),
        remote_session: session_uri.to_owned(),
        part_size_bytes: coord.config.part_size_bytes,
        total_size_bytes: req.total_size_bytes,
        expected_sha256: expected_sha.to_owned(),
        generation: req.generation,
        completed_parts: BTreeMap::new(),
    })
}

pub(crate) async fn gcs_abort_resumable(
    coord: &RendezvousCoordinator<'_>,
    session_uri: &str,
    resource: &str,
) -> Result<(), ProviderError> {
    let token = bearer_cred(coord.credentials, resource)?;
    validate_same_origin(&coord.config.endpoint, session_uri, resource)?;
    let mut hdrs = BTreeMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {token}"));
    let resp = coord
        .http
        .send(RendezvousHttpRequest {
            method: "DELETE".into(),
            url: session_uri.to_owned(),
            headers: hdrs,
            body: Vec::new(),
        })
        .await?;
    if (200..300).contains(&resp.status) || resp.status == 404 || resp.status == 499 {
        Ok(())
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("GCS abort resumable failed with HTTP {}", resp.status),
        })
    }
}

pub(crate) async fn gcs_get_empty(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    resource: &str,
) -> Result<Vec<u8>, ProviderError> {
    let token = bearer_cred(coord.credentials, resource)?;
    let base = coord.config.endpoint.trim().trim_end_matches('/');
    let url = format!(
        "{base}/storage/v1/b/{}/o/{}?alt=media",
        percent_encode(&coord.config.bucket, false),
        percent_encode(object_key, false),
    );
    let mut hdrs = BTreeMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {token}"));
    let resp = coord
        .http
        .send(RendezvousHttpRequest {
            method: "GET".into(),
            url,
            headers: hdrs,
            body: Vec::new(),
        })
        .await?;
    if resp.status == 200 {
        Ok(resp.body)
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("GCS GetObject (empty) failed with HTTP {}", resp.status),
        })
    }
}

pub(crate) async fn gcs_get_range(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    start: u64,
    end_inclusive: u64,
    resource: &str,
) -> Result<Vec<u8>, ProviderError> {
    let token = bearer_cred(coord.credentials, resource)?;
    let base = coord.config.endpoint.trim().trim_end_matches('/');
    let url = format!(
        "{base}/storage/v1/b/{}/o/{}?alt=media",
        percent_encode(&coord.config.bucket, false),
        percent_encode(object_key, false),
    );
    let mut hdrs = BTreeMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {token}"));
    hdrs.insert("range".into(), format!("bytes={start}-{end_inclusive}"));
    let resp = coord
        .http
        .send(RendezvousHttpRequest {
            method: "GET".into(),
            url,
            headers: hdrs,
            body: Vec::new(),
        })
        .await?;
    if resp.status == 200 || resp.status == 206 {
        Ok(resp.body)
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("GCS GetObject failed with HTTP {}", resp.status),
        })
    }
}

pub(crate) async fn gcs_delete_object(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    resource: &str,
) -> Result<(), ProviderError> {
    let token = bearer_cred(coord.credentials, resource)?;
    let base = coord.config.endpoint.trim().trim_end_matches('/');
    let url = format!(
        "{base}/storage/v1/b/{}/o/{}",
        percent_encode(&coord.config.bucket, false),
        percent_encode(object_key, false),
    );
    let mut hdrs = BTreeMap::new();
    hdrs.insert("authorization".into(), format!("Bearer {token}"));
    let resp = coord
        .http
        .send(RendezvousHttpRequest {
            method: "DELETE".into(),
            url,
            headers: hdrs,
            body: Vec::new(),
        })
        .await?;
    if (200..300).contains(&resp.status) || resp.status == 404 {
        Ok(())
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("GCS DeleteObject failed with HTTP {}", resp.status),
        })
    }
}
