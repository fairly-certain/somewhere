//! Concrete AWS S3 and Cloudflare R2 SigV4 multipart rendezvous adapter over [`RendezvousHttp`].

use std::collections::BTreeMap;
use std::io::Read;

use sha2::{Digest as _, Sha256};

use crate::error::{ProviderError, ProviderRefusal};
use crate::identity::Action;
use crate::rendezvous::{
    CompletedPart, RendezvousCoordinator, RendezvousHttpRequest, RendezvousHttpResponse,
    RendezvousResumeState, RendezvousUploadReceipt, RendezvousUploadRequest, part_sha256,
    read_exact_or_eof,
};
use crate::rendezvous_sigv4::{
    RendezvousCredentials, build_complete_multipart_xml, extract_xml_tag, parse_list_parts_xml,
    parse_url_origin, percent_encode, sign_s3_headers,
};
use crate::transfer::reason as transfer_reason;

fn sigv4_creds<'a>(
    creds: &'a RendezvousCredentials,
    resource: &str,
) -> Result<(&'a str, &'a str, Option<&'a str>), ProviderError> {
    match creds {
        RendezvousCredentials::SigV4 {
            access_key_id,
            secret_access_key,
            session_token,
        } => Ok((access_key_id, secret_access_key, session_token.as_deref())),
        RendezvousCredentials::Bearer { .. } => Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            "S3/R2 rendezvous requires SigV4 credentials",
        )
        .action(Action::EXEC)
        .resource(resource)
        .into()),
    }
}

fn s3_url_and_uri(
    endpoint: &str,
    bucket: &str,
    object_key: &str,
    query: &[(&str, &str)],
    resource: &str,
) -> Result<(String, String, String), ProviderError> {
    let base = endpoint.trim().trim_end_matches('/');
    let (_, authority) = parse_url_origin(base).ok_or_else(|| {
        ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            "invalid rendezvous endpoint",
        )
        .action(Action::EXEC)
        .resource(resource)
    })?;
    let canonical_uri = format!(
        "/{}/{}",
        percent_encode(bucket, false),
        percent_encode(object_key, true)
    );
    let mut url = format!("{base}{canonical_uri}");
    if !query.is_empty() {
        let qs = query
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    format!("{}=", percent_encode(k, false))
                } else {
                    format!("{}={}", percent_encode(k, false), percent_encode(v, false))
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        url.push('?');
        url.push_str(&qs);
    }
    Ok((url, authority.to_owned(), canonical_uri))
}

async fn s3_call(
    coord: &RendezvousCoordinator<'_>,
    method: &str,
    object_key: &str,
    query: &[(&str, &str)],
    extra_headers: BTreeMap<String, String>,
    body: Vec<u8>,
    resource: &str,
) -> Result<RendezvousHttpResponse, ProviderError> {
    let (ak, sk, tok) = sigv4_creds(coord.credentials, resource)?;
    let (url, host, canonical_uri) = s3_url_and_uri(
        &coord.config.endpoint,
        &coord.config.bucket,
        object_key,
        query,
        resource,
    )?;
    let mut headers = extra_headers;
    let signed = sign_s3_headers(
        method,
        &host,
        &canonical_uri,
        query,
        &headers,
        &body,
        &coord.config.region,
        coord.clock.now(),
        ak,
        sk,
        tok,
    );
    headers.extend(signed);
    coord
        .http
        .send(RendezvousHttpRequest {
            method: method.to_owned(),
            url,
            headers,
            body,
        })
        .await
}

pub(crate) async fn s3_list_all_parts(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    upload_id: &str,
    resource: &str,
) -> Result<Option<BTreeMap<u32, (String, u64)>>, ProviderError> {
    const MAX_LIST_PAGES: usize = 100;
    let mut remote_parts = BTreeMap::new();
    let mut marker: Option<String> = None;
    for _ in 0..MAX_LIST_PAGES {
        let mut query: Vec<(&str, &str)> = Vec::with_capacity(2);
        if let Some(m) = marker.as_deref() {
            query.push(("part-number-marker", m));
        }
        query.push(("uploadId", upload_id));
        let resp = s3_call(
            coord,
            "GET",
            object_key,
            &query,
            BTreeMap::new(),
            Vec::new(),
            resource,
        )
        .await?;
        if resp.status == 404 || resp.status == 410 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous {} ListParts failed with HTTP {}",
                    coord.config.kind.as_str(),
                    resp.status
                ),
            });
        }
        let xml = String::from_utf8_lossy(&resp.body);
        if let Some(err_code) = extract_xml_tag(&xml, "Code") {
            if err_code == "NoSuchUpload" {
                return Ok(None);
            }
            return Err(ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_FAILED,
                message: format!("rendezvous ListParts XML error: {err_code}"),
            });
        }
        for (n, etag, sz) in parse_list_parts_xml(&xml) {
            remote_parts.insert(n, (etag, sz));
        }
        let truncated =
            extract_xml_tag(&xml, "IsTruncated").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if !truncated {
            return Ok(Some(remote_parts));
        }
        let next_marker = extract_xml_tag(&xml, "NextPartNumberMarker")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    "ListParts truncated response missing NextPartNumberMarker",
                )
                .action(Action::EXEC)
                .resource(resource)
            })?;
        if marker.as_deref() == Some(next_marker.as_str()) {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "ListParts pagination marker did not advance",
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        marker = Some(next_marker);
    }
    Err(ProviderRefusal::new(
        transfer_reason::SW_TRANSFER_INTEGRITY,
        "ListParts exceeded maximum pagination depth",
    )
    .action(Action::EXEC)
    .resource(resource)
    .into())
}

pub(crate) async fn s3_upload_stream<R: Read>(
    coord: &RendezvousCoordinator<'_>,
    req: &mut RendezvousUploadRequest<'_>,
    object_key: &str,
    expected_sha: &str,
    reader: &mut R,
) -> Result<RendezvousUploadReceipt, ProviderError> {
    let planned_part_size = coord
        .config
        .plan_part_size(req.total_size_bytes, req.resource)?;
    let mut state = match req.checkpoint.take() {
        Some(prev)
            if prev.provider == coord.config.kind
                && prev.bucket == coord.config.bucket
                && prev.object_key == object_key
                && prev.generation == req.generation
                && prev.total_size_bytes == req.total_size_bytes
                && prev.expected_sha256 == expected_sha
                && prev.part_size_bytes == planned_part_size =>
        {
            match s3_list_all_parts(coord, object_key, &prev.remote_session, req.resource).await? {
                Some(remote_parts) => {
                    let mut verified = prev;
                    verified.completed_parts.retain(|num, cp| {
                        remote_parts.get(num).is_some_and(|(re, rsz)| {
                            re == &cp.etag && (*rsz == 0 || *rsz == cp.size_bytes)
                        })
                    });
                    verified
                }
                None => {
                    s3_create_multipart(coord, req, object_key, expected_sha, planned_part_size)
                        .await?
                }
            }
        }
        _ => s3_create_multipart(coord, req, object_key, expected_sha, planned_part_size).await?,
    };

    if let Some(cb) = req.on_checkpoint.as_deref_mut() {
        cb(&state);
    }

    let part_size = planned_part_size as usize;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut total_read = 0u64;
    let mut part_num = 1u32;
    let mut parts_uploaded = 0u32;
    let mut parts_reused = 0u32;

    let upload_outcome: Result<(), ProviderError> = async {
        loop {
            let chunk = read_exact_or_eof(reader, part_size, req.resource)?;
            if chunk.is_empty() && total_read > 0 {
                break;
            }
            let chunk_sha = part_sha256(&chunk);
            hasher.update(&chunk);
            total_read = total_read.saturating_add(chunk.len() as u64);

            let already_valid = state.completed_parts.get(&part_num).is_some_and(|cp| {
                cp.size_bytes == chunk.len() as u64 && cp.sha256 == chunk_sha
            });
            if already_valid {
                parts_reused += 1;
            } else {
                let pnum_s = part_num.to_string();
                let resp = s3_call(
                    coord,
                    "PUT",
                    object_key,
                    &[
                        ("partNumber", pnum_s.as_str()),
                        ("uploadId", state.remote_session.as_str()),
                    ],
                    BTreeMap::new(),
                    chunk.clone(),
                    req.resource,
                )
                .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(ProviderError::Failed {
                        reason: crate::error::reason::SW_PROVIDER_FAILED,
                        message: format!(
                            "rendezvous {} UploadPart {part_num} failed with HTTP {}",
                            coord.config.kind.as_str(),
                            resp.status
                        ),
                    });
                }
                let etag = resp
                    .header("etag")
                    .map(|e| e.trim_matches('"').to_owned())
                    .filter(|e| !e.is_empty())
                    .ok_or_else(|| {
                        ProviderRefusal::new(
                            transfer_reason::SW_TRANSFER_INTEGRITY,
                            format!("UploadPart {part_num} response missing ETag"),
                        )
                        .action(Action::EXEC)
                        .resource(req.resource)
                    })?;
                state.completed_parts.insert(
                    part_num,
                    CompletedPart {
                        part_number: part_num,
                        etag,
                        size_bytes: chunk.len() as u64,
                        sha256: chunk_sha,
                    },
                );
                parts_uploaded += 1;
                if let Some(cb) = req.on_checkpoint.as_deref_mut() {
                    cb(&state);
                }
            }
            part_num = part_num.saturating_add(1);
            if chunk.is_empty() || total_read >= req.total_size_bytes {
                break;
            }
        }

        let mut actual_sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(actual_sha, "{b:02x}");
        }
        if total_read != req.total_size_bytes || actual_sha != expected_sha {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "rendezvous source stream length or SHA-256 mismatch before CompleteMultipartUpload",
            )
            .action(Action::EXEC)
            .resource(req.resource)
            .into());
        }

        let ordered: Vec<(u32, &str)> = state
            .completed_parts
            .iter()
            .map(|(n, cp)| (*n, cp.etag.as_str()))
            .collect();
        let xml = build_complete_multipart_xml(&ordered);
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".into(), "application/xml".into());
        let complete = s3_call(
            coord,
            "POST",
            object_key,
            &[("uploadId", state.remote_session.as_str())],
            hdrs,
            xml,
            req.resource,
        )
        .await?;
        if !(200..300).contains(&complete.status) {
            return Err(ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous {} CompleteMultipartUpload failed with HTTP {}",
                    coord.config.kind.as_str(),
                    complete.status
                ),
            });
        }
        // S3 can return HTTP 200 containing an <Error> XML body during CompleteMultipartUpload.
        let complete_xml = String::from_utf8_lossy(&complete.body);
        if let Some(err_code) = extract_xml_tag(&complete_xml, "Code") {
            return Err(ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous {} CompleteMultipartUpload XML error: {err_code}",
                    coord.config.kind.as_str()
                ),
            });
        }
        if !complete_xml.contains("<CompleteMultipartUploadResult")
            || extract_xml_tag(&complete_xml, "ETag").is_none()
        {
            return Err(ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_FAILED,
                message: format!(
                    "rendezvous {} CompleteMultipartUpload missing CompleteMultipartUploadResult/ETag",
                    coord.config.kind.as_str()
                ),
            });
        }
        Ok(())
    }
    .await;

    if let Err(err) = upload_outcome {
        let is_integrity = matches!(
            &err,
            ProviderError::Refused(r)
                if r.reason == transfer_reason::SW_TRANSFER_INTEGRITY
                    || r.reason == transfer_reason::SW_TRANSFER_REVOKED
        );
        if is_integrity || req.on_checkpoint.is_none() {
            let _ =
                s3_abort_multipart(coord, object_key, &state.remote_session, req.resource).await;
        }
        return Err(err);
    }

    Ok(RendezvousUploadReceipt {
        provider: coord.config.kind,
        bucket: coord.config.bucket.clone(),
        object_key: object_key.to_owned(),
        size_bytes: total_read,
        sha256: expected_sha.to_owned(),
        parts_uploaded,
        parts_reused,
    })
}

async fn s3_create_multipart(
    coord: &RendezvousCoordinator<'_>,
    req: &RendezvousUploadRequest<'_>,
    object_key: &str,
    expected_sha: &str,
    part_size_bytes: u64,
) -> Result<RendezvousResumeState, ProviderError> {
    let resp = s3_call(
        coord,
        "POST",
        object_key,
        &[("uploads", "")],
        BTreeMap::new(),
        Vec::new(),
        req.resource,
    )
    .await?;
    if !(200..300).contains(&resp.status) {
        return Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!(
                "rendezvous {} CreateMultipartUpload failed with HTTP {}",
                coord.config.kind.as_str(),
                resp.status
            ),
        });
    }
    let xml = String::from_utf8_lossy(&resp.body);
    let upload_id = extract_xml_tag(&xml, "UploadId").ok_or_else(|| {
        ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            "CreateMultipartUpload response missing <UploadId>",
        )
        .action(Action::EXEC)
        .resource(req.resource)
    })?;
    Ok(RendezvousResumeState {
        transfer_id: req.transfer_id.to_owned(),
        provider: coord.config.kind,
        bucket: coord.config.bucket.clone(),
        object_key: object_key.to_owned(),
        remote_session: upload_id,
        part_size_bytes,
        total_size_bytes: req.total_size_bytes,
        expected_sha256: expected_sha.to_owned(),
        generation: req.generation,
        completed_parts: BTreeMap::new(),
    })
}

pub(crate) async fn s3_abort_multipart(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    upload_id: &str,
    resource: &str,
) -> Result<(), ProviderError> {
    let resp = s3_call(
        coord,
        "DELETE",
        object_key,
        &[("uploadId", upload_id)],
        BTreeMap::new(),
        Vec::new(),
        resource,
    )
    .await?;
    if (200..300).contains(&resp.status) || resp.status == 404 {
        Ok(())
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("AbortMultipartUpload failed with HTTP {}", resp.status),
        })
    }
}

pub(crate) async fn s3_get_empty(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    resource: &str,
) -> Result<Vec<u8>, ProviderError> {
    let resp = s3_call(
        coord,
        "GET",
        object_key,
        &[],
        BTreeMap::new(),
        Vec::new(),
        resource,
    )
    .await?;
    if resp.status == 200 {
        Ok(resp.body)
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!(
                "rendezvous GetObject (empty) failed with HTTP {}",
                resp.status
            ),
        })
    }
}

pub(crate) async fn s3_get_range(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    start: u64,
    end_inclusive: u64,
    resource: &str,
) -> Result<Vec<u8>, ProviderError> {
    let mut hdrs = BTreeMap::new();
    hdrs.insert("range".into(), format!("bytes={start}-{end_inclusive}"));
    let resp = s3_call(coord, "GET", object_key, &[], hdrs, Vec::new(), resource).await?;
    if resp.status == 200 || resp.status == 206 {
        Ok(resp.body)
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("rendezvous GetObject failed with HTTP {}", resp.status),
        })
    }
}

pub(crate) async fn s3_delete_object(
    coord: &RendezvousCoordinator<'_>,
    object_key: &str,
    resource: &str,
) -> Result<(), ProviderError> {
    let resp = s3_call(
        coord,
        "DELETE",
        object_key,
        &[],
        BTreeMap::new(),
        Vec::new(),
        resource,
    )
    .await?;
    if (200..300).contains(&resp.status) || resp.status == 404 {
        Ok(())
    } else {
        Err(ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_FAILED,
            message: format!("rendezvous DeleteObject failed with HTTP {}", resp.status),
        })
    }
}
