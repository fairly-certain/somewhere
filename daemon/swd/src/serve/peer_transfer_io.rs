//! Local `FileTransfer` and peer-pull streaming helpers for [`SwdTransferCopy`].

use axum::http::{HeaderMap, HeaderValue, Method};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, DownloadRangeRequest, FileTransferReply,
    MAX_TRANSFER_CHUNK_BYTES, StageWriteRequest, TransferEntryKind, TransferStatRequest,
    sha256_hex, validate_transfer_mode,
};
use sw_federation::transfer::{
    DEFAULT_PEER_TRANSFER_CHUNK_BYTES, PeerTransferDirection, PeerTransferOpenRequest,
    PeerTransferOpenResponse, PeerTransferTarget, TRANSFER_CHUNK_SHA_HEADER, TRANSFER_EOF_HEADER,
    TRANSFER_PROOF_HEADER, TRANSFER_TOTAL_SIZE_HEADER, reason as transfer_reason,
};
use sw_federation::{PeerTransferHttpRequest, PeerTransferTransport};
use sw_kernel::EffectError;
use sw_transport::TransferCopyResponse;

use super::super::{LocalInstance, SwdPeerTransferBackend, effect_err, map_provider_err};

pub(super) async fn read_local_all(
    backend: &SwdPeerTransferBackend,
    inst: &LocalInstance,
    name: &str,
    clean_path: &str,
    op_id: &str,
    chunk_override: Option<u64>,
) -> Result<(Vec<u8>, String, u32, u32), EffectError> {
    let ft = backend.require_ft(inst)?;
    let op = backend.op_context(op_id);
    let live_gen = backend.check_generation(inst, name, None).await?;
    let st = match ft
        .stat_file(
            &op,
            TransferStatRequest {
                machine: name.to_owned(),
                path: clean_path.to_owned(),
            },
        )
        .await
        .map_err(map_provider_err)?
    {
        FileTransferReply::NotRunning(s) => {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("machine is {}", s.word()),
            ));
        }
        FileTransferReply::Ok(s) => s,
    };
    if !st.exists || st.kind != Some(TransferEntryKind::Regular) {
        return Err(effect_err(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            "source must be an existing regular file",
        ));
    }
    let step = chunk_override
        .unwrap_or(DEFAULT_PEER_TRANSFER_CHUNK_BYTES)
        .min(ft.capabilities().max_response_bytes)
        .clamp(4096, MAX_TRANSFER_CHUNK_BYTES);
    let mut out = Vec::with_capacity(st.size as usize);
    let mut offset = 0u64;
    let mut chunks = 0u32;
    loop {
        let _ = backend.check_generation(inst, name, Some(live_gen)).await?;
        let r = match ft
            .download_range(
                &op,
                DownloadRangeRequest {
                    machine: name.to_owned(),
                    path: clean_path.to_owned(),
                    offset,
                    length: step,
                },
            )
            .await
            .map_err(map_provider_err)?
        {
            FileTransferReply::NotRunning(s) => {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine is {}", s.word()),
                ));
            }
            FileTransferReply::Ok(r) => r,
        };
        if sha256_hex(&r.data) != r.chunk_sha256 {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "local source range SHA-256 mismatch",
            ));
        }
        out.extend_from_slice(&r.data);
        offset = offset.saturating_add(r.data.len() as u64);
        chunks = chunks.saturating_add(1);
        if r.eof || offset >= st.size {
            break;
        }
    }
    if offset != st.size {
        return Err(effect_err(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!(
                "local source truncated: read {offset}, expected {}",
                st.size
            ),
        ));
    }
    let sha = sha256_hex(&out);
    let mode = st
        .mode
        .map(|m| m & 0o777)
        .filter(|m| *m != 0)
        .unwrap_or(0o644);
    Ok((out, sha, mode, chunks))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn write_local_all(
    backend: &SwdPeerTransferBackend,
    inst: &LocalInstance,
    name: &str,
    clean_path: &str,
    op_id: &str,
    bytes: &[u8],
    expected_sha: &str,
    mode: u32,
    chunk_override: Option<u64>,
) -> Result<u32, EffectError> {
    let ft = backend.require_ft(inst)?;
    let op = backend.op_context(op_id);
    let live_gen = backend.check_generation(inst, name, None).await?;
    let clean_mode = validate_transfer_mode(mode, name).map_err(map_provider_err)?;
    let step = chunk_override
        .unwrap_or(DEFAULT_PEER_TRANSFER_CHUNK_BYTES)
        .min(ft.capabilities().max_request_bytes)
        .clamp(4096, MAX_TRANSFER_CHUNK_BYTES) as usize;
    let write_res: Result<u32, EffectError> = async {
        let mut offset = 0u64;
        let mut chunks = 0u32;
        loop {
            let _ = backend.check_generation(inst, name, Some(live_gen)).await?;
            let end = (offset as usize + step).min(bytes.len());
            let slice = bytes[offset as usize..end].to_vec();
            match ft
                .stage_write_range(
                    &op,
                    StageWriteRequest {
                        machine: name.to_owned(),
                        stage_id: op_id.to_owned(),
                        path: clean_path.to_owned(),
                        offset,
                        data: slice,
                    },
                )
                .await
                .map_err(map_provider_err)?
            {
                FileTransferReply::NotRunning(s) => {
                    return Err(effect_err(
                        transfer_reason::SW_TRANSFER_UNSUPPORTED,
                        format!("machine is {}", s.word()),
                    ));
                }
                FileTransferReply::Ok(_) => {}
            }
            offset = end as u64;
            chunks = chunks.saturating_add(1);
            if end >= bytes.len() {
                break;
            }
        }
        match ft
            .commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: name.to_owned(),
                    stage_id: op_id.to_owned(),
                    path: clean_path.to_owned(),
                    expected_size: bytes.len() as u64,
                    expected_sha256: expected_sha.to_owned(),
                    mode: clean_mode,
                },
            )
            .await
            .map_err(map_provider_err)?
        {
            FileTransferReply::NotRunning(s) => Err(effect_err(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("machine is {}", s.word()),
            )),
            FileTransferReply::Ok(_) => Ok(chunks),
        }
    }
    .await;
    if write_res.is_err() {
        let _ = ft
            .abort_staged_file(
                &op,
                AbortStagedRequest {
                    machine: name.to_owned(),
                    stage_id: op_id.to_owned(),
                    path: clean_path.to_owned(),
                },
            )
            .await;
    }
    write_res
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pull_peer_to_local(
    backend: &SwdPeerTransferBackend,
    src_tx: &dyn PeerTransferTransport,
    src_target: PeerTransferTarget,
    dst_inst: &LocalInstance,
    dst_name: &str,
    dst_clean_path: &str,
    op_id: &str,
    mode: u32,
    network_scope: &str,
    chunk_bytes: Option<u64>,
) -> Result<TransferCopyResponse, EffectError> {
    let mut open_hdrs = HeaderMap::new();
    open_hdrs.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let open_body = serde_json::to_vec(&PeerTransferOpenRequest {
        direction: PeerTransferDirection::Pull,
        target: src_target,
        network_scope: network_scope.to_owned(),
        expected_size: None,
        expected_sha256: None,
        mode: None,
        chunk_bytes,
        ttl_secs: None,
    })
    .map_err(|e| effect_err(transfer_reason::SW_TRANSFER_UNSUPPORTED, e.to_string()))?;
    let open_resp = src_tx
        .exchange(PeerTransferHttpRequest {
            method: Method::POST,
            path_and_query: "/v1/peers/transfers/sessions".into(),
            headers: open_hdrs,
            body: open_body,
        })
        .await?;
    if !open_resp.status.is_success() {
        return Err(effect_err(
            transfer_reason::SW_TRANSFER_REVOKED,
            format!("peer pull open failed with HTTP {}", open_resp.status),
        ));
    }
    let opened: PeerTransferOpenResponse = serde_json::from_slice(&open_resp.body)
        .map_err(|e| effect_err(transfer_reason::SW_TRANSFER_INTEGRITY, e.to_string()))?;
    let step = opened
        .chunk_bytes
        .clamp(4096, DEFAULT_PEER_TRANSFER_CHUNK_BYTES);
    let mut proof_hdrs = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&opened.transfer_proof) {
        proof_hdrs.insert(TRANSFER_PROOF_HEADER, v);
    }
    let mut payload = Vec::new();
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let mut pull_chunks = 0u32;
    let expected_total = opened.total_size;
    let pull_res: Result<(), EffectError> = async {
        loop {
            let r = src_tx
                .exchange(PeerTransferHttpRequest {
                    method: Method::GET,
                    path_and_query: format!(
                        "/v1/peers/transfers/{}/ranges?offset={offset}&length={step}",
                        opened.session_id
                    ),
                    headers: proof_hdrs.clone(),
                    body: Vec::new(),
                })
                .await?;
            if !r.status.is_success() {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_REVOKED,
                    format!("peer pull range failed with HTTP {}", r.status),
                ));
            }
            let csha = sha256_hex(&r.body);
            if let Some(claimed) = r
                .headers
                .get(TRANSFER_CHUNK_SHA_HEADER)
                .and_then(|v| v.to_str().ok())
                && claimed != csha
            {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    "peer pull range SHA-256 mismatch",
                ));
            }
            let eof = r
                .headers
                .get(TRANSFER_EOF_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("true");
            let total_hdr = r
                .headers
                .get(TRANSFER_TOTAL_SIZE_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(t) = total_hdr
                && expected_total.is_some_and(|exp| exp != t)
            {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    "peer pull total size changed mid-transfer",
                ));
            }
            hasher.update(&r.body);
            payload.extend_from_slice(&r.body);
            offset = offset.saturating_add(r.body.len() as u64);
            pull_chunks = pull_chunks.saturating_add(1);
            if eof {
                break;
            }
            if r.body.is_empty() {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    "peer pull returned empty non-EOF chunk",
                ));
            }
        }
        if let Some(exp) = expected_total
            && offset != exp
        {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "peer pull source truncated",
            ));
        }
        Ok(())
    }
    .await;
    let _ = src_tx
        .exchange(PeerTransferHttpRequest {
            method: Method::POST,
            path_and_query: format!("/v1/peers/transfers/{}/abort", opened.session_id),
            headers: proof_hdrs,
            body: Vec::new(),
        })
        .await;
    pull_res?;

    let mut sha = String::with_capacity(64);
    for b in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(sha, "{b:02x}");
    }
    let write_chunks = write_local_all(
        backend,
        dst_inst,
        dst_name,
        dst_clean_path,
        op_id,
        &payload,
        &sha,
        mode,
        chunk_bytes,
    )
    .await?;
    Ok(TransferCopyResponse {
        route: "peer_to_local_stream".into(),
        bytes: payload.len() as u64,
        chunks: pull_chunks.saturating_add(write_chunks),
        sha256: sha,
        mode,
        resumed_bytes: 0,
    })
}
