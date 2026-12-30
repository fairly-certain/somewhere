//! Bounded disk-backed and direct-streaming `FileTransfer` helpers for [`SwdTransferCopy`].
//!
//! Guarantees O(chunk_size) memory usage (never buffering whole payloads in RAM), verifies
//! advertised source SHA-256 digests and destination commit receipts, preserves executable modes,
//! and fails closed on zero-progress empty non-EOF ranges.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use axum::http::{HeaderMap, HeaderValue, Method};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, DownloadRangeRequest, FileTransferReply,
    MAX_TRANSFER_CHUNK_BYTES, StageWriteRequest, TransferEntryKind, TransferStatRequest,
    normalize_sha256_hex, sha256_hex, validate_transfer_mode,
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

pub(super) struct StagedLocalSource {
    pub(super) file: File,
    pub(super) size: u64,
    pub(super) sha256: String,
    pub(super) mode: u32,
    pub(super) chunks: u32,
}

/// Streams a local machine regular file into an anonymous private temporary file (`O_TMPFILE` /
/// unlinked temp file) in bounded chunks without ever holding the entire payload in RAM.
pub(super) async fn stream_local_to_temp_file(
    backend: &SwdPeerTransferBackend,
    inst: &LocalInstance,
    name: &str,
    clean_path: &str,
    op_id: &str,
    chunk_override: Option<u64>,
) -> Result<StagedLocalSource, EffectError> {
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
    let expected_src_sha = match st.sha256.as_deref() {
        Some(raw) => Some(normalize_sha256_hex(raw, name).map_err(map_provider_err)?),
        None => None,
    };
    let step = chunk_override
        .unwrap_or(DEFAULT_PEER_TRANSFER_CHUNK_BYTES)
        .min(ft.capabilities().max_response_bytes)
        .clamp(4096, MAX_TRANSFER_CHUNK_BYTES);
    let mut tmp = tempfile::tempfile().map_err(|e| {
        effect_err(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!("create private transfer temp file: {e}"),
        )
    })?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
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
        if r.data.is_empty() && !r.eof {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "local source returned empty non-EOF range",
            ));
        }
        hasher.update(&r.data);
        tmp.write_all(&r.data).map_err(|e| {
            effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                format!("write transfer temp file: {e}"),
            )
        })?;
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
    let mut sha = String::with_capacity(64);
    for b in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(sha, "{b:02x}");
    }
    if let Some(exp) = expected_src_sha
        && sha != exp
    {
        return Err(effect_err(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            "local source SHA-256 changed between stat and download",
        ));
    }
    tmp.seek(SeekFrom::Start(0)).map_err(|e| {
        effect_err(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!("rewind transfer temp file: {e}"),
        )
    })?;
    let mode = st
        .mode
        .map(|m| m & 0o777)
        .filter(|m| *m != 0)
        .unwrap_or(0o644);
    Ok(StagedLocalSource {
        file: tmp,
        size: offset,
        sha256: sha,
        mode,
        chunks,
    })
}

/// Streams bounded chunks from `src` into a local machine's `FileTransfer` staging and commits
/// atomically, validating the destination commit receipt's length and SHA-256 digest.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_file_to_local(
    backend: &SwdPeerTransferBackend,
    inst: &LocalInstance,
    name: &str,
    clean_path: &str,
    op_id: &str,
    src: &mut File,
    expected_size: u64,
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
    src.seek(SeekFrom::Start(0)).map_err(|e| {
        effect_err(
            transfer_reason::SW_TRANSFER_INTEGRITY,
            format!("rewind staged file: {e}"),
        )
    })?;
    let write_res: Result<u32, EffectError> = async {
        let mut offset = 0u64;
        let mut chunks = 0u32;
        let mut buf = vec![0u8; step];
        loop {
            let _ = backend.check_generation(inst, name, Some(live_gen)).await?;
            let mut filled = 0usize;
            while filled < step {
                match src.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(effect_err(
                            transfer_reason::SW_TRANSFER_INTEGRITY,
                            format!("read staged file: {e}"),
                        ));
                    }
                }
            }
            if filled == 0 && offset > 0 {
                break;
            }
            match ft
                .stage_write_range(
                    &op,
                    StageWriteRequest {
                        machine: name.to_owned(),
                        stage_id: op_id.to_owned(),
                        path: clean_path.to_owned(),
                        offset,
                        data: buf[..filled].to_vec(),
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
            offset = offset.saturating_add(filled as u64);
            chunks = chunks.saturating_add(1);
            if filled == 0 || offset >= expected_size {
                break;
            }
        }
        if offset != expected_size {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                format!("staged stream length {offset} != expected {expected_size}"),
            ));
        }
        match ft
            .commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: name.to_owned(),
                    stage_id: op_id.to_owned(),
                    path: clean_path.to_owned(),
                    expected_size,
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
            FileTransferReply::Ok(c) => {
                if c.size != expected_size || !c.sha256.eq_ignore_ascii_case(expected_sha) {
                    return Err(effect_err(
                        transfer_reason::SW_TRANSFER_INTEGRITY,
                        "destination commit receipt size or SHA-256 mismatch",
                    ));
                }
                Ok(chunks)
            }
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

/// Streams verified chunks directly from a remote peer pull session into a local machine's
/// `FileTransfer` staging area with zero whole-file RAM buffering, validating advertised source
/// digests, destination receipts, and preserving source executable permissions by default.
#[allow(clippy::too_many_arguments)]
pub(super) async fn pull_peer_to_local(
    backend: &SwdPeerTransferBackend,
    src_tx: &dyn PeerTransferTransport,
    src_target: PeerTransferTarget,
    dst_inst: &LocalInstance,
    dst_name: &str,
    dst_clean_path: &str,
    op_id: &str,
    mode_override: Option<u32>,
    network_scope: &str,
    chunk_bytes: Option<u64>,
) -> Result<TransferCopyResponse, EffectError> {
    let ft = backend.require_ft(dst_inst)?;
    let op = backend.op_context(op_id);
    let dst_gen = backend.check_generation(dst_inst, dst_name, None).await?;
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
    let effective_mode = match mode_override {
        Some(explicit) => explicit & 0o777,
        None => opened
            .mode
            .map(|m| m & 0o777)
            .filter(|m| *m != 0)
            .unwrap_or(0o644),
    };
    let clean_mode = validate_transfer_mode(effective_mode, dst_name).map_err(map_provider_err)?;
    let expected_src_sha = match opened.sha256.as_deref() {
        Some(raw) => Some(normalize_sha256_hex(raw, dst_name).map_err(map_provider_err)?),
        None => None,
    };
    let step = opened
        .chunk_bytes
        .min(ft.capabilities().max_request_bytes)
        .clamp(4096, DEFAULT_PEER_TRANSFER_CHUNK_BYTES);
    let mut proof_hdrs = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&opened.transfer_proof) {
        proof_hdrs.insert(TRANSFER_PROOF_HEADER, v);
    }
    let expected_total = opened.total_size;
    let stream_res: Result<(u64, u32, String), EffectError> = async {
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let mut chunks = 0u32;
        let mut observed_total: Option<u64> = None;
        loop {
            let _ = backend
                .check_generation(dst_inst, dst_name, Some(dst_gen))
                .await?;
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
            if let Some(t) = total_hdr {
                if expected_total.is_some_and(|exp| exp != t)
                    || observed_total.is_some_and(|obs| obs != t)
                {
                    return Err(effect_err(
                        transfer_reason::SW_TRANSFER_INTEGRITY,
                        "peer pull total size changed mid-transfer",
                    ));
                }
                observed_total = Some(t);
            }
            let n = r.body.len() as u64;
            hasher.update(&r.body);
            if n > 0 || offset == 0 {
                match ft
                    .stage_write_range(
                        &op,
                        StageWriteRequest {
                            machine: dst_name.to_owned(),
                            stage_id: op_id.to_owned(),
                            path: dst_clean_path.to_owned(),
                            offset,
                            data: r.body,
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
                chunks = chunks.saturating_add(1);
            }
            offset = offset.saturating_add(n);
            if eof {
                break;
            }
            if n == 0 {
                return Err(effect_err(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    "peer pull returned empty non-EOF chunk",
                ));
            }
        }
        if let Some(exp) = expected_total.or(observed_total)
            && offset != exp
        {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "peer pull source truncated",
            ));
        }
        let mut sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(sha, "{b:02x}");
        }
        if let Some(exp) = expected_src_sha
            && sha != exp
        {
            return Err(effect_err(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "peer pull source SHA-256 mismatch against opened metadata",
            ));
        }
        match ft
            .commit_staged_file(
                &op,
                CommitStagedRequest {
                    machine: dst_name.to_owned(),
                    stage_id: op_id.to_owned(),
                    path: dst_clean_path.to_owned(),
                    expected_size: offset,
                    expected_sha256: sha.clone(),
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
            FileTransferReply::Ok(c) => {
                if c.size != offset || !c.sha256.eq_ignore_ascii_case(&sha) {
                    return Err(effect_err(
                        transfer_reason::SW_TRANSFER_INTEGRITY,
                        "destination commit receipt size or SHA-256 mismatch",
                    ));
                }
                Ok((offset, chunks, sha))
            }
        }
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
    match stream_res {
        Ok((bytes, chunks, sha256)) => Ok(TransferCopyResponse {
            route: "peer_to_local_stream".into(),
            bytes,
            chunks,
            sha256,
            mode: clean_mode,
            resumed_bytes: 0,
        }),
        Err(err) => {
            let _ = ft
                .abort_staged_file(
                    &op,
                    AbortStagedRequest {
                        machine: dst_name.to_owned(),
                        stage_id: op_id.to_owned(),
                        path: dst_clean_path.to_owned(),
                    },
                )
                .await;
            Err(err)
        }
    }
}
