//! Bounded sliding-window range pipeline for [`super::copy_peer_to_peer`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use axum::http::{HeaderMap, Method};
use sha2::{Digest as _, Sha256};
use sw_kernel::EffectError;

use super::{
    PeerTransferHttpRequest, PeerTransferTransport, err_with, map_peer_http_error,
    push_remote_range, sha256_hex,
};
use crate::transfer::{
    PeerTransferOpenResponse, TRANSFER_CHUNK_SHA_HEADER, TRANSFER_EOF_HEADER,
    TRANSFER_PROOF_HEADER, TRANSFER_TOTAL_SIZE_HEADER, reason,
};

const COPY_PIPELINE_WINDOW: usize = 6;

pub(super) async fn fetch_remote_range(
    src_transport: &dyn PeerTransferTransport,
    src_open: &PeerTransferOpenResponse,
    offset: u64,
    length: u64,
) -> Result<(Vec<u8>, String, bool, Option<u64>), EffectError> {
    let mut headers = HeaderMap::new();
    if let Ok(v) = axum::http::HeaderValue::from_str(&src_open.transfer_proof) {
        headers.insert(TRANSFER_PROOF_HEADER, v);
    }
    let resp = src_transport
        .exchange(PeerTransferHttpRequest {
            method: Method::GET,
            path_and_query: format!(
                "/v1/peers/transfers/{}/ranges?offset={offset}&length={length}",
                src_open.session_id
            ),
            headers,
            body: Vec::new(),
        })
        .await?;
    if !resp.status.is_success() {
        return Err(map_peer_http_error(
            resp.status,
            &resp.body,
            "peer transfer read range",
        ));
    }
    if let Some(cl) = resp
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && cl > length
    {
        return Err(err_with(
            reason::SW_TRANSFER_INTEGRITY,
            format!("peer range response content-length {cl} exceeds requested length {length}"),
        ));
    }
    if resp.body.len() as u64 > length {
        return Err(err_with(
            reason::SW_TRANSFER_INTEGRITY,
            format!(
                "peer range response size {} exceeds requested length {length}",
                resp.body.len()
            ),
        ));
    }
    let actual_sha = sha256_hex(&resp.body);
    if let Some(claimed) = resp
        .headers
        .get(TRANSFER_CHUNK_SHA_HEADER)
        .and_then(|v| v.to_str().ok())
        && claimed != actual_sha
    {
        return Err(err_with(
            reason::SW_TRANSFER_INTEGRITY,
            "peer range response chunk SHA-256 mismatch",
        ));
    }
    let eof = resp
        .headers
        .get(TRANSFER_EOF_HEADER)
        .and_then(|v| v.to_str().ok())
        == Some("true");
    let total_hdr = resp
        .headers
        .get(TRANSFER_TOTAL_SIZE_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    Ok((resp.body, actual_sha, eof, total_hdr))
}

/// Streams a known-length file using a bounded sliding window of concurrent GETs while
/// hashing and pushing ranges strictly in sequential offset order (overlapping prefetched
/// GETs with the active PUT). Automatically adapts when a source returns short reads.
pub(super) async fn copy_pipelined(
    src_transport: &dyn PeerTransferTransport,
    src_open: &PeerTransferOpenResponse,
    dst_transport: &dyn PeerTransferTransport,
    dst_open: &PeerTransferOpenResponse,
    total: u64,
    step: u64,
    hasher: &mut Sha256,
) -> Result<(u64, u32), EffectError> {
    type GetFut<'a> = Pin<
        Box<
            dyn Future<Output = Result<(u64, u64, Vec<u8>, String, bool, Option<u64>), EffectError>>
                + Send
                + 'a,
        >,
    >;
    type PutFut<'a> = Pin<Box<dyn Future<Output = Result<(), EffectError>> + Send + 'a>>;

    let mut eff_step = step.max(1);
    let mut next_launch = 0u64;
    let mut next_push = 0u64;
    let mut chunks = 0u32;
    let mut generation = 0u64;
    let mut in_flight_gets: Vec<(u64, GetFut<'_>)> = Vec::with_capacity(COPY_PIPELINE_WINDOW);
    let mut active_put: Option<PutFut<'_>> = None;
    let mut ready: BTreeMap<u64, (u64, Vec<u8>, String, bool)> = BTreeMap::new();

    std::future::poll_fn(|cx| {
        loop {
            while next_launch < total && in_flight_gets.len() + ready.len() < COPY_PIPELINE_WINDOW {
                let off = next_launch;
                let req_len = (total - off).min(eff_step);
                let epoch = generation;
                next_launch = next_launch.saturating_add(req_len);
                in_flight_gets.push((
                    epoch,
                    Box::pin(async move {
                        let (body, sha, eof, total_hdr) =
                            fetch_remote_range(src_transport, src_open, off, req_len).await?;
                        Ok((off, req_len, body, sha, eof, total_hdr))
                    }),
                ));
            }

            let mut progressed = false;

            let mut i = 0usize;
            while i < in_flight_gets.len() {
                let (epoch, fut) = &mut in_flight_gets[i];
                if *epoch != generation {
                    let _ = in_flight_gets.swap_remove(i);
                    continue;
                }
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok((off, req_len, body, sha, eof, total_hdr))) => {
                        let _ = in_flight_gets.swap_remove(i);
                        if let Some(t) = total_hdr
                            && t != total
                        {
                            return Poll::Ready(Err(err_with(
                                reason::SW_TRANSFER_INTEGRITY,
                                "peer source total size changed mid-transfer",
                            )));
                        }
                        let got_len = body.len() as u64;
                        let remaining = total.saturating_sub(off);
                        if got_len > req_len || got_len > remaining {
                            return Poll::Ready(Err(err_with(
                                reason::SW_TRANSFER_INTEGRITY,
                                format!(
                                    "peer source returned {got_len} bytes at offset {off} exceeding requested {req_len} (remaining {remaining})"
                                ),
                            )));
                        }
                        if eof && off.saturating_add(got_len) < total {
                            return Poll::Ready(Err(err_with(
                                reason::SW_TRANSFER_INTEGRITY,
                                format!(
                                    "peer source reported premature EOF at offset {off} ({} bytes read, expected {total})",
                                    off.saturating_add(got_len)
                                ),
                            )));
                        }
                        if off >= next_push {
                            ready.insert(off, (req_len, body, sha, eof));
                        }
                        progressed = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => i += 1,
                }
            }

            if let Some(put) = active_put.as_mut()
                && let Poll::Ready(res) = put.as_mut().poll(cx)
            {
                active_put = None;
                if let Err(err) = res {
                    return Poll::Ready(Err(err));
                }
                progressed = true;
            }

            if active_put.is_none()
                && let Some((req_len, body, sha, eof)) = ready.remove(&next_push)
            {
                let got_len = body.len() as u64;
                if got_len == 0 {
                    return Poll::Ready(Err(err_with(
                        reason::SW_TRANSFER_INTEGRITY,
                        "peer source returned empty non-EOF range",
                    )));
                }
                let end = next_push.saturating_add(got_len);
                if end > total {
                    return Poll::Ready(Err(err_with(
                        reason::SW_TRANSFER_INTEGRITY,
                        format!("peer source exceeded declared total size {total}"),
                    )));
                }
                if eof && end < total {
                    return Poll::Ready(Err(err_with(
                        reason::SW_TRANSFER_INTEGRITY,
                        format!("peer source reported premature EOF at {end} of {total} bytes"),
                    )));
                }
                if got_len < req_len {
                    // Short read: discard speculative prefetches past this offset and adapt
                    // step size so subsequent reads stay aligned and counted accurately.
                    generation = generation.wrapping_add(1);
                    in_flight_gets.clear();
                    ready.clear();
                    eff_step = got_len;
                    next_launch = end;
                }
                let off = next_push;
                hasher.update(&body);
                next_push = end;
                chunks = chunks.saturating_add(1);
                active_put = Some(Box::pin(async move {
                    push_remote_range(
                        dst_transport,
                        &dst_open.session_id,
                        &dst_open.transfer_proof,
                        off,
                        body,
                        &sha,
                    )
                    .await
                }));
                progressed = true;
            }

            if next_push == total && active_put.is_none() {
                return Poll::Ready(Ok((next_push, chunks)));
            }

            if !progressed {
                if in_flight_gets.is_empty() && active_put.is_none() {
                    return Poll::Ready(Err(err_with(
                        reason::SW_TRANSFER_INTEGRITY,
                        format!(
                            "peer pipeline stalled with no in-flight transfers at offset {next_push} of {total}"
                        ),
                    )));
                }
                return Poll::Pending;
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderValue, StatusCode};
    use sw_kernel::EffectFuture;
    use tokio::sync::Notify;

    use super::*;
    use crate::transfer_client::PeerTransferHttpResponse;

    fn fake_open(id: &str, total: u64, chunk: u64) -> PeerTransferOpenResponse {
        PeerTransferOpenResponse {
            session_id: id.to_owned(),
            direction: crate::transfer::PeerTransferDirection::Pull,
            transfer_proof: "proof".to_owned(),
            total_size: Some(total),
            sha256: None,
            mode: Some(0o644),
            chunk_bytes: chunk,
            generation: None,
            expires_at: "2026-12-20T00:00:00Z".to_owned(),
        }
    }

    fn parse_query_u64(path: &str, key: &str) -> u64 {
        path.split_once('?')
            .and_then(|(_, q)| {
                q.split('&').find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    (k == key).then(|| v.parse::<u64>().ok()).flatten()
                })
            })
            .unwrap_or(0)
    }

    fn range_response(body: Vec<u8>, eof: bool, total: u64) -> PeerTransferHttpResponse {
        let mut headers = HeaderMap::new();
        headers.insert(
            TRANSFER_CHUNK_SHA_HEADER,
            HeaderValue::from_str(&sha256_hex(&body)).unwrap(),
        );
        headers.insert(
            TRANSFER_EOF_HEADER,
            HeaderValue::from_static(if eof { "true" } else { "false" }),
        );
        headers.insert(
            TRANSFER_TOTAL_SIZE_HEADER,
            HeaderValue::from_str(&total.to_string()).unwrap(),
        );
        PeerTransferHttpResponse {
            status: StatusCode::OK,
            headers,
            body,
        }
    }

    type PushedRanges = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

    #[derive(Debug)]
    struct SinkTransport {
        pushed: PushedRanges,
    }

    impl PeerTransferTransport for SinkTransport {
        fn exchange<'a>(
            &'a self,
            req: PeerTransferHttpRequest,
        ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
            let off = parse_query_u64(&req.path_and_query, "offset");
            self.pushed.lock().unwrap().push((off, req.body));
            Box::pin(async {
                Ok(PeerTransferHttpResponse {
                    status: StatusCode::OK,
                    headers: HeaderMap::new(),
                    body: Vec::new(),
                })
            })
        }
    }

    #[derive(Debug)]
    struct ScriptedSrc {
        mode: &'static str,
        payload: Vec<u8>,
        release_first: Arc<Notify>,
    }

    impl PeerTransferTransport for ScriptedSrc {
        fn exchange<'a>(
            &'a self,
            req: PeerTransferHttpRequest,
        ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
            let off = parse_query_u64(&req.path_and_query, "offset");
            let len = parse_query_u64(&req.path_and_query, "length");
            let total = self.payload.len() as u64;
            let mode = self.mode;
            let payload = self.payload.clone();
            let release_first = self.release_first.clone();
            Box::pin(async move {
                match mode {
                    "oversized" => Ok(range_response(vec![b'x'; len as usize + 1], false, total)),
                    "premature_eof" => {
                        if off == 0 {
                            Ok(range_response(vec![b'a'; 4], true, total))
                        } else {
                            Ok(range_response(vec![b'b'; len as usize], false, total))
                        }
                    }
                    "out_of_order" => {
                        if off == 0 {
                            release_first.notified().await;
                        } else {
                            release_first.notify_waiters();
                        }
                        let s = off as usize;
                        let e = (off + len).min(total) as usize;
                        Ok(range_response(
                            payload[s..e].to_vec(),
                            e as u64 == total,
                            total,
                        ))
                    }
                    _ => unreachable!(),
                }
            })
        }
    }

    #[tokio::test]
    async fn pipeline_rejects_oversized_range_response() {
        let src = ScriptedSrc {
            mode: "oversized",
            payload: vec![b'a'; 16],
            release_first: Arc::new(Notify::new()),
        };
        let dst = SinkTransport {
            pushed: Arc::new(Mutex::new(Vec::new())),
        };
        let mut hasher = Sha256::new();
        let err = copy_pipelined(
            &src,
            &fake_open("s", 16, 8),
            &dst,
            &fake_open("d", 16, 8),
            16,
            8,
            &mut hasher,
        )
        .await
        .unwrap_err();
        assert_eq!(err.reason, reason::SW_TRANSFER_INTEGRITY);
    }

    #[tokio::test]
    async fn pipeline_rejects_premature_eof_before_total_size() {
        let src = ScriptedSrc {
            mode: "premature_eof",
            payload: vec![b'a'; 16],
            release_first: Arc::new(Notify::new()),
        };
        let dst = SinkTransport {
            pushed: Arc::new(Mutex::new(Vec::new())),
        };
        let mut hasher = Sha256::new();
        let err = copy_pipelined(
            &src,
            &fake_open("s", 16, 8),
            &dst,
            &fake_open("d", 16, 8),
            16,
            8,
            &mut hasher,
        )
        .await
        .unwrap_err();
        assert_eq!(err.reason, reason::SW_TRANSFER_INTEGRITY);
        assert!(err.message.contains("premature EOF"));
    }

    #[tokio::test]
    async fn pipeline_pushes_out_of_order_completions_sequentially() {
        let payload: Vec<u8> = (0u8..24).collect();
        let src = ScriptedSrc {
            mode: "out_of_order",
            payload: payload.clone(),
            release_first: Arc::new(Notify::new()),
        };
        let pushed = Arc::new(Mutex::new(Vec::new()));
        let dst = SinkTransport {
            pushed: pushed.clone(),
        };
        let mut hasher = Sha256::new();
        let (copied, chunks) = copy_pipelined(
            &src,
            &fake_open("s", 24, 8),
            &dst,
            &fake_open("d", 24, 8),
            24,
            8,
            &mut hasher,
        )
        .await
        .unwrap();
        assert_eq!((copied, chunks), (24, 3));
        let rows = pushed.lock().unwrap();
        let offsets: Vec<u64> = rows.iter().map(|(off, _)| *off).collect();
        assert_eq!(offsets, vec![0, 8, 16]);
        let reassembled: Vec<u8> = rows.iter().flat_map(|(_, b)| b.iter().copied()).collect();
        assert_eq!(reassembled, payload);
        let mut exp = Sha256::new();
        exp.update(&payload);
        assert_eq!(hasher.finalize(), exp.finalize());
    }
}
