//! Deterministic unit tests for R2, S3, and GCS multipart rendezvous:
//! - `--no-network` / `LocalOnly` / `ExistingControlOnly` refusal with 0 HTTP calls.
//! - Interrupted multipart / resumable recovery reusing verified parts across R2, S3, and GCS.
//! - Automatic abort and post-download deletion leaving 0 orphaned uploads or objects.
//! - GCS cross-origin `Location` SSRF refusal.
//! - Credential / session-URI redaction in `Debug` output.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use sw_kernel_types::EffectFuture;

use crate::deps::ManualClock;
use crate::error::ProviderError;
use crate::file_transfer::sha256_hex;
use crate::rendezvous::{
    MIN_RENDEZVOUS_PART_BYTES, RendezvousConfig, RendezvousCoordinator, RendezvousHttp,
    RendezvousHttpRequest, RendezvousHttpResponse, RendezvousProviderKind, RendezvousResumeState,
    RendezvousUploadRequest, check_rendezvous_policy,
};
use crate::rendezvous_sigv4::RendezvousCredentials;
use crate::transfer::{NetworkScope, reason as transfer_reason};

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    loop {
        if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

#[derive(Debug, Default)]
struct MockObjectStoreState {
    calls: usize,
    fail_on_call: Option<usize>,
    // S3/R2 state: upload_id -> (object_key, part_num -> bytes)
    s3_uploads: BTreeMap<String, (String, BTreeMap<u32, Vec<u8>>)>,
    // GCS state: session_uri -> (object_key, bytes)
    gcs_sessions: BTreeMap<String, (String, Vec<u8>)>,
    // Committed objects: object_key -> bytes
    objects: BTreeMap<String, Vec<u8>>,
    next_id: u64,
    inject_gcs_location: Option<String>,
}

#[derive(Debug)]
struct MockObjectStore {
    state: Arc<Mutex<MockObjectStoreState>>,
    base_url: String,
}

impl MockObjectStore {
    fn new(base_url: &str) -> (Self, Arc<Mutex<MockObjectStoreState>>) {
        let state = Arc::new(Mutex::new(MockObjectStoreState::default()));
        (
            Self {
                state: state.clone(),
                base_url: base_url.to_owned(),
            },
            state,
        )
    }
}

fn query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let (_, qs) = url.split_once('?')?;
    for pair in qs.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v);
        }
    }
    None
}

impl RendezvousHttp for MockObjectStore {
    fn send<'a>(
        &'a self,
        req: RendezvousHttpRequest,
    ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>> {
        let state = self.state.clone();
        let base_url = self.base_url.clone();
        Box::pin(async move {
            let mut g = state.lock().unwrap();
            g.calls += 1;
            if g.fail_on_call == Some(g.calls) {
                return Err(ProviderError::Failed {
                    reason: crate::error::reason::SW_PROVIDER_FAILED,
                    message: "injected network interruption".into(),
                });
            }

            // GCS routes
            if req.url.contains("/upload/storage/v1/b/") {
                if req.method == "POST" {
                    let key = query_param(&req.url, "name")
                        .unwrap_or("obj")
                        .replace("%2F", "/");
                    g.next_id += 1;
                    let session_uri = g.inject_gcs_location.clone().unwrap_or_else(|| {
                        format!(
                            "{base_url}/upload/storage/v1/b/bkt/o?upload_id=gcs_{}",
                            g.next_id
                        )
                    });
                    g.gcs_sessions
                        .insert(session_uri.clone(), (key, Vec::new()));
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::from([("location".into(), session_uri)]),
                        body: Vec::new(),
                    });
                }
                if req.method == "DELETE" {
                    g.gcs_sessions.remove(&req.url);
                    return Ok(RendezvousHttpResponse {
                        status: 499,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                }
                if req.method == "PUT" {
                    let range = req
                        .headers
                        .get("content-range")
                        .cloned()
                        .unwrap_or_default();
                    let Some((key, buf)) = g.gcs_sessions.get_mut(&req.url) else {
                        return Ok(RendezvousHttpResponse {
                            status: 404,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    };
                    if range == "bytes */0" {
                        let final_key = key.clone();
                        let final_bytes = buf.clone();
                        g.gcs_sessions.remove(&req.url);
                        g.objects.insert(final_key, final_bytes);
                        return Ok(RendezvousHttpResponse {
                            status: 200,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    }
                    if range.starts_with("bytes */") {
                        let mut hdrs = BTreeMap::new();
                        if !buf.is_empty() {
                            hdrs.insert("range".into(), format!("bytes=0-{}", buf.len() - 1));
                        }
                        return Ok(RendezvousHttpResponse {
                            status: 308,
                            headers: hdrs,
                            body: Vec::new(),
                        });
                    }
                    let rest = range.strip_prefix("bytes ").unwrap();
                    let (span, total_s) = rest.split_once('/').unwrap();
                    let (start_s, _end_s) = span.split_once('-').unwrap();
                    let start: usize = start_s.parse().unwrap();
                    let total: usize = total_s.parse().unwrap();
                    assert_eq!(start, buf.len(), "GCS sequential chunk offset");
                    buf.extend_from_slice(&req.body);
                    if buf.len() >= total {
                        let final_key = key.clone();
                        let final_bytes = buf.clone();
                        g.gcs_sessions.remove(&req.url);
                        g.objects.insert(final_key, final_bytes);
                        return Ok(RendezvousHttpResponse {
                            status: 200,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    }
                    return Ok(RendezvousHttpResponse {
                        status: 308,
                        headers: BTreeMap::from([(
                            "range".into(),
                            format!("bytes=0-{}", buf.len() - 1),
                        )]),
                        body: Vec::new(),
                    });
                }
            }
            if req.url.contains("/storage/v1/b/") {
                let path = req.url.split('?').next().unwrap();
                let key = path.split("/o/").nth(1).unwrap().replace("%2F", "/");
                if req.method == "GET" {
                    let Some(obj) = g.objects.get(&key) else {
                        return Ok(RendezvousHttpResponse {
                            status: 404,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    };
                    let has_range = req.headers.contains_key("range");
                    let slice = slice_range(obj, req.headers.get("range"));
                    return Ok(RendezvousHttpResponse {
                        status: if has_range { 206 } else { 200 },
                        headers: BTreeMap::new(),
                        body: slice,
                    });
                }
                if req.method == "DELETE" {
                    g.objects.remove(&key);
                    return Ok(RendezvousHttpResponse {
                        status: 204,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                }
            }

            // S3 / R2 routes: verify SigV4 Authorization header is present!
            assert!(
                req.headers
                    .get("authorization")
                    .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential=")),
                "S3/R2 request must carry AWS4-HMAC-SHA256 signature"
            );
            let path = req.url.split('?').next().unwrap();
            let after_host = path.split("://").nth(1).unwrap();
            let path_part = after_host.split_once('/').unwrap().1;
            let (_bucket, key) = path_part.split_once('/').unwrap();
            let key = key.to_owned();

            if req.method == "POST" && query_param(&req.url, "uploads").is_some() {
                g.next_id += 1;
                let uid = format!("up_{}", g.next_id);
                g.s3_uploads.insert(uid.clone(), (key, BTreeMap::new()));
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: format!("<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>").into_bytes(),
                });
            }
            if req.method == "PUT" && query_param(&req.url, "uploadId").is_some() {
                let uid = query_param(&req.url, "uploadId").unwrap().to_owned();
                let pnum: u32 = query_param(&req.url, "partNumber")
                    .unwrap()
                    .parse()
                    .unwrap();
                let etag = format!("etag-{pnum}-{}", &sha256_hex(&req.body)[..12]);
                g.s3_uploads.get_mut(&uid).unwrap().1.insert(pnum, req.body);
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::from([("etag".into(), format!("\"{etag}\""))]),
                    body: Vec::new(),
                });
            }
            if req.method == "GET" && query_param(&req.url, "uploadId").is_some() {
                let uid = query_param(&req.url, "uploadId").unwrap();
                let Some((_, parts)) = g.s3_uploads.get(uid) else {
                    return Ok(RendezvousHttpResponse {
                        status: 404,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                };
                let mut xml = String::from("<ListPartsResult>");
                for (n, b) in parts {
                    let etag = format!("etag-{n}-{}", &sha256_hex(b)[..12]);
                    xml.push_str(&format!(
                        "<Part><PartNumber>{n}</PartNumber><ETag>\"{etag}\"</ETag><Size>{}</Size></Part>",
                        b.len()
                    ));
                }
                xml.push_str("</ListPartsResult>");
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: xml.into_bytes(),
                });
            }
            if req.method == "POST" && query_param(&req.url, "uploadId").is_some() {
                let uid = query_param(&req.url, "uploadId").unwrap();
                let (k, parts) = g.s3_uploads.remove(uid).unwrap();
                let mut combined = Vec::new();
                for (_, bytes) in parts {
                    combined.extend_from_slice(&bytes);
                }
                g.objects.insert(k, combined);
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"<CompleteMultipartUploadResult><ETag>\"final-etag\"</ETag></CompleteMultipartUploadResult>".to_vec(),
                });
            }
            if req.method == "DELETE" && query_param(&req.url, "uploadId").is_some() {
                let uid = query_param(&req.url, "uploadId").unwrap();
                g.s3_uploads.remove(uid);
                return Ok(RendezvousHttpResponse {
                    status: 204,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                });
            }
            if req.method == "GET" {
                let Some(obj) = g.objects.get(&key) else {
                    return Ok(RendezvousHttpResponse {
                        status: 404,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                };
                let has_range = req.headers.contains_key("range");
                return Ok(RendezvousHttpResponse {
                    status: if has_range { 206 } else { 200 },
                    headers: BTreeMap::new(),
                    body: slice_range(obj, req.headers.get("range")),
                });
            }
            if req.method == "DELETE" {
                g.objects.remove(&key);
                return Ok(RendezvousHttpResponse {
                    status: 204,
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                });
            }
            panic!("unexpected mock request: {req:?}");
        })
    }
}

fn slice_range(obj: &[u8], header: Option<&String>) -> Vec<u8> {
    let Some(raw) = header else {
        return obj.to_vec();
    };
    let (s, e) = raw.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
    let start: usize = s.parse().unwrap();
    let end: usize = e.parse().unwrap();
    obj[start..=end.min(obj.len() - 1)].to_vec()
}

#[test]
fn r2_s3_and_gcs_recover_interrupted_multipart_clean_up_zero_orphans_and_enforce_no_network() {
    let payload: Vec<u8> = (0..(MIN_RENDEZVOUS_PART_BYTES as usize * 3 + 1234))
        .map(|i| ((i * 73) % 251) as u8)
        .collect();
    let expected_sha = sha256_hex(&payload);
    let clock = ManualClock::new("2026-12-15T12:00:00Z".parse().unwrap());

    for (kind, endpoint, region, creds) in [
        (
            RendezvousProviderKind::R2,
            "https://acct.r2.cloudflarestorage.com",
            "auto",
            RendezvousCredentials::SigV4 {
                access_key_id: "AKIA_SECRET_KEY_ID".into(),
                secret_access_key: "SUPER_SECRET_R2_KEY".into(),
                session_token: Some("SENSITIVE_TOK".into()),
            },
        ),
        (
            RendezvousProviderKind::S3,
            "https://s3.eu-west-1.amazonaws.com",
            "eu-west-1",
            RendezvousCredentials::SigV4 {
                access_key_id: "AKIA_S3_ID".into(),
                secret_access_key: "SUPER_SECRET_S3_KEY".into(),
                session_token: None,
            },
        ),
        (
            RendezvousProviderKind::Gcs,
            "https://storage.googleapis.com",
            "us",
            RendezvousCredentials::Bearer {
                token: "ya29.SUPER_SECRET_GCS_TOKEN".into(),
            },
        ),
    ] {
        // 1. Auth material Debug redaction
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("SUPER_SECRET") && !dbg.contains("SENSITIVE_TOK"));

        let cfg = RendezvousConfig {
            kind,
            endpoint: endpoint.into(),
            region: region.into(),
            bucket: "sw-xfer".into(),
            key_prefix: "rendezvous".into(),
            part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
            crossover_bytes: 50 * 1024 * 1024,
            allow_insecure_loopback: false,
            allow_small_test_parts: true,
        };
        let (store, st) = MockObjectStore::new(endpoint);
        let coord = RendezvousCoordinator {
            config: &cfg,
            credentials: &creds,
            http: &store,
            clock: &clock,
        };

        // 2. --no-network (LocalOnly) and ExistingControlOnly refuse with ZERO HTTP calls!
        for denied_scope in [NetworkScope::LocalOnly, NetworkScope::ExistingControlOnly] {
            let mut cur = Cursor::new(&payload);
            let err = block_on(coord.upload_stream(
                RendezvousUploadRequest {
                    transfer_id: "tx_denied",
                    resource: "mac/vm-1",
                    total_size_bytes: payload.len() as u64,
                    expected_sha256: &expected_sha,
                    generation: 7,
                    allowed_network: denied_scope,
                    checkpoint: None,
                    on_checkpoint: None,
                },
                &mut cur,
            ))
            .unwrap_err();
            match err {
                ProviderError::Refused(r) => {
                    assert_eq!(r.reason, transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN);
                }
                other => panic!("expected SW_TRANSFER_NETWORK_FORBIDDEN, got {other:?}"),
            }
        }
        assert_eq!(
            st.lock().unwrap().calls,
            0,
            "{kind:?}: --no-network must emit zero HTTP requests"
        );
        assert!(
            !check_rendezvous_policy(
                100 * 1024 * 1024,
                50 * 1024 * 1024,
                NetworkScope::LocalOnly,
                false,
                "m"
            )
            .unwrap()
        );

        // 3. Interrupted multipart / resumable upload: inject crash on call 3 (after init + part 1)
        st.lock().unwrap().fail_on_call = Some(3);
        let mut saved: Option<RendezvousResumeState> = None;
        let mut cur1 = Cursor::new(&payload);
        let interrupted = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_resume_1",
                resource: "mac/vm-1",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &expected_sha,
                generation: 7,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: None,
                on_checkpoint: Some(&mut |cp| {
                    saved = Some(cp.clone());
                }),
            },
            &mut cur1,
        ));
        assert!(interrupted.is_err());
        let checkpoint = saved.expect("checkpoint persisted after part 1");
        let cp_dbg = format!("{checkpoint:?}");
        assert!(
            !cp_dbg.contains(&checkpoint.remote_session),
            "checkpoint Debug must redact remote_session"
        );

        // 4. Continue from checkpoint: reuses part 1, uploads remaining 3 parts, commits!
        st.lock().unwrap().fail_on_call = None;
        let mut cur2 = Cursor::new(&payload);
        let up = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_resume_1",
                resource: "mac/vm-1",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &expected_sha,
                generation: 7,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: Some(checkpoint),
                on_checkpoint: None,
            },
            &mut cur2,
        ))
        .unwrap();
        assert_eq!(
            up.parts_reused, 1,
            "{kind:?}: must reuse part 1 on continuation"
        );
        assert_eq!(
            up.parts_uploaded, 3,
            "{kind:?}: must upload remaining 3 parts"
        );
        assert_eq!(up.sha256, expected_sha);

        // 5. Verified streaming download + automatic cleanup -> ZERO orphaned objects or uploads!
        let mut downloaded = Vec::new();
        let dl = block_on(coord.download_stream(
            &up.object_key,
            payload.len() as u64,
            &expected_sha,
            NetworkScope::ApprovedNetwork,
            true,
            "mac/vm-1",
            |chunk| {
                downloaded.extend_from_slice(chunk);
                Ok(())
            },
        ))
        .unwrap();
        assert!(dl.cleaned_up);
        assert_eq!(downloaded, payload);
        {
            let g = st.lock().unwrap();
            assert!(g.objects.is_empty(), "{kind:?}: zero orphaned objects");
            assert!(
                g.s3_uploads.is_empty(),
                "{kind:?}: zero orphaned S3 uploads"
            );
            assert!(
                g.gcs_sessions.is_empty(),
                "{kind:?}: zero orphaned GCS sessions"
            );
        }

        // 6. Digest mismatch aborts upload automatically -> ZERO orphaned uploads or objects!
        let bad_sha = "0".repeat(64);
        let mut cur3 = Cursor::new(&payload);
        let mismatch_err = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_bad_sha",
                resource: "mac/vm-1",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &bad_sha,
                generation: 7,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: None,
                on_checkpoint: None,
            },
            &mut cur3,
        ))
        .unwrap_err();
        assert!(matches!(
            mismatch_err,
            ProviderError::Refused(r) if r.reason == transfer_reason::SW_TRANSFER_INTEGRITY
        ));
        {
            let g = st.lock().unwrap();
            assert!(
                g.objects.is_empty(),
                "{kind:?}: mismatch must leave zero objects"
            );
            assert!(
                g.s3_uploads.is_empty(),
                "{kind:?}: mismatch must abort multipart upload"
            );
            assert!(
                g.gcs_sessions.is_empty(),
                "{kind:?}: mismatch must cancel GCS session"
            );
        }
    }

    // 7. GCS cross-origin Location SSRF guard
    let gcs_cfg = RendezvousConfig {
        kind: RendezvousProviderKind::Gcs,
        endpoint: "https://storage.googleapis.com".into(),
        region: "us".into(),
        bucket: "sw-xfer".into(),
        key_prefix: "rendezvous".into(),
        part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
        crossover_bytes: 50 * 1024 * 1024,
        allow_insecure_loopback: false,
        allow_small_test_parts: true,
    };
    let creds = RendezvousCredentials::Bearer {
        token: "ya29.token".into(),
    };
    let (store, st) = MockObjectStore::new("https://storage.googleapis.com");
    st.lock().unwrap().inject_gcs_location = Some("https://evil.example.com/steal-token".into());
    let coord = RendezvousCoordinator {
        config: &gcs_cfg,
        credentials: &creds,
        http: &store,
        clock: &clock,
    };
    let mut cur = Cursor::new(&payload);
    let ssrf = block_on(coord.upload_stream(
        RendezvousUploadRequest {
            transfer_id: "tx_ssrf",
            resource: "mac/vm-1",
            total_size_bytes: payload.len() as u64,
            expected_sha256: &expected_sha,
            generation: 1,
            allowed_network: NetworkScope::ApprovedNetwork,
            checkpoint: None,
            on_checkpoint: None,
        },
        &mut cur,
    ))
    .unwrap_err();
    assert!(matches!(
        ssrf,
        ProviderError::Refused(r) if r.reason == transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN
    ));
}
