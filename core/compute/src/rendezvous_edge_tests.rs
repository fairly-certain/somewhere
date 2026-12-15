//! Regression tests for Astra Phase 5 review findings #1, #3, #4, #7, #8, and #12.

#[cfg(test)]
mod suite {

    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use sw_kernel_types::EffectFuture;

    use super::super::*;
    use crate::deps::ManualClock;
    use crate::file_transfer::sha256_hex;
    use crate::rendezvous_sigv4::RendezvousCredentials;
    use crate::transfer::NetworkScope;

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

    fn test_clock() -> ManualClock {
        ManualClock::new("2026-12-15T12:00:00Z".parse().unwrap())
    }

    fn s3_cfg(kind: RendezvousProviderKind, allow_small_test_parts: bool) -> RendezvousConfig {
        RendezvousConfig {
            kind,
            endpoint: "https://s3.eu-west-1.amazonaws.com".into(),
            region: "eu-west-1".into(),
            bucket: "sw-xfer".into(),
            key_prefix: "rv".into(),
            part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
            crossover_bytes: DEFAULT_RENDEZVOUS_CROSSOVER_BYTES,
            allow_insecure_loopback: false,
            allow_small_test_parts,
        }
    }

    fn gcs_cfg() -> RendezvousConfig {
        RendezvousConfig {
            kind: RendezvousProviderKind::Gcs,
            endpoint: "https://storage.googleapis.com".into(),
            region: "us".into(),
            bucket: "sw-xfer".into(),
            key_prefix: "rv".into(),
            part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
            crossover_bytes: DEFAULT_RENDEZVOUS_CROSSOVER_BYTES,
            allow_insecure_loopback: false,
            allow_small_test_parts: true,
        }
    }

    fn sigv4_auth() -> RendezvousCredentials {
        RendezvousCredentials::SigV4 {
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET_TEST".into(),
            session_token: None,
        }
    }

    fn bearer_auth() -> RendezvousCredentials {
        RendezvousCredentials::Bearer {
            token: "ya29.test".into(),
        }
    }

    type HttpFn = Box<
        dyn FnMut(RendezvousHttpRequest) -> Result<RendezvousHttpResponse, ProviderError> + Send,
    >;

    struct ScriptedHttp {
        handler: Arc<Mutex<HttpFn>>,
    }

    impl std::fmt::Debug for ScriptedHttp {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ScriptedHttp")
        }
    }

    impl ScriptedHttp {
        fn new(
            f: impl FnMut(RendezvousHttpRequest) -> Result<RendezvousHttpResponse, ProviderError>
            + Send
            + 'static,
        ) -> Self {
            Self {
                handler: Arc::new(Mutex::new(Box::new(f))),
            }
        }
    }

    impl RendezvousHttp for ScriptedHttp {
        fn send<'a>(
            &'a self,
            request: RendezvousHttpRequest,
        ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>> {
            let handler = self.handler.clone();
            Box::pin(async move { (handler.lock().unwrap())(request) })
        }
    }

    /// Finding #1: S3 HTTP 200 with `<Error><Code>InternalError</Code>` must NEVER succeed.
    #[test]
    fn s3_http_200_xml_error_on_complete_is_rejected_and_recoverable() {
        let payload = vec![b'x'; MIN_RENDEZVOUS_PART_BYTES as usize + 128];
        let sha = sha256_hex(&payload);
        let fail_first_complete = Arc::new(Mutex::new(true));
        let parts = Arc::new(Mutex::new(BTreeMap::<u32, (String, usize)>::new()));
        let fail_flag = fail_first_complete.clone();
        let parts_ref = parts.clone();

        let http = ScriptedHttp::new(move |req| {
            if req.method == "POST" && req.url.contains("uploads=") {
                return Ok(RendezvousHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"<InitiateMultipartUploadResult><UploadId>up_xml_err</UploadId></InitiateMultipartUploadResult>".to_vec(),
            });
            }
            if req.method == "PUT" && req.url.contains("partNumber=") {
                let pnum: u32 = req
                    .url
                    .split("partNumber=")
                    .nth(1)
                    .unwrap()
                    .split('&')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let etag = format!("etag-{pnum}");
                parts_ref
                    .lock()
                    .unwrap()
                    .insert(pnum, (etag.clone(), req.body.len()));
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::from([("etag".into(), format!("\"{etag}\""))]),
                    body: Vec::new(),
                });
            }
            if req.method == "GET" && req.url.contains("uploadId=") {
                let mut xml = String::from("<ListPartsResult><IsTruncated>false</IsTruncated>");
                for (n, (e, sz)) in parts_ref.lock().unwrap().iter() {
                    xml.push_str(&format!(
                    "<Part><PartNumber>{n}</PartNumber><ETag>\"{e}\"</ETag><Size>{sz}</Size></Part>"
                ));
                }
                xml.push_str("</ListPartsResult>");
                return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: xml.into_bytes(),
                });
            }
            if req.method == "POST" && req.url.contains("uploadId=") {
                let mut f = fail_flag.lock().unwrap();
                if *f {
                    *f = false;
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::new(),
                        body:
                            b"<Error><Code>InternalError</Code><Message>try again</Message></Error>"
                                .to_vec(),
                    });
                }
                return Ok(RendezvousHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"<CompleteMultipartUploadResult><ETag>\"ok-etag\"</ETag></CompleteMultipartUploadResult>".to_vec(),
            });
            }
            panic!("unexpected req: {req:?}");
        });

        let cfg = s3_cfg(RendezvousProviderKind::S3, true);
        let auth = sigv4_auth();
        let clock = test_clock();
        let coord = RendezvousCoordinator {
            config: &cfg,
            credentials: &auth,
            http: &http,
            clock: &clock,
        };
        let mut saved = None;
        let mut c1 = Cursor::new(&payload);
        let err = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_xml_err",
                resource: "m",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &sha,
                generation: 1,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: None,
                on_checkpoint: Some(&mut |cp| saved = Some(cp.clone())),
            },
            &mut c1,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("InternalError"));

        // Retry reuses both uploaded parts and completes cleanly!
        let mut c2 = Cursor::new(&payload);
        let receipt = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_xml_err",
                resource: "m",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &sha,
                generation: 1,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: saved,
                on_checkpoint: None,
            },
            &mut c2,
        ))
        .unwrap();
        assert_eq!(receipt.parts_reused, 2);
        assert_eq!(receipt.parts_uploaded, 0);
    }

    /// Finding #3: GCS partial 308 acknowledgement must resend remaining bytes from acknowledged offset.
    #[test]
    fn gcs_partial_308_acknowledgement_resends_from_acknowledged_offset() {
        let payload: Vec<u8> = (0..(MIN_RENDEZVOUS_PART_BYTES as usize + 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        let payload_len = payload.len();
        let sha = sha256_hex(&payload);
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let ranges = Arc::new(Mutex::new(Vec::<String>::new()));
        let partial_once = Arc::new(Mutex::new(true));
        let buf_r = buf.clone();
        let ranges_r = ranges.clone();
        let partial_r = partial_once.clone();

        let http = ScriptedHttp::new(move |req| {
            if req.method == "POST" {
                return Ok(RendezvousHttpResponse {
                status: 200,
                headers: BTreeMap::from([(
                    "location".into(),
                    "https://storage.googleapis.com/upload/storage/v1/b/sw-xfer/o?upload_id=p308"
                        .into(),
                )]),
                body: Vec::new(),
            });
            }
            if req.method == "PUT" {
                let cr = req
                    .headers
                    .get("content-range")
                    .cloned()
                    .unwrap_or_default();
                ranges_r.lock().unwrap().push(cr.clone());
                let mut b = buf_r.lock().unwrap();
                let mut po = partial_r.lock().unwrap();
                if *po {
                    *po = false;
                    let half = req.body.len() / 2;
                    b.extend_from_slice(&req.body[..half]);
                    return Ok(RendezvousHttpResponse {
                        status: 308,
                        headers: BTreeMap::from([(
                            "range".into(),
                            format!("bytes=0-{}", b.len() - 1),
                        )]),
                        body: Vec::new(),
                    });
                }
                b.extend_from_slice(&req.body);
                if b.len() >= payload_len {
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                }
                return Ok(RendezvousHttpResponse {
                    status: 308,
                    headers: BTreeMap::from([("range".into(), format!("bytes=0-{}", b.len() - 1))]),
                    body: Vec::new(),
                });
            }
            panic!("unexpected req: {req:?}");
        });

        let cfg = gcs_cfg();
        let auth = bearer_auth();
        let clock = test_clock();
        let coord = RendezvousCoordinator {
            config: &cfg,
            credentials: &auth,
            http: &http,
            clock: &clock,
        };
        let mut cur = Cursor::new(&payload);
        let up = block_on(coord.upload_stream(
            RendezvousUploadRequest {
                transfer_id: "tx_p308",
                resource: "m",
                total_size_bytes: payload.len() as u64,
                expected_sha256: &sha,
                generation: 1,
                allowed_network: NetworkScope::ApprovedNetwork,
                checkpoint: None,
                on_checkpoint: None,
            },
            &mut cur,
        ))
        .unwrap();
        assert_eq!(up.size_bytes, payload.len() as u64);
        assert_eq!(*buf.lock().unwrap(), payload);
        let seen = ranges.lock().unwrap();
        assert!(seen[1].starts_with("bytes 32768-65535/"), "got {:?}", *seen);
    }

    /// Findings #4 & #12: Empty object downloads check existence/length on all 3 providers, and empty
    /// GCS uploads round-trip through a protocol-faithful fixture with cleanup.
    #[test]
    fn empty_objects_verify_existence_and_length_across_r2_s3_and_gcs() {
        let empty_sha = sha256_hex(b"");
        let clock = test_clock();

        for (kind, endpoint, auth) in [
            (
                RendezvousProviderKind::R2,
                "https://acct.r2.cloudflarestorage.com",
                sigv4_auth(),
            ),
            (
                RendezvousProviderKind::S3,
                "https://s3.eu-west-1.amazonaws.com",
                sigv4_auth(),
            ),
            (
                RendezvousProviderKind::Gcs,
                "https://storage.googleapis.com",
                bearer_auth(),
            ),
        ] {
            let objects = Arc::new(Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
            let objects_r = objects.clone();
            let http = ScriptedHttp::new(move |req| {
                let mut objs = objects_r.lock().unwrap();
                if req.method == "POST" && req.url.contains("uploadType=resumable") {
                    return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::from([(
                        "location".into(),
                        "https://storage.googleapis.com/upload/storage/v1/b/sw-xfer/o?upload_id=empty".into(),
                    )]),
                    body: Vec::new(),
                });
                }
                if req.method == "PUT"
                    && req.headers.get("content-range").map(String::as_str) == Some("bytes */0")
                {
                    objs.insert("rv/tx_empty.bin".into(), Vec::new());
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                }
                if req.method == "GET" {
                    let Some(val) = objs.get("rv/tx_empty.bin") else {
                        return Ok(RendezvousHttpResponse {
                            status: 404,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    };
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::new(),
                        body: val.clone(),
                    });
                }
                if req.method == "DELETE" {
                    objs.remove("rv/tx_empty.bin");
                    return Ok(RendezvousHttpResponse {
                        status: 204,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                }
                panic!("unexpected req: {req:?}");
            });
            let cfg = RendezvousConfig {
                kind,
                endpoint: endpoint.into(),
                region: "auto".into(),
                bucket: "sw-xfer".into(),
                key_prefix: "rv".into(),
                part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
                crossover_bytes: DEFAULT_RENDEZVOUS_CROSSOVER_BYTES,
                allow_insecure_loopback: false,
                allow_small_test_parts: true,
            };
            let coord = RendezvousCoordinator {
                config: &cfg,
                credentials: &auth,
                http: &http,
                clock: &clock,
            };

            // Missing empty object MUST fail!
            assert!(
                block_on(coord.download_stream(
                    "rv/tx_empty.bin",
                    0,
                    &empty_sha,
                    NetworkScope::ApprovedNetwork,
                    false,
                    "m",
                    |_| Ok(())
                ))
                .is_err()
            );

            // Unexpectedly non-empty object MUST fail with SW_TRANSFER_INTEGRITY!
            objects
                .lock()
                .unwrap()
                .insert("rv/tx_empty.bin".into(), b"surprising".to_vec());
            let non_empty_err = block_on(coord.download_stream(
                "rv/tx_empty.bin",
                0,
                &empty_sha,
                NetworkScope::ApprovedNetwork,
                false,
                "m",
                |_| Ok(()),
            ))
            .unwrap_err();
            assert!(
                matches!(non_empty_err, ProviderError::Refused(r) if r.reason == transfer_reason::SW_TRANSFER_INTEGRITY)
            );
            objects.lock().unwrap().clear();

            // GCS empty upload round-trip + download + cleanup -> 0 orphans!
            if kind == RendezvousProviderKind::Gcs {
                let mut cur = Cursor::new(Vec::<u8>::new());
                let up = block_on(coord.upload_stream(
                    RendezvousUploadRequest {
                        transfer_id: "tx_empty",
                        resource: "m",
                        total_size_bytes: 0,
                        expected_sha256: &empty_sha,
                        generation: 1,
                        allowed_network: NetworkScope::ApprovedNetwork,
                        checkpoint: None,
                        on_checkpoint: None,
                    },
                    &mut cur,
                ))
                .unwrap();
                assert_eq!(up.size_bytes, 0);
            } else {
                objects
                    .lock()
                    .unwrap()
                    .insert("rv/tx_empty.bin".into(), Vec::new());
            }
            let dl = block_on(coord.download_stream(
                "rv/tx_empty.bin",
                0,
                &empty_sha,
                NetworkScope::ApprovedNetwork,
                true,
                "m",
                |_| Ok(()),
            ))
            .unwrap();
            assert!(dl.cleaned_up);
            assert!(objects.lock().unwrap().is_empty());
        }
    }

    /// Finding #7: Transient 503 during continuation probe must NOT create a second upload session.
    #[test]
    fn transient_503_during_probe_preserves_existing_session_across_all_providers() {
        let payload = vec![b'p'; MIN_RENDEZVOUS_PART_BYTES as usize * 2];
        let sha = sha256_hex(&payload);
        let clock = test_clock();
        let p1_sha = sha256_hex(&payload[..MIN_RENDEZVOUS_PART_BYTES as usize]);

        for (kind, endpoint, auth) in [
            (
                RendezvousProviderKind::R2,
                "https://acct.r2.cloudflarestorage.com",
                sigv4_auth(),
            ),
            (
                RendezvousProviderKind::S3,
                "https://s3.eu-west-1.amazonaws.com",
                sigv4_auth(),
            ),
            (
                RendezvousProviderKind::Gcs,
                "https://storage.googleapis.com",
                bearer_auth(),
            ),
        ] {
            let creates = Arc::new(Mutex::new(0u32));
            let fail_probe = Arc::new(Mutex::new(true));
            let creates_r = creates.clone();
            let fail_r = fail_probe.clone();

            let http = ScriptedHttp::new(move |req| {
                if req.method == "POST"
                    && (req.url.contains("uploads=") || req.url.contains("uploadType=resumable"))
                {
                    *creates_r.lock().unwrap() += 1;
                    panic!("must not create a second upload on transient 503 probe failure");
                }
                let is_probe = (req.method == "GET" && req.url.contains("uploadId="))
                    || (req.method == "PUT"
                        && req.headers.get("content-range").map(String::as_str)
                            == Some("bytes */*"));
                if is_probe {
                    let mut f = fail_r.lock().unwrap();
                    if *f {
                        *f = false;
                        return Ok(RendezvousHttpResponse {
                            status: 503,
                            headers: BTreeMap::new(),
                            body: Vec::new(),
                        });
                    }
                    if kind == RendezvousProviderKind::Gcs {
                        return Ok(RendezvousHttpResponse {
                            status: 308,
                            headers: BTreeMap::from([(
                                "range".into(),
                                format!("bytes=0-{}", MIN_RENDEZVOUS_PART_BYTES - 1),
                            )]),
                            body: Vec::new(),
                        });
                    }
                    return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: format!("<ListPartsResult><IsTruncated>false</IsTruncated><Part><PartNumber>1</PartNumber><ETag>\"e1\"</ETag><Size>{MIN_RENDEZVOUS_PART_BYTES}</Size></Part></ListPartsResult>").into_bytes(),
                });
                }
                if req.method == "PUT" {
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::from([("etag".into(), "\"e2\"".into())]),
                        body: Vec::new(),
                    });
                }
                if req.method == "POST" && req.url.contains("uploadId=") {
                    return Ok(RendezvousHttpResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: b"<CompleteMultipartUploadResult><ETag>\"done\"</ETag></CompleteMultipartUploadResult>".to_vec(),
                });
                }
                panic!("unexpected req: {req:?}");
            });

            let cfg = RendezvousConfig {
                kind,
                endpoint: endpoint.into(),
                region: "auto".into(),
                bucket: "sw-xfer".into(),
                key_prefix: "rv".into(),
                part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
                crossover_bytes: DEFAULT_RENDEZVOUS_CROSSOVER_BYTES,
                allow_insecure_loopback: false,
                allow_small_test_parts: true,
            };
            let remote_session = if kind == RendezvousProviderKind::Gcs {
                "https://storage.googleapis.com/upload/storage/v1/b/sw-xfer/o?upload_id=orig"
                    .to_owned()
            } else {
                "up_orig".to_owned()
            };
            let saved = RendezvousResumeState {
                transfer_id: "tx_503".into(),
                provider: kind,
                bucket: "sw-xfer".into(),
                object_key: "rv/tx_503.bin".into(),
                remote_session,
                part_size_bytes: MIN_RENDEZVOUS_PART_BYTES,
                total_size_bytes: payload.len() as u64,
                expected_sha256: sha.clone(),
                generation: 1,
                completed_parts: BTreeMap::from([(
                    1,
                    CompletedPart {
                        part_number: 1,
                        etag: "e1".into(),
                        size_bytes: MIN_RENDEZVOUS_PART_BYTES,
                        sha256: p1_sha.clone(),
                    },
                )]),
            };
            let coord = RendezvousCoordinator {
                config: &cfg,
                credentials: &auth,
                http: &http,
                clock: &clock,
            };
            let mut c1 = Cursor::new(&payload);
            assert!(
                block_on(coord.upload_stream(
                    RendezvousUploadRequest {
                        transfer_id: "tx_503",
                        resource: "m",
                        total_size_bytes: payload.len() as u64,
                        expected_sha256: &sha,
                        generation: 1,
                        allowed_network: NetworkScope::ApprovedNetwork,
                        checkpoint: Some(saved.clone()),
                        on_checkpoint: None,
                    },
                    &mut c1,
                ))
                .is_err()
            );
            assert_eq!(*creates.lock().unwrap(), 0);

            let mut c2 = Cursor::new(&payload);
            let up = block_on(coord.upload_stream(
                RendezvousUploadRequest {
                    transfer_id: "tx_503",
                    resource: "m",
                    total_size_bytes: payload.len() as u64,
                    expected_sha256: &sha,
                    generation: 1,
                    allowed_network: NetworkScope::ApprovedNetwork,
                    checkpoint: Some(saved),
                    on_checkpoint: None,
                },
                &mut c2,
            ))
            .unwrap();
            assert_eq!(up.parts_reused, 1);
            assert_eq!(up.parts_uploaded, 1);
        }
    }

    /// Finding #8: S3/R2 5 MiB non-final part validation, 10,000-part auto-scaling/ceiling, and
    /// paginated `ListParts` (1,001 parts across 2 pages).
    #[test]
    fn s3_multipart_limits_and_paginated_list_parts() {
        let strict_small = s3_cfg(RendezvousProviderKind::S3, false);
        // 1. Undersized non-final chunks (64 KiB on a 128 KiB payload) refused unless allow_small_test_parts.
        assert!(
            strict_small
                .plan_part_size(MIN_RENDEZVOUS_PART_BYTES * 2, "m")
                .is_err()
        );
        // Single-part <= 64 KiB is valid even without allow_small_test_parts.
        assert_eq!(
            strict_small
                .plan_part_size(MIN_RENDEZVOUS_PART_BYTES, "m")
                .unwrap(),
            MIN_RENDEZVOUS_PART_BYTES
        );

        // 2. 10,000 parts vs 10,001 parts: 8 MiB * 10,000 stays 8 MiB; 8 MiB * 10,001 scales part size up;
        // above MAX_RENDEZVOUS_PART_BYTES * 10,000 is refused.
        let prod = RendezvousConfig {
            part_size_bytes: DEFAULT_RENDEZVOUS_PART_BYTES,
            ..strict_small
        };
        assert_eq!(
            prod.plan_part_size(DEFAULT_RENDEZVOUS_PART_BYTES * S3_MAX_MULTIPART_PARTS, "m")
                .unwrap(),
            DEFAULT_RENDEZVOUS_PART_BYTES
        );
        let scaled = prod
            .plan_part_size(
                DEFAULT_RENDEZVOUS_PART_BYTES * (S3_MAX_MULTIPART_PARTS + 1),
                "m",
            )
            .unwrap();
        assert!(scaled > DEFAULT_RENDEZVOUS_PART_BYTES);
        assert!(
            prod.plan_part_size(MAX_RENDEZVOUS_PART_BYTES * S3_MAX_MULTIPART_PARTS + 1, "m")
                .is_err()
        );

        // 3. Paginated ListParts: 1,001 parts across 2 pages with NextPartNumberMarker=1000!
        let pages = Arc::new(Mutex::new(0u32));
        let pages_r = pages.clone();
        let http = ScriptedHttp::new(move |req| {
            if req.method == "GET" && req.url.contains("uploadId=up_1001") {
                let mut p = pages_r.lock().unwrap();
                *p += 1;
                if !req.url.contains("part-number-marker=") {
                    let mut xml = String::from(
                        "<ListPartsResult><IsTruncated>true</IsTruncated><NextPartNumberMarker>1000</NextPartNumberMarker>",
                    );
                    for n in 1..=1000u32 {
                        xml.push_str(&format!("<Part><PartNumber>{n}</PartNumber><ETag>\"e{n}\"</ETag><Size>65536</Size></Part>"));
                    }
                    xml.push_str("</ListPartsResult>");
                    return Ok(RendezvousHttpResponse {
                        status: 200,
                        headers: BTreeMap::new(),
                        body: xml.into_bytes(),
                    });
                }
                assert!(req.url.contains("part-number-marker=1000"));
                return Ok(RendezvousHttpResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: b"<ListPartsResult><IsTruncated>false</IsTruncated><Part><PartNumber>1001</PartNumber><ETag>\"e1001\"</ETag><Size>65536</Size></Part></ListPartsResult>".to_vec(),
            });
            }
            panic!("unexpected req: {req:?}");
        });
        let cfg = s3_cfg(RendezvousProviderKind::S3, true);
        let auth = sigv4_auth();
        let clock = test_clock();
        let coord = RendezvousCoordinator {
            config: &cfg,
            credentials: &auth,
            http: &http,
            clock: &clock,
        };
        let listed = block_on(crate::rendezvous_s3::s3_list_all_parts(
            &coord,
            "rv/big.bin",
            "up_1001",
            "m",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(*pages.lock().unwrap(), 2);
        assert_eq!(listed.len(), 1001);
        assert_eq!(listed.get(&1001).unwrap().0, "e1001");
    }
}
