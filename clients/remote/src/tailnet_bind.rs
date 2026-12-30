//! RFC 9266-style Tailnet dual evidence: every HTTP/1.1 request written over a
//! [`crate::DirectHttpsConnector`] TLS 1.3 stream or [`crate::IrohStreamConnector`] QUIC
//! stream carries a controller signature over the request line and the session's
//! `EXPORTER-sw-tailnet-client-v1` keying material, so a Tailnet address alone never
//! authorises a controller, and a signature lifted from one session is useless on another.
//!
//! [`TailnetRequestSigner`] plugs directly into `sw-client-core`'s
//! [`RequestSigner`] seam without buffering or re-parsing HTTP request heads on the wire.

use std::sync::Arc;

use sw_client_core::HostClock;
use sw_client_core::http::RequestSigner;
use sw_client_core::seat_auth::{ControllerKey, TailnetBindHeaders};

/// The controller key and clock a [`crate::DirectHttpsConnector`] or
/// [`crate::IrohClientBridge`] binds requests with.
#[derive(Clone)]
pub struct TailnetBinding {
    pub key: ControllerKey,
    pub clock: Arc<dyn HostClock>,
}

impl std::fmt::Debug for TailnetBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailnetBinding")
            .field("key_id", &self.key.key_id())
            .finish_non_exhaustive()
    }
}

/// [`RequestSigner`] emitting the four `X-Sw-Client-*` headers bound to one session's
/// 32-byte RFC 5705 / RFC 9266 exporter value.
#[derive(Debug, Clone)]
pub(crate) struct TailnetRequestSigner {
    binding: TailnetBinding,
    exporter: [u8; 32],
}

impl TailnetRequestSigner {
    pub(crate) fn new(binding: TailnetBinding, exporter: [u8; 32]) -> Self {
        Self { binding, exporter }
    }
}

impl RequestSigner for TailnetRequestSigner {
    fn sign(
        &self,
        method: &str,
        target: &str,
        _headers: &[(String, String)],
    ) -> std::io::Result<Vec<(String, String)>> {
        let now_s = self.binding.clock.now_ms().div_euclid(1000);
        let headers =
            TailnetBindHeaders::sign(&self.binding.key, method, target, now_s, &self.exporter)
                .map_err(|err| {
                    std::io::Error::other(format!("failed to sign Tailnet request headers: {err}"))
                })?;
        Ok(headers
            .to_headers()
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect())
    }
}

/// The `subjectPublicKeyInfo` DER of an X.509 certificate's DER, by a minimal walk of
/// `Certificate.tbsCertificate`; `None` when the DER does not have that shape.
pub(crate) fn leaf_spki_der(cert: &[u8]) -> Option<&[u8]> {
    let (_, cert_body, _) = der_tlv(cert)?;
    let (_, mut tbs, _) = der_tlv(cert_body)?;
    // [0] EXPLICIT version, when present.
    if tbs.first() == Some(&0xa0) {
        tbs = der_tlv(tbs)?.2;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        tbs = der_tlv(tbs)?.2;
    }
    let (whole, _, _) = der_tlv(tbs)?;
    Some(whole)
}

/// One DER TLV at the front of `input`: (the whole TLV, its contents, what follows).
fn der_tlv(input: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let first_len = *input.get(1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2)
    } else {
        let n = usize::from(first_len & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in input.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    Some((
        input.get(..end)?,
        input.get(header..end)?,
        input.get(end..)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read, Write};
    use std::sync::Mutex;
    use std::time::Duration;
    use sw_client_core::http::{HttpError, request_via};
    use sw_client_core::seat_auth::{P256Signer, SeatAuthError, SoftwareP256Identity};
    use sw_client_core::transport::{ClientStream, Interrupter, StreamConnector};

    struct FixedClock(i64);
    impl HostClock for FixedClock {
        fn now_ms(&self) -> i64 {
            self.0
        }
        fn sleep_ms(&self, _ms: u64) {}
    }

    fn signer() -> (TailnetRequestSigner, ControllerKey) {
        let key = ControllerKey::new(Arc::new(SoftwareP256Identity::generate().unwrap())).unwrap();
        let binding = TailnetBinding {
            key: key.clone(),
            clock: Arc::new(FixedClock(1_796_832_000_500)),
        };
        (TailnetRequestSigner::new(binding, [9u8; 32]), key)
    }

    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.split("\r\n")
            .filter_map(|l| l.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    struct CaptureStream {
        signer: TailnetRequestSigner,
        written: Arc<Mutex<Vec<u8>>>,
        response: io::Cursor<Vec<u8>>,
    }

    impl Read for CaptureStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.response.read(buf)
        }
    }

    impl Write for CaptureStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ClientStream for CaptureStream {
        fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn interrupter(&self) -> io::Result<Interrupter> {
            Ok(Interrupter::new(|| {}))
        }
        fn request_signer(&self) -> Option<&dyn RequestSigner> {
            Some(&self.signer)
        }
    }

    struct CaptureConnector {
        signer: TailnetRequestSigner,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl StreamConnector for CaptureConnector {
        fn connect(&self, _timeout: Duration) -> io::Result<Box<dyn ClientStream>> {
            Ok(Box::new(CaptureStream {
                signer: self.signer.clone(),
                written: Arc::clone(&self.written),
                response: io::Cursor::new(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                ),
            }))
        }
        fn endpoint(&self) -> String {
            "capture://test".into()
        }
    }

    #[test]
    fn signs_requests_via_request_signer_and_overrides_spoofed_headers() {
        let (signer, key) = signer();
        for (method, path, body) in [
            ("POST", "/v1/devices/seat/grant", Some(b"hello".as_slice())),
            ("GET", "/v1/devices/seat/list?x=1", None),
        ] {
            let written = Arc::new(Mutex::new(Vec::new()));
            let connector = CaptureConnector {
                signer: signer.clone(),
                written: Arc::clone(&written),
            };
            let resp = request_via(
                &connector,
                method,
                path,
                body,
                &[("X-Sw-Client-Key-Id", "spoof")],
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"ok");

            let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
            let (head, sent_body) = text.split_once("\r\n\r\n").unwrap();
            assert_eq!(sent_body.as_bytes(), body.unwrap_or(b""));
            assert_eq!(head.matches("X-Sw-Client-Key-Id").count(), 1);
            assert_eq!(header(head, "X-Sw-Client-Key-Id"), Some(key.key_id()));
            assert_eq!(header(head, "X-Sw-Client-Timestamp"), Some("1796832000"));
            let h = TailnetBindHeaders {
                key_id: header(head, "X-Sw-Client-Key-Id").unwrap().into(),
                spki_b64: header(head, "X-Sw-Client-Spki").unwrap().into(),
                timestamp_unix_s: 1_796_832_000,
                signature_b64: header(head, "X-Sw-Client-Bind-Sig").unwrap().into(),
            };
            h.verify(method, path, &[9u8; 32]).unwrap();
            assert!(h.verify(method, path, &[8u8; 32]).is_err());
        }
    }

    struct FailingP256Signer {
        spki: Vec<u8>,
    }

    impl P256Signer for FailingP256Signer {
        fn spki_der(&self) -> Result<Vec<u8>, SeatAuthError> {
            Ok(self.spki.clone())
        }
        fn sign_prehash_or_msg(&self, _message: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
            Err(SeatAuthError::Signer {
                detail: "keystore locked".into(),
            })
        }
    }

    #[test]
    fn failing_signer_aborts_request_without_writing_wire_bytes() {
        let base = SoftwareP256Identity::generate().unwrap();
        let key = ControllerKey::new(Arc::new(FailingP256Signer {
            spki: base.spki_der().unwrap(),
        }))
        .unwrap();
        let signer = TailnetRequestSigner::new(
            TailnetBinding {
                key,
                clock: Arc::new(FixedClock(1_796_832_000_500)),
            },
            [9u8; 32],
        );
        let written = Arc::new(Mutex::new(Vec::new()));
        let connector = CaptureConnector {
            signer,
            written: Arc::clone(&written),
        };
        let err = request_via(
            &connector,
            "POST",
            "/v1/devices/seat/grant",
            Some(b"hello"),
            &[],
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            matches!(err, HttpError::Lost(ref io_err) if io_err.to_string().contains("keystore locked")),
            "unexpected error: {err}"
        );
        assert!(
            written.lock().unwrap().is_empty(),
            "failing signer must not write any bytes to the wire"
        );
    }

    #[test]
    fn der_walk_rejects_garbage() {
        assert!(leaf_spki_der(b"").is_none());
        assert!(leaf_spki_der(&[0x30, 0x82, 0xff]).is_none());
    }
}
