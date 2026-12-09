//! RFC 9266-style Tailnet dual evidence: every HTTP/1.1 request written over a
//! [`crate::DirectHttpsConnector`] TLS 1.3 stream carries a controller signature over the
//! request line and the session's `EXPORTER-sw-tailnet-client-v1` keying material, so a
//! Tailnet address alone never authorises a controller, and a signature lifted from one TLS
//! session is useless on another.
//!
//! The binder sits under `sw-client-core`'s HTTP writer: it buffers each request head until
//! its blank line, inserts the four `X-Sw-Client-*` headers, and passes the
//! `Content-Length` body through untouched.

use std::io;
use std::sync::Arc;

use sw_client_core::HostClock;
use sw_client_core::seat_auth::{
    ControllerKey, HEADER_CLIENT_BIND_SIG, HEADER_CLIENT_KEY_ID, HEADER_CLIENT_SPKI,
    HEADER_CLIENT_TIMESTAMP, TailnetBindHeaders,
};

/// The longest request head the binder buffers.
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// The controller key and clock a [`crate::DirectHttpsConnector`] binds requests with.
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

/// Rewrites outgoing HTTP/1.1 request heads on one TLS session.
pub(crate) struct RequestBinder {
    binding: TailnetBinding,
    exporter: [u8; 32],
    head: Vec<u8>,
    body_remaining: u64,
}

impl RequestBinder {
    pub(crate) fn new(binding: TailnetBinding, exporter: [u8; 32]) -> Self {
        Self {
            binding,
            exporter,
            head: Vec::new(),
            body_remaining: 0,
        }
    }

    /// Takes bytes the HTTP client wrote and returns the bytes to put on the wire.
    pub(crate) fn feed(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(buf.len() + 512);
        let mut rest = buf;
        while !rest.is_empty() {
            if self.body_remaining > 0 {
                let n = usize::try_from(self.body_remaining)
                    .unwrap_or(usize::MAX)
                    .min(rest.len());
                let (body, tail) = rest.split_at(n);
                out.extend_from_slice(body);
                self.body_remaining -= n as u64;
                rest = tail;
                continue;
            }
            let before = self.head.len();
            let scan_from = before.saturating_sub(3);
            self.head.extend_from_slice(rest);
            let found = self
                .head
                .get(scan_from..)
                .and_then(|tail| tail.windows(4).position(|w| w == b"\r\n\r\n"));
            match found {
                Some(pos) => {
                    let end = scan_from + pos + 4;
                    let consumed = end - before;
                    self.head.truncate(end);
                    let head = std::mem::take(&mut self.head);
                    out.extend_from_slice(&self.bind_head(&head)?);
                    rest = rest.get(consumed..).unwrap_or_default();
                }
                None => {
                    if self.head.len() > MAX_HEAD_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP request head exceeds the Tailnet binder's limit",
                        ));
                    }
                    rest = &[];
                }
            }
        }
        Ok(out)
    }

    /// Inserts the binding headers into one complete request head.
    fn bind_head(&mut self, head: &[u8]) -> io::Result<Vec<u8>> {
        let text = std::str::from_utf8(head)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request head is not UTF-8"))?;
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split(' ');
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed request line {request_line:?}"),
            ));
        };
        let mut kept = Vec::new();
        let mut content_length = 0u64;
        for line in lines.filter(|l| !l.is_empty()) {
            let Some((name, value)) = line.split_once(':') else {
                kept.push(line);
                continue;
            };
            let name = name.trim();
            if name.eq_ignore_ascii_case("Transfer-Encoding") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the Tailnet binder sends only Content-Length bodies",
                ));
            }
            if name.eq_ignore_ascii_case("Content-Length") {
                content_length = value.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length")
                })?;
            }
            let ours = [
                HEADER_CLIENT_KEY_ID,
                HEADER_CLIENT_SPKI,
                HEADER_CLIENT_TIMESTAMP,
                HEADER_CLIENT_BIND_SIG,
            ]
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h));
            if !ours {
                kept.push(line);
            }
        }
        let now_s = self.binding.clock.now_ms().div_euclid(1000);
        let headers =
            TailnetBindHeaders::sign(&self.binding.key, method, target, now_s, &self.exporter)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        let mut out = String::with_capacity(head.len() + 512);
        out.push_str(request_line);
        out.push_str("\r\n");
        for line in kept {
            out.push_str(line);
            out.push_str("\r\n");
        }
        for (name, value) in headers.to_headers() {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(&value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        self.body_remaining = content_length;
        Ok(out.into_bytes())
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
    use sw_client_core::seat_auth::SoftwareP256Identity;

    struct FixedClock(i64);
    impl HostClock for FixedClock {
        fn now_ms(&self) -> i64 {
            self.0
        }
        fn sleep_ms(&self, _ms: u64) {}
    }

    fn binder() -> (RequestBinder, ControllerKey) {
        let key = ControllerKey::new(Arc::new(SoftwareP256Identity::generate().unwrap())).unwrap();
        let binding = TailnetBinding {
            key: key.clone(),
            clock: Arc::new(FixedClock(1_796_832_000_500)),
        };
        (RequestBinder::new(binding, [9u8; 32]), key)
    }

    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.split("\r\n")
            .filter_map(|l| l.split_once(": "))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    #[test]
    fn binds_every_request_and_passes_bodies_through_byte_by_byte() {
        let (mut b, key) = binder();
        let first = b"POST /v1/devices/seat/grant HTTP/1.1\r\nHost: forged\r\nX-Sw-Client-Key-Id: spoof\r\nContent-Length: 5\r\n\r\nhello";
        let second = b"GET /v1/devices/seat/list?x=1 HTTP/1.1\r\nHost: forged\r\n\r\n";
        let mut wire = Vec::new();
        for byte in first.iter().chain(second.iter()) {
            wire.extend(b.feed(std::slice::from_ref(byte)).unwrap());
        }
        let text = String::from_utf8(wire).unwrap();
        let (req1, rest) = text.split_once("\r\n\r\n").unwrap();
        assert!(rest.starts_with("helloGET /v1/devices/seat/list?x=1 HTTP/1.1"));
        let req2 = rest.strip_prefix("hello").unwrap();
        for (head, method, path) in [
            (req1, "POST", "/v1/devices/seat/grant"),
            (req2, "GET", "/v1/devices/seat/list?x=1"),
        ] {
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
        assert_eq!(req1.matches("X-Sw-Client-Key-Id").count(), 1);
    }

    #[test]
    fn refuses_chunked_bodies_and_runaway_heads() {
        let (mut b, _) = binder();
        assert!(
            b.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
                .is_err()
        );
        let (mut b, _) = binder();
        assert!(b.feed(&vec![b'a'; MAX_HEAD_BYTES + 1]).is_err());
    }

    #[test]
    fn der_walk_rejects_garbage() {
        assert!(leaf_spki_der(b"").is_none());
        assert!(leaf_spki_der(&[0x30, 0x82, 0xff]).is_none());
    }
}
