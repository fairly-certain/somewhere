//! Pure-Rust HMAC-SHA256, AWS SigV4 signing (S3 & Cloudflare R2), URL encoding, and minimal
//! S3 multipart XML helpers for brokered object-store rendezvous.
//!
//! Zero external runtime dependencies: built directly over `sha2::Sha256` so `sw-compute`
//! stays runtime-free. Signing keys, tokens, and signatures are redacted in `Debug`.

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use sha2::{Digest as _, Sha256};

use crate::file_transfer::sha256_hex;

/// Redacted credentials for S3, Cloudflare R2, or GCS rendezvous adapters.
#[derive(Clone, PartialEq, Eq)]
pub enum RendezvousCredentials {
    /// AWS SigV4 access key pair (used by both AWS S3 and Cloudflare R2).
    SigV4 {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    },
    /// Short-lived OAuth2 / IAM bearer token (used by Google Cloud Storage JSON API).
    Bearer { token: String },
}

impl fmt::Debug for RendezvousCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SigV4 { session_token, .. } => f
                .debug_struct("RendezvousCredentials::SigV4")
                .field("access_key_id", &"<redacted>")
                .field("secret_access_key", &"<redacted>")
                .field(
                    "session_token",
                    &session_token.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
            Self::Bearer { .. } => f
                .debug_struct("RendezvousCredentials::Bearer")
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

/// Computes RFC 2104 HMAC-SHA256(key, data).
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Lowercase hex encoding for a 32-byte digest.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// RFC 3986 percent-encoding (keeping unreserved characters `A-Z a-z 0-9 - _ . ~`, plus `/`
/// when `keep_slash` is true).
#[must_use]
pub fn percent_encode(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && byte == b'/');
        if unreserved {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Formats `ts` as `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for AWS SigV4 headers and credential scope.
#[must_use]
pub fn sigv4_timestamps(ts: Timestamp) -> (String, String) {
    let zoned = ts.to_zoned(jiff::tz::TimeZone::UTC);
    let date = format!("{:04}{:02}{:02}", zoned.year(), zoned.month(), zoned.day());
    let amz = format!(
        "{date}T{:02}{:02}{:02}Z",
        zoned.hour(),
        zoned.minute(),
        zoned.second()
    );
    (date, amz)
}

/// Computes AWS Signature Version 4 headers (`Authorization`, `x-amz-date`,
/// `x-amz-content-sha256`, and optional `x-amz-security-token`) for an S3 or Cloudflare R2 call.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn sign_s3_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query: &[(&str, &str)],
    extra_headers: &BTreeMap<String, String>,
    payload: &[u8],
    region: &str,
    now: Timestamp,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> BTreeMap<String, String> {
    let (date_stamp, amz_date) = sigv4_timestamps(now);
    let payload_hash = sha256_hex(payload);

    let mut query_pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (percent_encode(k, false), percent_encode(v, false)))
        .collect();
    query_pairs.sort();
    let canonical_query = query_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in extra_headers {
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    headers.insert("host".into(), host.trim().to_owned());
    headers.insert("x-amz-content-sha256".into(), payload_hash.clone());
    headers.insert("x-amz-date".into(), amz_date.clone());
    if let Some(tok) = session_token {
        headers.insert("x-amz-security-token".into(), tok.to_owned());
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        use std::fmt::Write as _;
        let _ = writeln!(canonical_headers, "{k}:{v}");
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let mut out = BTreeMap::new();
    out.insert("authorization".into(), authorization);
    out.insert("x-amz-date".into(), amz_date);
    out.insert("x-amz-content-sha256".into(), payload_hash);
    if let Some(tok) = session_token {
        out.insert("x-amz-security-token".into(), tok.to_owned());
    }
    out
}

/// Extracts the inner text of the first `<tag>...</tag>` occurrence in an S3 XML response.
#[must_use]
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}

/// Parses S3 `ListParts` XML into `(part_number, etag, size)` tuples.
#[must_use]
pub fn parse_list_parts_xml(xml: &str) -> Vec<(u32, String, u64)> {
    let mut parts = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Part>") {
        let after = &rest[start + 6..];
        let Some(end) = after.find("</Part>") else {
            break;
        };
        let block = &after[..end];
        if let (Some(num_s), Some(etag)) = (
            extract_xml_tag(block, "PartNumber"),
            extract_xml_tag(block, "ETag"),
        ) && let Ok(num) = num_s.parse::<u32>()
        {
            let size = extract_xml_tag(block, "Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let clean_etag = etag.trim_matches('"').replace("&quot;", "");
            parts.push((num, clean_etag, size));
        }
        rest = &after[end + 7..];
    }
    parts
}

/// Builds an S3 `CompleteMultipartUpload` XML payload for ordered `(part_number, etag)` entries.
#[must_use]
pub fn build_complete_multipart_xml(parts: &[(u32, &str)]) -> Vec<u8> {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (num, etag) in parts {
        use std::fmt::Write as _;
        let clean = etag
            .trim_matches('"')
            .replace(['<', '>', '&', '"', '\''], "");
        let _ = write!(
            xml,
            "<Part><PartNumber>{num}</PartNumber><ETag>\"{clean}\"</ETag></Part>"
        );
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml.into_bytes()
}

/// Extracts `(scheme, authority)` (e.g. `("https", "acct.r2.cloudflarestorage.com:443")`) from a URL.
#[must_use]
pub fn parse_url_origin(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some((scheme, authority))
}

/// True when `authority` refers exclusively to a loopback host (`127.0.0.1`, `[::1]`, `localhost`).
#[must_use]
pub fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}
