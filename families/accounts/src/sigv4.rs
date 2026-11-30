//! AWS Signature Version 4 for the one call the family makes to AWS, STS's
//! `GetCallerIdentity`. `aws-sigv4` was considered: it brings the `aws-smithy-*` runtime
//! crates and a second `http` version for one signed POST, so the signature is written
//! here over `hmac` and the workspace's `sha2`, and checked against AWS's own documented
//! example.

use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// The request a signature covers: its method, path, query and headers, which must be
/// lower-case names, and its body.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signing<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    /// The canonical query string, its parameters sorted and encoded.
    pub(crate) query: &'a str,
    /// The signed headers, sorted by name, each name in lower case.
    pub(crate) headers: &'a [(&'a str, &'a str)],
    pub(crate) body: &'a [u8],
    pub(crate) region: &'a str,
    pub(crate) service: &'a str,
}

/// The temporary keys a signature is made with.
#[derive(Clone, Copy)]
pub(crate) struct Keys<'a> {
    pub(crate) access_key: &'a str,
    pub(crate) secret_key: &'a str,
}

impl std::fmt::Debug for Keys<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A key HMAC refused. HMAC takes a key of any length, so this is never built in practice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("HMAC refused the signing key")]
pub(crate) struct KeyRefused;

fn hmac(key: &[u8], data: &str) -> Result<Vec<u8>, KeyRefused> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| KeyRefused)?;
    mac.update(data.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

/// `20150830T123600Z`, the form `X-Amz-Date` takes.
pub(crate) fn amz_date(at: Timestamp) -> String {
    at.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// The `Authorization` header's value for `request`, signed with `keys` at `at`, whose
/// `X-Amz-Date` header the request must carry as [`amz_date`] writes it.
pub(crate) fn authorization(
    request: &Signing<'_>,
    keys: Keys<'_>,
    at: Timestamp,
) -> Result<String, KeyRefused> {
    let stamp = amz_date(at);
    let day = &stamp[..8];
    let canonical_headers: String = request
        .headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let signed: Vec<&str> = request.headers.iter().map(|(name, _)| *name).collect();
    let signed = signed.join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed}\n{}",
        request.method,
        request.path,
        request.query,
        hex(&Sha256::digest(request.body))
    );
    let scope = format!("{day}/{}/{}/aws4_request", request.region, request.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let mut key = format!("AWS4{}", keys.secret_key).into_bytes();
    for part in [day, request.region, request.service, "aws4_request"] {
        key = hmac(&key, part)?;
    }
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
        keys.access_key,
        hex(&hmac(&key, &to_sign)?)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS's documented example of a signed request, an IAM `ListUsers` GET with the
    /// example keys, from the Signature Version 4 signing process's worked example.
    #[test]
    fn the_signature_matches_aws_documented_example() {
        let at: Timestamp = "2015-08-30T12:36:00Z".parse().unwrap();
        let request = Signing {
            method: "GET",
            path: "/",
            query: "Action=ListUsers&Version=2010-05-08",
            headers: &[
                (
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                ),
                ("host", "iam.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            body: b"",
            region: "us-east-1",
            service: "iam",
        };
        let keys = Keys {
            access_key: "AKIDEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        };
        assert_eq!(amz_date(at), "20150830T123600Z");
        assert_eq!(
            authorization(&request, keys, at).unwrap(),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }
}
