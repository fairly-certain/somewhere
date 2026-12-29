//! TLS root CA, server certificate, and bearer token generation/loading for `sw-testcloud`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use jiff::SignedDuration;
use jiff::tz::TimeZone;
use rand::TryRng as _;
use rand::rngs::SysRng;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber, date_time_ymd,
};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::time::now_utc;

use crate::TestCloudError;
use crate::sha256::hex_encode;

/// Ensures `ca.pem`, `server.pem`, and `server.key` exist in `dir`, then loads the TLS config.
///
/// A certificate that is its own authority is refused by rustls, so the root CA signs a
/// separate server certificate for `localhost` and `127.0.0.1`.
pub fn ensure_tls(dir: &Path) -> Result<Arc<ServerConfig>, TestCloudError> {
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");
    if !cert_path.exists() {
        make_certificates(&ca_path, &cert_path, &key_path)?;
    }

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
        .map_err(|e| TestCloudError::Message(format!("read {}: {e}", cert_path.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TestCloudError::Message(format!("parse {}: {e}", cert_path.display())))?;
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| TestCloudError::Message(format!("read {}: {e}", key_path.display())))?;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TestCloudError::Message(format!("build TLS config: {e}")))?;

    Ok(Arc::new(config))
}

fn make_certificates(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
) -> Result<(), TestCloudError> {
    let now = now_utc();
    let not_before_ts = now
        .checked_sub(SignedDuration::from_secs(24 * 3600))
        .unwrap_or(now);
    let not_after_ts = now
        .checked_add(SignedDuration::from_secs(365 * 24 * 3600))
        .unwrap_or(now);
    let nb = not_before_ts.to_zoned(TimeZone::UTC);
    let na = not_after_ts.to_zoned(TimeZone::UTC);
    let not_before = date_time_ymd(
        i32::from(nb.year()),
        nb.month().unsigned_abs(),
        nb.day().unsigned_abs(),
    );
    let not_after = date_time_ymd(
        i32::from(na.year()),
        na.month().unsigned_abs(),
        na.day().unsigned_abs(),
    );

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| TestCloudError::Message(format!("generate CA key: {e}")))?;
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "forge-testcloud root");
    ca_params.distinguished_name = ca_dn;
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.not_before = not_before;
    ca_params.not_after = not_after;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| TestCloudError::Message(format!("self-sign CA: {e}")))?;
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| TestCloudError::Message(format!("generate server key: {e}")))?;
    let mut server_params = CertificateParams::default();
    let mut server_dn = DistinguishedName::new();
    server_dn.push(DnType::CommonName, "localhost");
    server_params.distinguished_name = server_dn;
    server_params.serial_number = Some(SerialNumber::from(2u64));
    server_params.not_before = not_before;
    server_params.not_after = not_after;
    server_params.subject_alt_names = vec![
        SanType::DnsName(
            "localhost"
                .try_into()
                .map_err(|e| TestCloudError::Message(format!("SAN localhost: {e}")))?,
        ),
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ];
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .map_err(|e| TestCloudError::Message(format!("sign server cert: {e}")))?;

    write_atomic(ca_path, ca_cert.pem().as_bytes(), 0o644, 0o700)?;
    write_atomic(
        key_path,
        server_key.serialize_pem().as_bytes(),
        0o600,
        0o700,
    )?;
    write_atomic(cert_path, server_cert.pem().as_bytes(), 0o644, 0o700)?;
    Ok(())
}

/// Loads the bearer token from `dir/token`, or generates and persists `tc_<48 hex chars>`.
pub fn ensure_token(dir: &Path) -> Result<String, TestCloudError> {
    let path = dir.join("token");
    if let Ok(text) = fs::read_to_string(&path) {
        return Ok(text.trim().to_owned());
    }
    let mut raw = [0u8; 24];
    SysRng
        .try_fill_bytes(&mut raw)
        .map_err(|e| TestCloudError::Message(format!("generate token: {e}")))?;
    let token = format!("tc_{}", hex_encode(&raw));
    write_atomic(&path, format!("{token}\n").as_bytes(), 0o600, 0o700)?;
    Ok(token)
}
