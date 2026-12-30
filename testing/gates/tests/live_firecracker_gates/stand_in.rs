//! Minimal HTTPS GitLab stand-in for Track D and Firecracker brokered guest gates.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber, date_time_ymd,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sw_tools_core::time::{now_utc, sleep_blocking};

/// Local HTTPS stand-in for GitLab used by Track D and brokered Firecracker guest tests.
pub(super) struct GitLabStandIn {
    pub(super) url: String,
    pub(super) ca: Vec<u8>,
    served: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl std::fmt::Debug for GitLabStandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitLabStandIn")
            .field("url", &self.url)
            .finish()
    }
}

impl GitLabStandIn {
    pub(super) fn with_server<R>(gitlab_token: String, body: impl FnOnce(&Self) -> R) -> R {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate CA key");
        let mut ca_params = CertificateParams::default();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "forge-d2-fc-gate-ca");
        ca_params.distinguished_name = ca_dn;
        ca_params.serial_number = Some(SerialNumber::from(1u64));
        apply_cert_window(&mut ca_params);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
        let ca_pem = ca_cert.pem().into_bytes();

        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
        let mut leaf_params = CertificateParams::default();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "127.0.0.1");
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.serial_number = Some(SerialNumber::from(2u64));
        apply_cert_window(&mut leaf_params);
        leaf_params.subject_alt_names = vec![
            SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SanType::DnsName("localhost".try_into().expect("localhost SAN")),
        ];
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("sign leaf cert");

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(leaf_cert.pem().as_bytes())
                .map(|r| r.expect("parse leaf cert"))
                .collect();
        let key =
            PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).expect("leaf key");
        let tls_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("TLS server config"),
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind GitLab stand-in");
        let addr = listener.local_addr().expect("listener addr");
        listener.set_nonblocking(true).expect("set nonblocking");
        let served = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let server = Self {
            url: format!("https://{addr}"),
            ca: ca_pem,
            served: Arc::clone(&served),
        };
        std::thread::scope(|scope| {
            let stop_t = Arc::clone(&stop);
            scope.spawn(move || {
                while !stop_t.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let tls = Arc::clone(&tls_config);
                            let sv = Arc::clone(&served);
                            let tok = gitlab_token.clone();
                            scope.spawn(move || handle_conn(stream, tls, sv, &tok));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            sleep_blocking(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            let result = body(&server);
            stop.store(true, Ordering::Release);
            result
        })
    }

    pub(super) fn count(&self, service: &str) -> usize {
        self.served
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(service)
            .copied()
            .unwrap_or(0)
    }
}

fn apply_cert_window(params: &mut CertificateParams) {
    let now = now_utc();
    let nb = now
        .checked_sub(jiff::SignedDuration::from_secs(3600))
        .unwrap_or(now)
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date();
    let na = now
        .checked_add(jiff::SignedDuration::from_secs(86400))
        .unwrap_or(now)
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date();
    params.not_before = date_time_ymd(
        i32::from(nb.year()),
        nb.month().unsigned_abs(),
        nb.day().unsigned_abs(),
    );
    params.not_after = date_time_ymd(
        i32::from(na.year()),
        na.month().unsigned_abs(),
        na.day().unsigned_abs(),
    );
}

fn handle_conn(
    tcp: TcpStream,
    tls_config: Arc<ServerConfig>,
    served: Arc<Mutex<BTreeMap<String, usize>>>,
    token: &str,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(conn) = ServerConnection::new(tls_config) else {
        return;
    };
    let mut reader = BufReader::new(StreamOwned::new(conn, tcp));
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let target = req_line.split_whitespace().nth(1).unwrap_or("");
    let (path, _) = target.split_once('?').unwrap_or((target, ""));
    let service = path
        .strip_prefix('/')
        .unwrap_or(path)
        .split('/')
        .next()
        .unwrap_or("");
    let mut auth = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_owned();
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_length > 0 {
        let mut drain = vec![0u8; content_length];
        let _ = reader.read_exact(&mut drain);
    }
    *served
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(service.to_owned())
        .or_insert(0) += 1;
    let ok = service == "gitlab" && check_basic(&auth, "oauth2", token);
    let (status, reason, body) = if ok {
        (200, "OK", br#"{"username": "gate"}"#.as_slice())
    } else {
        (401, "Unauthorized", b"unauthorised\n".as_slice())
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let stream = reader.get_mut();
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn check_basic(header: &str, user: &str, token: &str) -> bool {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let Some(raw) = header.strip_prefix("Basic ") else {
        return false;
    };
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in raw.trim().bytes() {
        if b == b'=' {
            break;
        }
        let Some(val) = TABLE.iter().position(|&c| c == b) else {
            return false;
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok().as_deref() == Some(format!("{user}:{token}").as_str())
}
