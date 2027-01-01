//! Shared broker stand-in HTTPS server, guest image builder, and socket HTTP helpers.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber, date_time_ymd,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use sw_client_core::http;
use sw_gates::harness::{Harness, require_binary};
use sw_gates::wait::wait_for_every;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};
use sw_tools_core::time::now_utc;

use crate::common::url_encode;
use crate::engine::{DockerContainer, DockerImage, DockerVolume, Engine, docker_cli};

pub(super) const BROKER_INSTANCE: &str = "forge-docker-test-broker";
pub(super) const BROKER_PREFIX: &str = "forge-docker-test-broker-";
pub(super) const BROKER_LABEL: &str =
    "dev.fairlycertain.somewhere.instance=forge-docker-test-broker";
pub(super) const BROKER_GUEST_IMAGE: &str = "forge-docker-test-broker-guest:d2";
pub(super) const BROKER_GUEST_LABEL: &str = "dev.fairlycertain.somewhere.test=d2-guest";
pub(super) const BROKER_SOCKET: &str = "/run/sw/broker.sock";
pub(super) const BASIC_API_USER: &str = "gate@example.com";
pub(super) const FORWARDER_LISTEN: &str = "0100007F:1E14";

pub(super) const BROKER_APPROVALS: &str = "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"access.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}\n";

pub(super) const BROKER_CEILING: &str = "layer: ceiling\n\
version: 1\n\
statements:\n\
  - {id: own-gitlab, when: {action: \"access.grant.v1\", resources: [\"access:machine:forge-docker-test-broker/src/gitlab\"]}, effect: allow}\n";

/// Stand-in service tokens held only by `swd` and the stand-in HTTPS server.
#[derive(Debug, Clone)]
pub(super) struct BrokerTokens {
    pub(super) gitlab: String,
    pub(super) basic_api: String,
    pub(super) proget: String,
    pub(super) model: String,
}

impl BrokerTokens {
    pub(super) fn all(&self) -> [&str; 4] {
        [&self.gitlab, &self.basic_api, &self.proget, &self.model]
    }
}

/// Generates a random hex token with `prefix` from `/dev/urandom`.
pub(super) fn random_token(prefix: &str) -> String {
    let mut buf = [0u8; 16];
    let mut file = std::fs::File::open("/dev/urandom").expect("open /dev/urandom");
    file.read_exact(&mut buf).expect("read random bytes");
    format!("{prefix}{}", sw_tools_core::hash::hex_lower(&buf))
}

fn apply_cert_window(params: &mut CertificateParams) {
    let now = now_utc();
    let one_hour = jiff::SignedDuration::from_secs(3600);
    let one_day = jiff::SignedDuration::from_secs(86400);
    let nb = now
        .checked_sub(one_hour)
        .unwrap_or(now)
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date();
    let na = now
        .checked_add(one_day)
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

fn test_authority() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "forge-d2-gate-ca");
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
        SanType::DnsName("localhost".try_into().expect("localhost DNS SAN")),
    ];
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");
    (
        ca_pem,
        leaf_cert.pem().into_bytes(),
        leaf_key.serialize_pem().into_bytes(),
    )
}

fn git_run(dir: &Path, args: &[&str]) {
    let spec = CommandSpec::new("git")
        .args(args)
        .cwd(dir)
        .env("GIT_AUTHOR_NAME", "gate")
        .env("GIT_AUTHOR_EMAIL", "gate@example.com")
        .env("GIT_COMMITTER_NAME", "gate")
        .env("GIT_COMMITTER_EMAIL", "gate@example.com")
        .timeout(Duration::from_secs(60));
    let outcome = run_captured_outcome(&spec, None).expect("run git");
    assert!(
        outcome.output.success,
        "git {} failed ({}): {}{}",
        args.join(" "),
        outcome.output.code,
        String::from_utf8_lossy(&outcome.output.stdout),
        String::from_utf8_lossy(&outcome.output.stderr),
    );
}

#[derive(Default)]
struct StandInState {
    headers: Vec<String>,
    served: BTreeMap<String, usize>,
}

/// Local HTTPS stand-in for GitLab (with `git http-backend`), Basic API, ProGet, and model API.
pub(super) struct StandIn {
    pub(super) url: String,
    pub(super) ca: Vec<u8>,
    state: Arc<Mutex<StandInState>>,
}

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandIn").field("url", &self.url).finish()
    }
}

impl StandIn {
    pub(super) fn with_server<R>(tokens: BrokerTokens, body: impl FnOnce(&Self) -> R) -> R {
        let (ca, leaf_pem, leaf_key_pem) = test_authority();
        let repos = tempfile::tempdir().expect("repos tempdir");
        let work = tempfile::tempdir().expect("work tempdir");
        git_run(
            repos.path(),
            &["init", "--quiet", "--bare", "group/repo.git"],
        );
        git_run(work.path(), &["init", "--quiet", "-b", "main"]);
        write_atomic(&work.path().join("README"), b"brokered\n", 0o600, 0o700)
            .expect("write README");
        git_run(work.path(), &["add", "README"]);
        git_run(
            work.path(),
            &["commit", "--quiet", "-m", "the gate's repository"],
        );
        let bare = repos.path().join("group").join("repo.git");
        let bare_str = bare.display().to_string();
        git_run(work.path(), &["push", "--quiet", &bare_str, "main"]);
        git_run(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&leaf_pem)
            .map(|r| r.expect("parse leaf cert"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&leaf_key_pem).expect("parse leaf key");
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

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stand-in TLS listener");
        let addr = listener.local_addr().expect("listener addr");
        listener
            .set_nonblocking(true)
            .expect("set listener nonblocking");
        let state = Arc::new(Mutex::new(StandInState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let server = Self {
            url: format!("https://{addr}"),
            ca,
            state: Arc::clone(&state),
        };
        let repos_path = repos.path().to_path_buf();
        std::thread::scope(|scope| {
            struct CancelOnDrop<'a>(&'a AtomicBool);
            impl Drop for CancelOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let stop_t = Arc::clone(&stop);
            let _cancel = CancelOnDrop(&stop);
            scope.spawn(move || {
                while !stop_t.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let tls = Arc::clone(&tls_config);
                            let st = Arc::clone(&state);
                            let tok = tokens.clone();
                            let rp = repos_path.clone();
                            scope.spawn(move || {
                                handle_tls_conn(stream, tls, st, tok, rp);
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            sw_tools_core::time::sleep_blocking(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            body(&server)
        })
    }

    pub(super) fn saw(&self, needle: &str) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .headers
            .iter()
            .any(|h| h.contains(needle))
    }

    pub(super) fn count(&self, service: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .served
            .get(service)
            .copied()
            .unwrap_or(0)
    }
}

fn handle_tls_conn(
    tcp: TcpStream,
    tls_config: Arc<ServerConfig>,
    state: Arc<Mutex<StandInState>>,
    tokens: BrokerTokens,
    repos: std::path::PathBuf,
) {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(conn) = ServerConnection::new(tls_config) else {
        return;
    };
    let tls_stream = StreamOwned::new(conn, tcp);
    let mut reader = BufReader::new(tls_stream);
    loop {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            return;
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_length = 0usize;
        let mut chunked = false;
        let mut close_after = false;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().to_owned();
                let val = v.trim().to_owned();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if key.eq_ignore_ascii_case("connection")
                    && val.eq_ignore_ascii_case("close")
                {
                    close_after = true;
                }
                headers.push((key, val));
            }
        }
        let body = if chunked {
            read_chunked(&mut reader)
        } else {
            let mut buf = vec![0u8; content_length];
            if content_length > 0 && reader.read_exact(&mut buf).is_err() {
                return;
            }
            buf
        };

        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let trimmed_path = path.strip_prefix('/').unwrap_or(path);
        let (service, rest) = trimmed_path.split_once('/').unwrap_or((trimmed_path, ""));

        {
            let mut st = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (k, v) in &headers {
                if ["authorization", "private-token", "x-apikey", "x-api-key"]
                    .iter()
                    .any(|n| k.eq_ignore_ascii_case(n))
                {
                    st.headers.push(format!("{k}: {v}"));
                }
            }
            *st.served.entry(service.to_owned()).or_insert(0) += 1;
        }

        let header_val = |name: &str| -> Option<&str> {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let authorized = match service {
            "gitlab" => check_basic_auth(header_val("authorization"), "oauth2", &tokens.gitlab),
            "basic-api" => check_basic_auth(
                header_val("authorization"),
                BASIC_API_USER,
                &tokens.basic_api,
            ),
            "proget" => header_val("x-apikey") == Some(tokens.proget.as_str()),
            "model" => method == "POST" && header_val("x-api-key") == Some(tokens.model.as_str()),
            _ => false,
        };

        let (status, content_type, resp_body) = if !authorized {
            (401u16, "text/plain".to_owned(), b"unauthorised\n".to_vec())
        } else if service == "gitlab" && path.contains(".git/") {
            run_git_http_backend(
                &repos,
                method,
                &format!("/{rest}"),
                query,
                header_val("content-type").unwrap_or(""),
                &body,
            )
        } else if service == "gitlab" {
            (
                200,
                "application/json".to_owned(),
                br#"{"username": "gate"}"#.to_vec(),
            )
        } else if service == "model" {
            (
                200,
                "application/json".to_owned(),
                br#"{"content": [{"type": "text", "text": "brokered"}]}"#.to_vec(),
            )
        } else {
            (
                200,
                "application/json".to_owned(),
                format!(r#"{{"service": "{service}"}}"#).into_bytes(),
            )
        };

        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            404 => "Not Found",
            _ => "Error",
        };
        let conn_hdr = if close_after { "close" } else { "keep-alive" };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_body.len()
        );
        let stream = reader.get_mut();
        if stream.write_all(head.as_bytes()).is_err()
            || stream.write_all(&resp_body).is_err()
            || stream.flush().is_err()
        {
            return;
        }
        if close_after {
            return;
        }
    }
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line).unwrap_or(0) == 0 {
            break;
        }
        let hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if size == 0 {
            loop {
                let mut trailer = String::new();
                if reader.read_line(&mut trailer).unwrap_or(0) == 0
                    || trailer.trim_end_matches(['\r', '\n']).is_empty()
                {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        if reader.read_exact(&mut chunk).is_err() {
            break;
        }
        out.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    out
}

fn check_basic_auth(header: Option<&str>, user: &str, token: &str) -> bool {
    let Some(raw) = header.and_then(|h| h.strip_prefix("Basic ")) else {
        return false;
    };
    let decoded = decode_base64(raw.trim());
    decoded.as_deref() == Some(format!("{user}:{token}").as_str())
}

fn decode_base64(input: &str) -> Option<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = TABLE.iter().position(|&c| c == b)? as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn run_git_http_backend(
    repos: &Path,
    method: &str,
    path_info: &str,
    query: &str,
    content_type: &str,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut spec = CommandSpec::new("git")
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", repos)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REQUEST_METHOD", method)
        .env("PATH_INFO", path_info)
        .env("QUERY_STRING", query)
        .env("CONTENT_TYPE", content_type)
        .env("CONTENT_LENGTH", body.len().to_string())
        .stdin(body.to_vec())
        .timeout(Duration::from_secs(60));
    let _ = &mut spec;
    let outcome = match run_captured_outcome(&spec, None) {
        Ok(o) => o,
        Err(e) => return (500, "text/plain".to_owned(), e.to_string().into_bytes()),
    };
    let raw = &outcome.output.stdout;
    let (head_bytes, resp_body) = if let Some(idx) = find_double_crlf(raw) {
        (&raw[..idx], raw[idx + 4..].to_vec())
    } else if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..idx], raw[idx + 2..].to_vec())
    } else {
        (&[][..], raw.clone())
    };
    let mut status = 200u16;
    let mut ct = "application/octet-stream".to_owned();
    for line in String::from_utf8_lossy(head_bytes).lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("status") {
                status = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(200);
            } else if k.eq_ignore_ascii_case("content-type") {
                ct = v.trim().to_owned();
            }
        }
    }
    (status, ct, resp_body)
}

fn find_double_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Persistent direct HTTPS client for Row 4 latency comparison.
pub(super) struct DirectHttpsClient {
    addr: String,
    stream: StreamOwned<ClientConnection, TcpStream>,
}

impl DirectHttpsClient {
    pub(super) fn connect(base_url: &str, ca_pem: &[u8]) -> Self {
        let addr = base_url
            .strip_prefix("https://")
            .unwrap_or(base_url)
            .to_owned();
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots
                .add(cert.expect("parse CA cert"))
                .expect("add CA cert");
        }
        let config = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let server_name = ServerName::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let conn = ClientConnection::new(config, server_name).expect("TLS client conn");
        let tcp = TcpStream::connect(&addr).expect("connect stand-in");
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
        Self {
            addr,
            stream: StreamOwned::new(conn, tcp),
        }
    }

    pub(super) fn get(&mut self, path: &str, header_name: &str, header_val: &str) -> u16 {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\n{header_name}: {header_val}\r\nConnection: keep-alive\r\n\r\n",
            self.addr
        );
        self.stream
            .write_all(req.as_bytes())
            .expect("write request");
        self.stream.flush().expect("flush request");
        let mut reader = BufReader::new(&mut self.stream);
        let (status, headers) = http::read_response_head(&mut reader).expect("read response head");
        if let Some(len) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        {
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).expect("read response body");
        }
        status
    }
}

/// Builds the Alpine + `git` + static `sw-guestd` guest image, returning its repo digest.
pub(super) fn guest_image() -> String {
    let guestd = require_binary("SOMEWHERE_GUESTD_STATIC").expect("SOMEWHERE_GUESTD_STATIC");
    let dir = tempfile::tempdir().expect("guest image tempdir");
    let data = std::fs::read(&guestd).expect("read sw-guestd");
    write_atomic(&dir.path().join("sw-guestd"), &data, 0o755, 0o700).expect("write sw-guestd");
    let dockerfile = format!(
        "FROM alpine:3.20\nRUN apk add --no-cache git\nCOPY sw-guestd /usr/local/bin/sw-guestd\nLABEL {BROKER_GUEST_LABEL}\n"
    );
    write_atomic(
        &dir.path().join("Dockerfile"),
        dockerfile.as_bytes(),
        0o600,
        0o700,
    )
    .expect("write Dockerfile");
    let dir_str = dir.path().display().to_string();
    docker_cli(&["build", "-q", "-t", BROKER_GUEST_IMAGE, &dir_str]);
    let raw = docker_cli(&[
        "image",
        "inspect",
        BROKER_GUEST_IMAGE,
        "--format",
        "{{json .RepoDigests}}",
    ]);
    let digests: Vec<String> =
        serde_json::from_slice(raw.trim_ascii()).expect("decode RepoDigests");
    assert!(!digests.is_empty(), "the guest image has no digest");
    digests[0].clone()
}

/// Removes every container, image, and volume matching `label` (`key=value`).
pub(super) fn sweep_label(e: &Engine, label: &str) {
    let filter = Engine::label_filter(&[label]);
    let containers: Vec<DockerContainer> = e
        .do_req(
            "GET",
            &format!("/containers/json?all=true&filters={filter}"),
        )
        .expect("list containers")
        .unwrap_or_default();
    for c in containers {
        let _ = e.do_unit("DELETE", &format!("/containers/{}?force=true&v=true", c.id));
    }
    let images: Vec<DockerImage> = e
        .do_req("GET", &format!("/images/json?filters={filter}"))
        .expect("list images")
        .unwrap_or_default();
    for i in images {
        let _ = e.do_unit("DELETE", &format!("/images/{}?force=true", i.id));
    }
    #[derive(serde::Deserialize)]
    struct List {
        #[serde(rename = "Volumes", default)]
        volumes: Option<Vec<DockerVolume>>,
    }
    let volumes: Vec<DockerVolume> = e
        .do_req::<List>("GET", &format!("/volumes?filters={filter}"))
        .expect("list volumes")
        .and_then(|l| l.volumes)
        .unwrap_or_default();
    for v in volumes {
        let _ = e.do_unit(
            "DELETE",
            &format!("/volumes/{}?force=true", url_encode(&v.name)),
        );
    }
}

pub(super) fn sweep_broker(e: &Engine) {
    sweep_label(e, BROKER_LABEL);
}

/// Runs a shell script in `<prefix><machine>`, returning `(combined_output, ok)`.
pub(super) fn exec_shell(prefix: &str, machine: &str, script: &str) -> (String, bool) {
    let name = format!("{prefix}{machine}");
    let spec = CommandSpec::new("docker")
        .args(["exec", &name, "sh", "-c", script])
        .timeout(Duration::from_secs(120));
    match run_captured_outcome(&spec, None) {
        Ok(outcome) => {
            let mut out = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
            out.push_str(&String::from_utf8_lossy(&outcome.output.stderr));
            (out, outcome.output.success)
        }
        Err(e) => (e.to_string(), false),
    }
}

/// Waits up to 30 s for `read()` (a guest's `/proc/net/tcp`) to show `local` in `0A` (LISTEN).
pub(super) fn await_listening(local: &str, mut read: impl FnMut() -> String) {
    let ok = wait_for_every(Duration::from_secs(30), Duration::from_millis(100), || {
        read().lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() > 3 && fields[1] == local && fields[3] == "0A"
        })
    });
    assert!(ok, "nothing in the guest listens on {local}");
}

fn broker_machine_row(h: &Harness, instance: &str, machine: &str) -> Option<serde_json::Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/machines", None)
        .expect("GET /v1/views/machines");
    assert_eq!(status, 200, "the machines View: {status}");
    let view: serde_json::Value = serde_json::from_slice(&data).expect("decode machines View");
    let want = format!("{instance}/{machine}");
    let rows = view.get("rows").and_then(serde_json::Value::as_array)?;
    for row in rows {
        if let Some(current) = row.get("current")
            && current.get("machine").and_then(serde_json::Value::as_str) == Some(want.as_str())
        {
            return Some(current.clone());
        }
    }
    None
}

pub(super) fn channel_of(h: &Harness, instance: &str, machine: &str) -> String {
    let mut row = None;
    let mut found = String::new();
    let ok = wait_for_every(Duration::from_secs(60), Duration::from_millis(100), || {
        row = broker_machine_row(h, instance, machine);
        let Some(ref cur) = row else {
            return false;
        };
        let channel = cur
            .get("channel")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let observed = cur
            .get("observed")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if channel.is_empty() || observed != "running" {
            return false;
        }
        let sock = Path::new(channel).join("broker.sock");
        if is_socket(&sock) {
            found = channel.to_owned();
            return true;
        }
        false
    });
    assert!(
        ok,
        "{BROKER_INSTANCE}/{machine} never ran with its socket open: {row:?}"
    );
    found
}

#[cfg(unix)]
fn is_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_socket(_path: &Path) -> bool {
    false
}

/// Persistent HTTP/1.1 keep-alive client over `<channel>/broker.sock`.
#[cfg(unix)]
pub(super) struct BrokerSocketClient {
    sock: std::path::PathBuf,
    reader: Option<BufReader<std::os::unix::net::UnixStream>>,
}

#[cfg(unix)]
impl BrokerSocketClient {
    pub(super) fn connect(channel: &str) -> Self {
        Self {
            sock: Path::new(channel).join("broker.sock"),
            reader: None,
        }
    }

    pub(super) fn request(
        &mut self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> (u16, String) {
        use std::os::unix::net::UnixStream;
        if self.reader.is_none() {
            let stream = match UnixStream::connect(&self.sock) {
                Ok(s) => s,
                Err(e) => return (0, e.to_string()),
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            self.reader = Some(BufReader::new(stream));
        }
        let mut head =
            format!("{method} {path} HTTP/1.1\r\nHost: machine\r\nConnection: keep-alive\r\n");
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(bytes) = body {
            head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        head.push_str("\r\n");
        let Some(reader) = self.reader.as_mut() else {
            return (0, "broker socket unavailable".to_owned());
        };
        let stream = reader.get_mut();
        if stream.write_all(head.as_bytes()).is_err() {
            self.reader = None;
            return (0, "write head failed".to_owned());
        }
        if let Some(bytes) = body
            && stream.write_all(bytes).is_err()
        {
            self.reader = None;
            return (0, "write body failed".to_owned());
        }
        if stream.flush().is_err() {
            self.reader = None;
            return (0, "flush failed".to_owned());
        }
        let Ok((status, headers)) = http::read_response_head(reader) else {
            self.reader = None;
            return (0, "read response head failed".to_owned());
        };
        let mut close_after = headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close"));
        let is_chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        let content_length = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());
        let no_body = status == 204
            || status == 304
            || (100..200).contains(&status)
            || method.eq_ignore_ascii_case("HEAD");
        let out = if no_body {
            Vec::new()
        } else if is_chunked {
            read_chunked(reader)
        } else if let Some(len) = content_length {
            let mut buf = vec![0u8; len];
            if len > 0 && reader.read_exact(&mut buf).is_err() {
                self.reader = None;
                return (0, "read response body failed".to_owned());
            }
            buf
        } else {
            close_after = true;
            let mut buf = Vec::new();
            let _ = reader.read_to_end(&mut buf);
            buf
        };
        if close_after {
            self.reader = None;
        }
        (status, String::from_utf8_lossy(&out).into_owned())
    }
}

#[cfg(not(unix))]
pub(super) struct BrokerSocketClient;

#[cfg(not(unix))]
impl BrokerSocketClient {
    pub(super) fn connect(_channel: &str) -> Self {
        Self
    }

    pub(super) fn request(
        &mut self,
        _method: &str,
        _path: &str,
        _extra_headers: &[(&str, &str)],
        _body: Option<&[u8]>,
    ) -> (u16, String) {
        (0, "unix sockets unsupported".to_owned())
    }
}

/// Sends an HTTP/1.1 request to `<channel>/broker.sock`.
#[cfg(unix)]
pub(super) fn broker_socket_request(
    channel: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String) {
    use std::os::unix::net::UnixStream;
    let sock = Path::new(channel).join("broker.sock");
    let mut stream = match UnixStream::connect(&sock) {
        Ok(s) => s,
        Err(e) => return (0, e.to_string()),
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: machine\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(bytes) = body {
        head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).is_err() {
        return (0, "write head failed".to_owned());
    }
    if let Some(bytes) = body
        && stream.write_all(bytes).is_err()
    {
        return (0, "write body failed".to_owned());
    }
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let Ok((status, headers)) = http::read_response_head(&mut reader) else {
        return (0, "read response head failed".to_owned());
    };
    let mut out = Vec::new();
    let _ = http::body_reader(reader, &headers).read_to_end(&mut out);
    (status, String::from_utf8_lossy(&out).into_owned())
}

#[cfg(not(unix))]
pub(super) fn broker_socket_request(
    _channel: &str,
    _method: &str,
    _path: &str,
    _extra_headers: &[(&str, &str)],
    _body: Option<&[u8]>,
) -> (u16, String) {
    (0, "unix sockets unsupported".to_owned())
}

/// Checks which tokens appear anywhere in `data`.
pub(super) fn holds(data: &[u8], tokens: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for &tok in tokens {
        let needle = tok.as_bytes();
        if data.windows(needle.len()).any(|w| w == needle) {
            let prefix_len = tok.len().min(8);
            found.push(format!("{}...", &tok[..prefix_len]));
        }
    }
    found
}
