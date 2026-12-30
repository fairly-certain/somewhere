//! Fake tailnet and two-daemon `Pair` harness.

mod localapi;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use sw_client_core::http;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};
use tempfile::TempDir;

pub use self::localapi::LocalApi;
use self::localapi::{apply_cert_window, make_cert_pair, spawn_local_api};
use crate::harness::{Harness, Options, short_dir};

/// The fake tailnet's MagicDNS suffix.
pub const FAKE_SUFFIX: &str = "fake.ts.net";

/// Saved approvals allowing a pair of daemons to enrol, revoke, and wake/sleep machines.
pub const PAIR_APPROVALS: &str = "- {principal: \"*@*\", action: \"kernel.daemon.enroll.v1\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"kernel.daemon.revoke.v1\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n";

/// One node of a [`FakeTailnet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeNode {
    pub id: String,
    pub name: String,
    pub login: String,
    pub port: u16,
}

impl FakeNode {
    /// Returns the loopback address `127.0.0.1:<port>`.
    pub fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

/// An HTTPS client trusting a [`FakeTailnet`] CA and mapping MagicDNS names to loopback.
pub struct TailnetClient {
    config: Arc<ClientConfig>,
    ports: HashMap<String, SocketAddr>,
}

impl std::fmt::Debug for TailnetClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailnetClient")
            .field("ports", &self.ports)
            .finish_non_exhaustive()
    }
}

impl TailnetClient {
    /// Sends `GET https://<node.name>:<node.port><path>` with optional `Sw-Daemon` claim.
    pub fn get(&self, node: &FakeNode, path: &str, claim: &str) -> Result<(u16, Vec<u8>), String> {
        let key = format!("{}:{}", node.name, node.port);
        let addr = self
            .ports
            .get(&key)
            .copied()
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], node.port)));
        let timeout = Duration::from_secs(10);
        let tcp = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| format!("connect {addr}: {e}"))?;
        tcp.set_read_timeout(Some(timeout))
            .and_then(|()| tcp.set_write_timeout(Some(timeout)))
            .map_err(|e| format!("set timeout: {e}"))?;
        let server_name = ServerName::try_from(node.name.clone())
            .map_err(|e| format!("server name {}: {e}", node.name))?;
        let conn = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|e| format!("TLS init: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {key}\r\nConnection: close\r\n");
        if !claim.is_empty() {
            req.push_str(&format!("Sw-Daemon: {claim}\r\n"));
        }
        req.push_str("\r\n");
        tls.write_all(req.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|e| format!("GET {path} write: {e}"))?;
        let mut reader = BufReader::new(tls);
        let (status, headers) =
            http::read_response_head(&mut reader).map_err(|e| format!("GET {path}: {e}"))?;
        let mut body = Vec::new();
        http::body_reader(reader, &headers)
            .read_to_end(&mut body)
            .map_err(|e| format!("GET {path} read body: {e}"))?;
        let is_json =
            http::header(&headers, "Content-Type").is_some_and(|v| v == "application/json");
        if is_json
            && !body.trim_ascii().is_empty()
            && serde_json::from_slice::<Value>(body.trim_ascii()).is_err()
        {
            return Err(format!(
                "the answer is not JSON: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        Ok((status, body))
    }
}

/// A tailnet of fake nodes on loopback sharing one ECDSA P-256 certificate authority.
pub struct FakeTailnet {
    pub nodes: Vec<FakeNode>,
    pub roots: PathBuf,
    ca_pem: Vec<u8>,
    issuer_params: CertificateParams,
    ca_key_pem: String,
    serials: AtomicU64,
}

impl std::fmt::Debug for FakeTailnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeTailnet")
            .field("nodes", &self.nodes)
            .field("roots", &self.roots)
            .finish_non_exhaustive()
    }
}

impl FakeTailnet {
    /// Creates a fake tailnet with nodes named `forge-<name>.fake.ts.net` and writes the
    /// root CA certificate to `dir/roots.pem`.
    pub fn new(dir: &Path, names: &[&str]) -> Result<Self, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("generate CA key: {e}"))?;
        let mut ca_params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "fake tailnet CA");
        ca_params.distinguished_name = dn;
        ca_params.serial_number = Some(SerialNumber::from(1u64));
        apply_cert_window(&mut ca_params);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("self-sign CA: {e}"))?;
        let ca_pem = ca_cert.pem().into_bytes();
        let roots = dir.join("roots.pem");
        write_atomic(&roots, &ca_pem, 0o600, 0o700).map_err(|e| e.to_string())?;

        let mut taken = HashSet::new();
        let mut nodes = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            let mut port = free_port()?;
            while !taken.insert(port) {
                port = free_port()?;
            }
            let initial = name
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or('X');
            nodes.push(FakeNode {
                id: format!("nFake{}{initial}CNTRL", i + 1),
                name: format!("forge-{name}.{FAKE_SUFFIX}"),
                login: "person@example.com".to_owned(),
                port,
            });
        }
        Ok(Self {
            nodes,
            roots,
            ca_pem,
            issuer_params: ca_params,
            ca_key_pem: ca_key.serialize_pem(),
            serials: AtomicU64::new(2),
        })
    }

    /// Generates `node`'s key and certificate chain PEM (`KEY + LEAF + CA`).
    pub fn cert_pair(&self, node: &FakeNode) -> Result<Vec<u8>, String> {
        let serial = self.serials.fetch_add(1, Ordering::Relaxed);
        make_cert_pair(
            &self.issuer_params,
            &self.ca_key_pem,
            &self.ca_pem,
            node,
            serial,
        )
    }

    /// Returns a synchronous HTTPS client trusting this tailnet's CA.
    pub fn client(&self) -> Result<TailnetClient, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&self.ca_pem) {
            let cert = cert.map_err(|e| format!("parse CA PEM: {e}"))?;
            roots.add(cert).map_err(|e| format!("add CA cert: {e}"))?;
        }
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut ports = HashMap::with_capacity(self.nodes.len());
        for node in &self.nodes {
            ports.insert(
                format!("{}:{}", node.name, node.port),
                SocketAddr::from(([127, 0, 0, 1], node.port)),
            );
        }
        Ok(TailnetClient {
            config: Arc::new(config),
            ports,
        })
    }

    /// Starts a fake host `tailscaled` LocalAPI server for `node` on a short Unix socket.
    pub fn serve_local_api(&self, node: &FakeNode) -> Result<LocalApi, String> {
        spawn_local_api(
            self.nodes.clone(),
            node.clone(),
            self.ca_pem.clone(),
            self.issuer_params.clone(),
            self.ca_key_pem.clone(),
        )
    }
}

/// Per-side overrides for [`Pair::start_sides`].
#[derive(Debug, Clone, Default)]
pub struct PairSide {
    pub config: String,
    pub approvals: Option<String>,
    pub files: BTreeMap<String, String>,
    pub executables: BTreeMap<String, String>,
}

/// Two `swd-harness` daemons (`forge-a.fake.ts.net`, `forge-b.fake.ts.net`) on one
/// [`FakeTailnet`]. Daemons are declared first so they are stopped before the fake LocalAPIs
/// and root CA directory are dropped.
#[derive(Debug)]
pub struct Pair {
    pub a: Harness,
    pub b: Harness,
    pub api_a: LocalApi,
    pub api_b: LocalApi,
    pub tailnet: FakeTailnet,
    _dir: TempDir,
}

impl Pair {
    /// Starts a default pair, returning `None` when `SOMEWHERE_SWD_HARNESS` is unset.
    pub fn try_start(test_name: &str) -> Option<Self> {
        Self::try_start_sides(test_name, PairSide::default(), PairSide::default())
    }

    /// Starts a default pair, panicking if unavailable.
    pub fn start(test_name: &str) -> Self {
        Self::start_sides(test_name, PairSide::default(), PairSide::default())
    }

    /// Starts a pair with extra `forge.yaml` text for A and B.
    pub fn start_with(test_name: &str, config_a: &str, config_b: &str) -> Self {
        Self::start_sides(
            test_name,
            PairSide {
                config: config_a.to_owned(),
                ..PairSide::default()
            },
            PairSide {
                config: config_b.to_owned(),
                ..PairSide::default()
            },
        )
    }

    /// Starts a pair with distinct config, approvals, and files for each side.
    pub fn start_sides(test_name: &str, a: PairSide, b: PairSide) -> Self {
        Self::try_start_sides(test_name, a, b)
            .unwrap_or_else(|| panic!("SOMEWHERE_SWD_HARNESS is unset"))
    }

    /// Optional variant of [`Self::start_sides`].
    pub fn try_start_sides(test_name: &str, a: PairSide, b: PairSide) -> Option<Self> {
        let dir = short_dir("fp").unwrap_or_else(|e| panic!("{e}"));
        let tailnet = FakeTailnet::new(dir.path(), &["a", "b"]).unwrap_or_else(|e| panic!("{e}"));
        let start_one =
            |label: &str, node: &FakeNode, side: PairSide| -> Option<(Harness, LocalApi)> {
                let api = tailnet
                    .serve_local_api(node)
                    .unwrap_or_else(|e| panic!("serve local api {label}: {e}"));
                let local_name = node.name.split('.').next().unwrap_or(&node.name);
                let cfg = format!(
                    "fleet:\n  local_name: {local_name}\n  port: {}\n{}",
                    node.port, side.config
                );
                let approvals = side.approvals.unwrap_or_else(|| PAIR_APPROVALS.to_owned());
                let h = Harness::try_start(
                    &format!("{test_name}-{label}"),
                    Options {
                        config: cfg,
                        approvals: Some(approvals),
                        files: side.files,
                        executables: side.executables,
                        args: vec![
                            "--tailnet".to_owned(),
                            "--localapi".to_owned(),
                            api.socket.display().to_string(),
                            "--peer-roots".to_owned(),
                            tailnet.roots.display().to_string(),
                        ],
                        ..Options::default()
                    },
                )?;
                Some((h, api))
            };
        let (h_a, api_a) = start_one("a", &tailnet.nodes[0], a)?;
        let (h_b, api_b) = start_one("b", &tailnet.nodes[1], b)?;
        let client = tailnet.client().unwrap_or_else(|e| panic!("{e}"));
        for node in &tailnet.nodes {
            wait_for_peer_hello(&client, node);
        }
        Some(Self {
            a: h_a,
            b: h_b,
            api_a,
            api_b,
            tailnet,
            _dir: dir,
        })
    }

    /// Sends `GET /v1/peers/hello` to `node` over the fake tailnet.
    pub fn hello(
        &self,
        client: &TailnetClient,
        node: &FakeNode,
        claim: &str,
    ) -> Result<(u16, Vec<u8>), String> {
        self.peer(client, node, "/v1/peers/hello", claim)
    }

    /// Sends `GET <path>` to `node` over the fake tailnet with optional `Sw-Daemon` claim.
    pub fn peer(
        &self,
        client: &TailnetClient,
        node: &FakeNode,
        path: &str,
        claim: &str,
    ) -> Result<(u16, Vec<u8>), String> {
        client.get(node, path, claim)
    }
}

pub(crate) fn wait_for_peer_hello(client: &TailnetClient, node: &FakeNode) {
    let started = monotonic_elapsed();
    let timeout = Duration::from_secs(15);
    loop {
        match client.get(node, "/v1/peers/hello", "") {
            Ok((200, _)) => return,
            last if monotonic_elapsed().saturating_sub(started) >= timeout => {
                panic!(
                    "{} did not serve its peer routes within 15s: {last:?}",
                    node.name
                );
            }
            _ => sleep_blocking(Duration::from_millis(50)),
        }
    }
}

fn free_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind free loopback port: {e}"))?;
    Ok(listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port())
}
