//! Fake host `tailscaled` LocalAPI server and ECDSA certificate signing helpers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jiff::SignedDuration;
use jiff::tz::TimeZone;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber, date_time_ymd,
};
use serde_json::{Map, Value, json};
use sw_tools_core::time::now_utc;
use tempfile::TempDir;
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::{FAKE_SUFFIX, FakeNode};
use crate::harness::short_dir;

/// One daemon's fake host `tailscaled` LocalAPI server.
pub struct LocalApi {
    pub socket: PathBuf,
    state: Arc<LocalApiState>,
    shutdown_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
    runtime: Option<tokio::runtime::Runtime>,
    _dir: TempDir,
}

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApi")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl LocalApi {
    /// Records `node` as the peer behind a connection originating from `address`.
    pub fn learn(&self, address: &str, node: FakeNode) {
        if let Ok(mut peers) = self.state.peers.lock() {
            peers.learned.insert(address.to_owned(), node);
        }
    }

    /// Sets the fallback peer reported for unknown loopback source addresses (`None` for none).
    pub fn set_far(&self, node: Option<FakeNode>) {
        if let Ok(mut peers) = self.state.peers.lock() {
            peers.far = node;
        }
    }
}

impl Drop for LocalApi {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.tasks.abort_all();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

struct PeerMapping {
    far: Option<FakeNode>,
    learned: HashMap<String, FakeNode>,
}

struct LocalApiState {
    nodes: Vec<FakeNode>,
    self_node: FakeNode,
    ca_pem: Vec<u8>,
    issuer_params: CertificateParams,
    ca_key_pem: String,
    serials: AtomicU64,
    status: Value,
    whois: Value,
    peers: Mutex<PeerMapping>,
}

impl LocalApiState {
    fn who_is(&self, addr: &str) -> Option<FakeNode> {
        if let Some(node) = self.nodes.iter().find(|n| n.address() == addr) {
            return Some(node.clone());
        }
        let peers = self.peers.lock().ok()?;
        peers
            .learned
            .get(addr)
            .cloned()
            .or_else(|| peers.far.clone())
    }
}

pub(super) fn spawn_local_api(
    nodes: Vec<FakeNode>,
    self_node: FakeNode,
    ca_pem: Vec<u8>,
    issuer_params: CertificateParams,
    ca_key_pem: String,
) -> Result<LocalApi, String> {
    let dir = short_dir("fl")?;
    let socket = dir.path().join("tailscaled.sock");
    let far = nodes.iter().find(|n| n.id != self_node.id).cloned();
    let status = localapi_fixture("linux-status.json")?;
    let whois = localapi_fixture("linux-whois.json")?;
    let state = Arc::new(LocalApiState {
        nodes,
        self_node,
        ca_pem,
        issuer_params,
        ca_key_pem,
        serials: AtomicU64::new(1000),
        status,
        whois,
        peers: Mutex::new(PeerMapping {
            far,
            learned: HashMap::new(),
        }),
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("build LocalApi runtime: {e}"))?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    {
        let _guard = rt.enter();
        let listener = tokio::net::UnixListener::bind(&socket)
            .map_err(|e| format!("bind {}: {e}", socket.display()))?;
        let app = Router::new()
            .route("/localapi/v0/status", get(handle_status))
            .route("/localapi/v0/whois", get(handle_whois))
            .route("/localapi/v0/cert/{domain}", get(handle_cert))
            .with_state(Arc::clone(&state));
        tasks.spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.changed().await;
                })
                .await;
        });
    }
    Ok(LocalApi {
        socket,
        state,
        shutdown_tx,
        tasks,
        runtime: Some(rt),
        _dir: dir,
    })
}

pub(super) fn apply_cert_window(params: &mut CertificateParams) {
    let now = now_utc();
    let nb = now
        .checked_sub(SignedDuration::from_secs(24 * 3600))
        .unwrap_or(now)
        .to_zoned(TimeZone::UTC);
    let na = now
        .checked_add(SignedDuration::from_secs(48 * 3600))
        .unwrap_or(now)
        .to_zoned(TimeZone::UTC);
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

pub(super) fn make_cert_pair(
    issuer_params: &CertificateParams,
    ca_key_pem: &str,
    ca_pem: &[u8],
    node: &FakeNode,
    serial: u64,
) -> Result<Vec<u8>, String> {
    let ca_key = KeyPair::from_pem(ca_key_pem).map_err(|e| format!("load CA key: {e}"))?;
    let issuer = Issuer::new(issuer_params.clone(), ca_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("generate node key: {e}"))?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, node.name.clone());
    params.distinguished_name = dn;
    params.serial_number = Some(SerialNumber::from(serial));
    apply_cert_window(&mut params);
    params.subject_alt_names = vec![SanType::DnsName(
        node.name
            .clone()
            .try_into()
            .map_err(|e| format!("SAN {}: {e}", node.name))?,
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = params
        .signed_by(&key, &issuer)
        .map_err(|e| format!("sign {}: {e}", node.name))?;
    let mut out = key.serialize_pem().into_bytes();
    out.extend_from_slice(leaf.pem().as_bytes());
    out.extend_from_slice(ca_pem);
    Ok(out)
}

fn node_status(recorded: &Map<String, Value>, node: &FakeNode) -> Value {
    let mut out = recorded.clone();
    out.insert("ID".to_owned(), json!(node.id));
    out.insert("DNSName".to_owned(), json!(format!("{}.", node.name)));
    out.insert(
        "HostName".to_owned(),
        json!(node.name.split('.').next().unwrap_or(&node.name)),
    );
    out.insert("TailscaleIPs".to_owned(), json!(["127.0.0.1"]));
    out.insert("Online".to_owned(), json!(true));
    Value::Object(out)
}

async fn handle_status(
    State(state): State<Arc<LocalApiState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut out = state.status.as_object().cloned().unwrap_or_default();
    let recorded_self = state
        .status
        .get("Self")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut self_val = node_status(&recorded_self, &state.self_node);
    out.insert("TailscaleIPs".to_owned(), json!(["127.0.0.1"]));
    out.insert("CertDomains".to_owned(), json!([state.self_node.name]));
    out.insert("MagicDNSSuffix".to_owned(), json!(FAKE_SUFFIX));
    let mut users = Map::new();
    let mut peers = Map::new();
    for (i, n) in state.nodes.iter().enumerate() {
        let uid = 1000 + i;
        users.insert(
            uid.to_string(),
            json!({"ID": uid, "LoginName": n.login, "DisplayName": "A Person"}),
        );
        if n.id == state.self_node.id {
            if let Some(obj) = self_val.as_object_mut() {
                obj.insert("UserID".to_owned(), json!(uid));
            }
            continue;
        }
        let mut peer = node_status(&recorded_self, n);
        if let Some(obj) = peer.as_object_mut() {
            obj.insert("UserID".to_owned(), json!(uid));
        }
        peers.insert(format!("nodekey:{i:064}"), peer);
    }
    out.insert("Self".to_owned(), self_val);
    out.insert("User".to_owned(), Value::Object(users));
    if query.get("peers").map(String::as_str) == Some("false") {
        out.insert("Peer".to_owned(), Value::Null);
    } else {
        out.insert("Peer".to_owned(), Value::Object(peers));
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Value::Object(out).to_string(),
    )
        .into_response()
}

async fn handle_whois(
    State(state): State<Arc<LocalApiState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let addr = query.get("addr").map(String::as_str).unwrap_or("");
    if addr.parse::<SocketAddr>().is_err() {
        return (StatusCode::BAD_REQUEST, "invalid 'addr' parameter").into_response();
    }
    let Some(node) = state.who_is(addr) else {
        return (StatusCode::NOT_FOUND, "no match for IP:port").into_response();
    };
    let mut out = state.whois.as_object().cloned().unwrap_or_default();
    let mut n = state
        .whois
        .get("Node")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    n.insert("StableID".to_owned(), json!(node.id));
    n.insert("Name".to_owned(), json!(format!("{}.", node.name)));
    n.insert(
        "ComputedName".to_owned(),
        json!(node.name.split('.').next().unwrap_or(&node.name)),
    );
    out.insert("Node".to_owned(), Value::Object(n));
    out.insert(
        "UserProfile".to_owned(),
        json!({"ID": 1, "LoginName": node.login, "DisplayName": "A Person", "ProfilePicURL": ""}),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Value::Object(out).to_string(),
    )
        .into_response()
}

async fn handle_cert(
    State(state): State<Arc<LocalApiState>>,
    AxumPath(domain): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if query.get("type").map(String::as_str) != Some("pair") {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    if domain != state.self_node.name {
        return (StatusCode::BAD_REQUEST, "invalid domain").into_response();
    }
    let serial = state.serials.fetch_add(1, Ordering::Relaxed);
    match make_cert_pair(
        &state.issuer_params,
        &state.ca_key_pem,
        &state.ca_pem,
        &state.self_node,
        serial,
    ) {
        Ok(pair) => (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], pair).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

fn localapi_fixture(name: &str) -> Result<Value, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../daemon/federation/testdata/localapi")
        .join(name);
    let data = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&data).map_err(|e| format!("parse {}: {e}", path.display()))
}
