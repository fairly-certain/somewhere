//! End-to-end Wave 6 seat custody over direct HTTPS with Tailnet dual evidence:
//! [`RemoteSomewhereController`] dials a real rustls TLS 1.3 server pinned by SPKI, and the
//! server recomputes `EXPORTER-sw-tailnet-client-v1` on its side of the session and verifies
//! every request's `X-Sw-Client-*` binding headers, then the signed redeem and seat session
//! bodies, as `swd` does.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: a real TLS listener on a std thread"
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};

use base64::Engine as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_core::HostClock;
use sw_client_core::seat_auth::{
    SeatLockdownRequest, SeatPairRedeemRequest, SeatPairUri, SeatSessionRequest,
    SoftwareP256Identity, TAILNET_EXPORTER_LABEL, TailnetBindHeaders,
};
use sw_client_remote::{RemoteFfiError, RemoteSomewhereController, pq_crypto_provider};

/// The repository's one synthetic self-signed P-256 pair for `node.example.ts.net` (the
/// tailnet listener's unit tests use it too; allowlisted in `.gitleaks.toml`). No key file
/// is checked in.
const PAIR_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgiGtRgnvOpnkDHts4
AsaRY8ZKu4GqmjKbPi07ctdpHXehRANCAAS74AG9Rvz+zLK/01rP/cuxv0b7Mhq1
kSsI8g5L9HHEs+ltNhvQQtde32VCnOzjauhWDGE/XINsp3wz4Z+3j9B+
-----END PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIUIQ2CJYUJcjFzktheow1LBsLYoH8wCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5ldDAgFw0yNjEyMDcyMTQ4MDla
GA8yMTI2MTExMzIxNDgwOVowHjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5l
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLvgAb1G/P7Msr/TWs/9y7G/Rvsy
GrWRKwjyDkv0ccSz6W02G9BC117fZUKc7ONq6FYMYT9cg2ynfDPhn7eP0H6jajBo
MB0GA1UdDgQWBBRtY3lnLodX8gQXmQiBtalEqol91DAPBgNVHRMBAf8EBTADAQH/
MDYGA1UdEQQvMC2CE25vZGUuZXhhbXBsZS50cy5uZXSCFnJlbmFtZWQuZXhhbXBs
ZS50cy5uZXQwCgYIKoZIzj0EAwIDSQAwRgIhAP+GnOOpyiHQHeZaftsHqv0EOW4g
9YoRfFysDOPVR2CzAiEA5nOTL2IeBYg3GWKZmRh/j8tdpxcaBBRoRotxQNiUNck=
-----END CERTIFICATE-----
";
const NOW_MS: i64 = 1_796_832_000_250;

/// The DER body of the PEM block labelled `label`.
fn pem_block(label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = PAIR_PEM
        .split_once(&begin)
        .and_then(|(_, rest)| rest.split_once(&end))
        .map(|(body, _)| body.split_whitespace().collect::<String>())
        .unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The leaf certificate DER, its PKCS#8 key DER, and the SHA-256 pins of its SPKI and DER.
fn fixture() -> (Vec<u8>, Vec<u8>, String, String) {
    let cert = pem_block("CERTIFICATE");
    let key = pem_block("PRIVATE KEY");
    let spki = p256::SecretKey::from_pkcs8_der(&key)
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let spki_pin = hex(&Sha256::digest(spki.as_bytes()));
    let cert_pin = hex(&Sha256::digest(&cert));
    (cert, key, spki_pin, cert_pin)
}

struct FixedClock;
impl HostClock for FixedClock {
    fn now_ms(&self) -> i64 {
        NOW_MS
    }
    fn sleep_ms(&self, _ms: u64) {}
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    body: Value,
    bound_key_id: String,
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

type ServerHandler =
    Arc<dyn Fn(&str, &str, &Value) -> Option<(u16, Value)> + Send + Sync + 'static>;

fn serve_one_with(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    seen: Arc<Mutex<Vec<Seen>>>,
    drop_before_handshake: Option<Arc<AtomicBool>>,
    handler: ServerHandler,
) {
    if drop_before_handshake
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return;
    }
    let mut conn = ServerConnection::new(config).unwrap();
    let mut tcp = tcp;
    while conn.is_handshaking() {
        if conn.complete_io(&mut tcp).is_err() {
            return;
        }
    }
    let exporter = conn
        .export_keying_material([0u8; 32], TAILNET_EXPORTER_LABEL, None)
        .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match tls.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
        let mut parts = head.lines().next().unwrap().split(' ');
        let method = parts.next().unwrap().to_owned();
        let target = parts.next().unwrap().to_owned();
        let len: usize = header(&head, "Content-Length").map_or(0, |v| v.parse().unwrap());
        while buf.len() < head_end + len {
            match tls.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let body: Value =
            serde_json::from_slice(&buf[head_end..head_end + len]).unwrap_or(Value::Null);
        buf.drain(..head_end + len);

        // The swd side of the dual evidence: the binding must verify against this session's
        // exporter, and the timestamp is the controller clock's.
        let bind = TailnetBindHeaders {
            key_id: header(&head, "X-Sw-Client-Key-Id")
                .unwrap_or_default()
                .into(),
            spki_b64: header(&head, "X-Sw-Client-Spki").unwrap_or_default().into(),
            timestamp_unix_s: header(&head, "X-Sw-Client-Timestamp")
                .and_then(|t| t.parse().ok())
                .unwrap_or_default(),
            signature_b64: header(&head, "X-Sw-Client-Bind-Sig")
                .unwrap_or_default()
                .into(),
        };
        let (status, answer) = match bind.verify(&method, &target, &exporter) {
            Err(e) => (
                401,
                json!({ "error": { "code": "unauthenticated", "reason": "SW_TAILNET_BIND", "message": e.to_string() } }),
            ),
            Ok(()) => {
                assert_eq!(bind.timestamp_unix_s, NOW_MS / 1000);
                seen.lock().unwrap().push(Seen {
                    method: method.clone(),
                    target: target.clone(),
                    body: body.clone(),
                    bound_key_id: bind.key_id.clone(),
                });
                if drop_before_handshake
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    return;
                }
                let Some(resp) = handler(&method, &target, &body) else {
                    // Simulate a post-send dropped connection before any response bytes are written.
                    return;
                };
                resp
            }
        };
        let mut answer = answer;
        answer["contract_version"] = json!(sw_client_core::session::CONTRACT_VERSION);
        let bytes = serde_json::to_vec(&answer).unwrap();
        let reason = match status {
            200 => "OK",
            403 => "Forbidden",
            _ => "Unauthorized",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            bytes.len()
        );
        if tls.write_all(head.as_bytes()).is_err() || tls.write_all(&bytes).is_err() {
            return;
        }
        let _ = tls.flush();
    }
}

fn start_server_with(
    drop_before_handshake: Option<Arc<AtomicBool>>,
    handler: ServerHandler,
) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let (cert, key, _, _) = fixture();
    let provider = pq_crypto_provider(false);
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            let seen = Arc::clone(&seen_srv);
            let drop_flag = drop_before_handshake.clone();
            let handler = Arc::clone(&handler);
            std::thread::spawn(move || serve_one_with(tcp, config, seen, drop_flag, handler));
        }
    });
    (addr, seen)
}

fn start_server() -> (String, Arc<Mutex<Vec<Seen>>>) {
    start_server_with(
        None,
        Arc::new(|method, target, body| Some((200, answer_for(method, target, body)))),
    )
}

fn temp_store_files(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("ctl-tmp-"))
        .collect()
}

fn wait_for_temp_store_cleanup(dir: &std::path::Path) {
    // Losing tasks from a raced dial are aborted and may drop their ephemeral ManagedCore
    // on a background thread shortly after the winning task returns.
    let gate = (Mutex::new(false), Condvar::new());
    for _ in 0..200 {
        if temp_store_files(dir).is_empty() {
            return;
        }
        let guard = gate.0.lock().unwrap();
        let _ = gate
            .1
            .wait_timeout(guard, std::time::Duration::from_millis(5));
    }
    assert!(
        temp_store_files(dir).is_empty(),
        "ephemeral store files remained after cleanup: {:?}",
        temp_store_files(dir)
    );
}

fn answer_for(method: &str, target: &str, body: &Value) -> Value {
    match (method, target) {
        ("GET", "/v1/devices/seats") => {
            json!({ "local": { "daemon": "dmn_host", "is_self": true }, "peers": [] })
        }
        ("GET", "/v1/devices/seats?refresh=1") => {
            json!({ "local": { "daemon": "dmn_host", "is_self": true }, "peers": [], "refreshed": true })
        }
        ("POST", "/v1/devices/seat/redeem") => {
            let req: SeatPairRedeemRequest = serde_json::from_value(body.clone()).unwrap();
            match req.verify() {
                Ok(()) => {
                    json!({ "redeemed": true, "grant_id": "grant_01", "principal": req.controller_key_id })
                }
                Err(e) => json!({ "redeemed": false, "error": e.to_string() }),
            }
        }
        ("POST", "/v1/devices/screen/start") => {
            let req: SeatSessionRequest =
                serde_json::from_value(body["seat_request"].clone()).unwrap();
            // swd's remote-client gate: the signed pins are the Seat v2 viewer node IDs.
            let verified = req.verify(Some(NOW_MS / 1000)).is_ok()
                && body["viewer_node_id"] == json!(req.viewer_vo_pin)
                && body["viewer_media_node_id"] == json!(req.viewer_vi_pin)
                && body["pin_scheme"] == json!("spki_der_sha256_v2")
                && body["direction"] == json!("viewer_dials_host");
            json!({ "session_id": "screen-seat-01", "seat_request_verified": verified, "seat": body["seat"] })
        }
        ("POST", "/v1/devices/seat/lockdown") => {
            let signed: SeatLockdownRequest = serde_json::from_value(body.clone()).unwrap();
            let verified = signed.verify().is_ok();
            json!({ "locked": verified && signed.locked, "sessions_closed": 1, "leases_revoked": 2 })
        }
        ("POST", "/v1/devices/screen/stop") => json!({ "stopped_session_id": body["session_id"] }),
        _ => json!({ "ok": true }),
    }
}

fn controller(store: &tempfile::TempDir) -> Arc<RemoteSomewhereController> {
    let c = RemoteSomewhereController::with_signer(
        Arc::new(SoftwareP256Identity::generate().unwrap()),
        Arc::new(FixedClock),
    )
    .unwrap();
    c.set_store_dir(store.path().display().to_string());
    c
}

#[test]
fn pair_uri_redeem_then_signed_screen_start_and_lockdown_over_tailnet_binding() {
    let (addr, seen) = start_server();
    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);

    // Zero-click pairing: the URI alone is enough to find, pin and bind the daemon.
    let uri = SeatPairUri {
        daemon: "dmn_host".into(),
        token: "pair_tok_01".into(),
        tls_pin: Some(fixture().2),
        addrs: vec!["127.0.0.1:1".into(), addr.clone()],
        iroh: None,
        relays: vec![],
    };
    let redeemed: Value = serde_json::from_str(
        &c.redeem_pair_uri(uri.format(), "Micheál's iPad".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(redeemed["redeemed"], json!(true), "{redeemed}");
    assert_eq!(redeemed["principal"], json!(c.controller_key_id()));
    assert!(c.is_connected());

    let seats: Value = serde_json::from_str(&c.list_seats_json().unwrap()).unwrap();
    assert_eq!(seats["local"]["daemon"], json!("dmn_host"));
    let refreshed: Value = serde_json::from_str(&c.list_seats_refresh_json().unwrap()).unwrap();
    assert_eq!(refreshed["refreshed"], json!(true));

    let viewer = json!({
        "vo_endpoint_id": "vo-endpoint",
        "vi_endpoint_id": "vi-endpoint",
        "relay_urls": ["https://relay.example.org"],
    })
    .to_string();
    let started: Value = serde_json::from_str(
        &c.start_screen_signed_json(
            "dmn_host".into(),
            "host".into(),
            "auto".into(),
            true,
            "vo-pin".into(),
            "vi-pin".into(),
            Some(viewer),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(started["seat_request_verified"], json!(true), "{started}");

    let n0_viewer = json!({
        "vo_endpoint_id": "vo", "vi_endpoint_id": "vi",
        "relay_urls": ["https://euw1-1.relay.iroh.network"],
    })
    .to_string();
    assert!(matches!(
        c.start_screen_signed_json(
            "dmn_host".into(),
            "host".into(),
            "auto".into(),
            false,
            "vo".into(),
            "vi".into(),
            Some(n0_viewer)
        ),
        Err(RemoteFfiError::Invalid { .. })
    ));

    let locked: Value = serde_json::from_str(&c.lockdown_seat_json().unwrap()).unwrap();
    assert_eq!(locked["locked"], json!(true));
    let stopped: Value =
        serde_json::from_str(&c.stop_screen_json("screen-seat-01".into()).unwrap()).unwrap();
    assert_eq!(stopped["stopped_session_id"], json!("screen-seat-01"));

    let seen = seen.lock().unwrap().clone();
    let routes: Vec<String> = seen
        .iter()
        .map(|s| format!("{} {}", s.method, s.target))
        .collect();
    assert_eq!(
        routes,
        [
            "POST /v1/devices/seat/redeem",
            "GET /v1/devices/seats",
            "GET /v1/devices/seats?refresh=1",
            "POST /v1/devices/screen/start",
            "POST /v1/devices/seat/lockdown",
            "POST /v1/devices/screen/stop",
        ]
    );
    assert!(seen.iter().all(|s| s.bound_key_id == c.controller_key_id()));
    let start = seen
        .iter()
        .find(|s| s.target == "/v1/devices/screen/start")
        .unwrap();
    assert_eq!(
        start.body["seat_request"]["requested_caps"]["input"],
        json!(true)
    );
    assert!(
        start.body["seat_request"]["requested_caps"]
            .get("mic")
            .is_none(),
        "mic=false must be omitted on SeatSessionRequest wire body"
    );
    assert!(
        start.body["seat_request"]["requested_caps"]
            .get("camera")
            .is_none(),
        "camera=false must be omitted on SeatSessionRequest wire body"
    );
    assert_eq!(
        start.body["viewer_iroh"]["vo_endpoint_id"],
        json!("vo-endpoint")
    );
    assert_eq!(start.body["source_mode"], json!("auto"));
}

#[test]
fn certificate_pin_also_accepted_and_a_wrong_pin_never_reaches_the_daemon() {
    let (addr, seen) = start_server();
    let store = tempfile::tempdir().unwrap();

    let by_cert = controller(&store);
    by_cert
        .connect_direct_https(addr.clone(), Some(fixture().3), Some("127.0.0.1".into()))
        .unwrap();
    by_cert.list_seats_json().unwrap();

    let wrong = controller(&store);
    wrong
        .connect_direct_https(addr, Some("00".repeat(32)), None)
        .unwrap();
    assert!(matches!(
        wrong.list_seats_json(),
        Err(RemoteFfiError::Transport { .. })
    ));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn lockdown_multi_address_sends_at_most_one_post_and_repair_replaces_pin() {
    let (addr1, seen1) = start_server();
    let (addr2, seen2) = start_server();
    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let spki_pin = fixture().2;

    // Seed an existing host with a stale TLS pin and stale iroh ID; re-pairing must replace both.
    let stale_pin = "f".repeat(64);
    let legacy = json!([{
        "daemon": "dmn_host",
        "display_name": "Host",
        "tls_pin": stale_pin,
        "addrs": [addr1.clone()],
        "iroh": "iroh_stale",
        "relays": []
    }])
    .to_string();
    c.import_legacy_hosts_json(legacy, Some("dmn_host".into()))
        .unwrap();

    let uri = SeatPairUri {
        daemon: "dmn_host".into(),
        token: "repair_tok_02".into(),
        tls_pin: Some(spki_pin.clone()),
        addrs: vec![addr1.clone(), addr2.clone()],
        iroh: Some("iroh_fresh".into()),
        relays: vec!["https://relay.example.org".into()],
    };
    c.redeem_pair_uri(uri.format(), "Micheál's Phone".into())
        .unwrap();
    let saved: Value = serde_json::from_str(&c.saved_hosts_json()).unwrap();
    let host_row = saved["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["daemon"] == "dmn_host")
        .unwrap();
    assert_eq!(host_row["tls_pin"], json!(spki_pin));
    assert_eq!(host_row["iroh"], json!("iroh_fresh"));
    assert_eq!(saved["primary_daemon"], json!("dmn_host"));

    // Clear seen requests and trigger priority lockdown across BOTH live addresses.
    seen1.lock().unwrap().clear();
    seen2.lock().unwrap().clear();
    let resp: Value = serde_json::from_str(
        &c.engage_lockdown_for_host_json("dmn_host".into(), false)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(resp["locked"], json!(true));
    let lockdown_posts = seen1
        .lock()
        .unwrap()
        .iter()
        .chain(seen2.lock().unwrap().iter())
        .filter(|s| s.method == "POST" && s.target == "/v1/devices/seat/lockdown")
        .count();
    assert_eq!(
        lockdown_posts, 1,
        "multi-address lockdown must send EXACTLY ONE POST"
    );
    drop(c);
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn lockdown_during_inflight_connect_with_failover_succeeds_without_store_locked() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_count = Arc::new(AtomicUsize::new(0));
    let make_handler = |tx: mpsc::Sender<()>,
                        rel: Arc<(Mutex<bool>, Condvar)>,
                        count: Arc<AtomicUsize>|
     -> ServerHandler {
        Arc::new(move |method, target, body| {
            if method == "GET" && target == "/v1/devices/seats?refresh=1" {
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = tx.send(());
                }
                let (lock, cv) = &*rel;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cv.wait(open).unwrap();
                }
            }
            Some((200, answer_for(method, target, body)))
        })
    };

    let (addr1, seen1) = start_server_with(
        None,
        make_handler(
            entered_tx.clone(),
            Arc::clone(&release),
            Arc::clone(&entered_count),
        ),
    );
    let (addr2, seen2) = start_server_with(
        None,
        make_handler(entered_tx, Arc::clone(&release), Arc::clone(&entered_count)),
    );

    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let hosts = json!([{
        "daemon": "dmn_host",
        "display_name": "Primary",
        "tls_pin": fixture().2,
        "addrs": [addr1, addr2],
        "iroh": null,
        "relays": []
    }])
    .to_string();
    c.import_legacy_hosts_json(hosts, Some("dmn_host".into()))
        .unwrap();

    let c_bg = Arc::clone(&c);
    let connect_thread = std::thread::spawn(move || c_bg.connect_with_failover(false));

    // Wait deterministically until at least one server has received the seats refresh request.
    entered_rx.recv().unwrap();

    let locked: Value = serde_json::from_str(
        &c.engage_lockdown_for_host_json("dmn_host".into(), false)
            .expect("lockdown during in-flight connect must not hit SW_STORE_LOCKED"),
    )
    .unwrap();
    assert_eq!(locked["locked"], json!(true));

    let lockdown_posts = seen1
        .lock()
        .unwrap()
        .iter()
        .chain(seen2.lock().unwrap().iter())
        .filter(|s| s.method == "POST" && s.target == "/v1/devices/seat/lockdown")
        .count();
    assert_eq!(lockdown_posts, 1);

    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    let connected: Value = serde_json::from_str(&connect_thread.join().unwrap().unwrap()).unwrap();
    assert_eq!(connected["connected_daemon"], json!("dmn_host"));

    c.disconnect();
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn failover_from_dead_single_address_primary_succeeds_without_store_locked() {
    let primary_dead = Arc::new(AtomicBool::new(false));
    let (primary_addr, _) = start_server_with(
        Some(Arc::clone(&primary_dead)),
        Arc::new(|method, target, body| Some((200, answer_for(method, target, body)))),
    );
    let (backup_addr, _) = start_server_with(
        None,
        Arc::new(|method, target, body| {
            if method == "GET" && target.starts_with("/v1/devices/seats") {
                Some((
                    200,
                    json!({ "local": { "daemon": "dmn_backup", "is_self": true }, "peers": [] }),
                ))
            } else {
                Some((200, answer_for(method, target, body)))
            }
        }),
    );

    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let pin = fixture().2;
    let hosts = json!([
        {
            "daemon": "dmn_host",
            "display_name": "Primary",
            "tls_pin": pin,
            "addrs": [primary_addr],
            "iroh": null,
            "relays": []
        },
        {
            "daemon": "dmn_backup",
            "display_name": "Backup",
            "tls_pin": pin,
            "addrs": [backup_addr],
            "iroh": null,
            "relays": []
        }
    ])
    .to_string();
    c.import_legacy_hosts_json(hosts, Some("dmn_host".into()))
        .unwrap();

    let first: Value = serde_json::from_str(&c.connect_with_failover(false).unwrap()).unwrap();
    assert_eq!(first["connected_daemon"], json!("dmn_host"));
    assert_eq!(first["is_failover"], json!(false));

    // Kill the single-address primary; refresh_with_failover must fail over to dmn_backup.
    primary_dead.store(true, Ordering::Release);
    let failed_over: Value =
        serde_json::from_str(&c.refresh_with_failover(true, false).unwrap()).unwrap();
    assert_eq!(failed_over["connected_daemon"], json!("dmn_backup"));
    assert_eq!(failed_over["is_failover"], json!(true));

    drop(c);
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn reconnect_while_connected_to_single_address_host_succeeds() {
    let (addr, _) = start_server();
    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let hosts = json!([{
        "daemon": "dmn_host",
        "display_name": "Primary",
        "tls_pin": fixture().2,
        "addrs": [addr],
        "iroh": null,
        "relays": []
    }])
    .to_string();
    c.import_legacy_hosts_json(hosts, Some("dmn_host".into()))
        .unwrap();

    let first: Value = serde_json::from_str(&c.connect_with_failover(false).unwrap()).unwrap();
    assert_eq!(first["connected_daemon"], json!("dmn_host"));
    assert_eq!(first["is_failover"], json!(false));

    let second: Value = serde_json::from_str(&c.connect_with_failover(false).unwrap()).unwrap();
    assert_eq!(second["connected_daemon"], json!("dmn_host"));
    assert_eq!(second["is_failover"], json!(false));

    drop(c);
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn lockdown_lost_response_after_post_does_not_repost_to_cached_link() {
    let (a1, seen1) = start_server_with(
        None,
        Arc::new(|method, target, body| {
            if method == "POST" && target == "/v1/devices/seat/lockdown" {
                Some((
                    403,
                    json!({
                        "error": {
                            "code": "decision-denied",
                            "reason": "SW_CLIENT_DEVICE_REVOKED",
                            "message": "cached link revoked"
                        }
                    }),
                ))
            } else {
                Some((200, answer_for(method, target, body)))
            }
        }),
    );
    let (a2, seen2) = start_server_with(
        None,
        Arc::new(|method, target, body| {
            if method == "POST" && target == "/v1/devices/seat/lockdown" {
                None
            } else {
                Some((200, answer_for(method, target, body)))
            }
        }),
    );

    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let pin = fixture().2;
    let initial = json!([{
        "daemon": "dmn_host",
        "display_name": "Host",
        "tls_pin": pin,
        "addrs": [a1],
        "iroh": null,
        "relays": []
    }])
    .to_string();
    c.import_legacy_hosts_json(initial, Some("dmn_host".into()))
        .unwrap();
    c.connect_with_failover(false).unwrap();

    // Swap the saved host address to a2 while the active cached link still points to a1.
    let updated = json!({
        "primary_daemon": "dmn_host",
        "hosts": [{
            "daemon": "dmn_host",
            "display_name": "Host",
            "tls_pin": pin,
            "addrs": [a2],
            "iroh": null,
            "relays": []
        }]
    });
    std::fs::write(
        store.path().join("hosts.json"),
        serde_json::to_vec(&updated).unwrap(),
    )
    .unwrap();

    let err = c
        .engage_lockdown_for_host_json("dmn_host".into(), false)
        .unwrap_err();
    assert!(
        matches!(err, RemoteFfiError::Transport { .. }),
        "expected Transport error on lost post-send response, got {err:?}"
    );
    let posts_a2 = seen2
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.method == "POST" && s.target == "/v1/devices/seat/lockdown")
        .count();
    let posts_a1 = seen1
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.method == "POST" && s.target == "/v1/devices/seat/lockdown")
        .count();
    assert_eq!(posts_a2, 1, "expected exactly 1 lockdown POST on a2");
    assert_eq!(posts_a1, 0, "must not re-POST lockdown to cached link a1");

    drop(c);
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn ephemeral_store_files_cleaned_up_after_lockdown_and_disconnect() {
    let (addr, _) = start_server();
    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    let hosts = json!([{
        "daemon": "dmn_host",
        "display_name": "Host",
        "tls_pin": fixture().2,
        "addrs": [addr],
        "iroh": null,
        "relays": []
    }])
    .to_string();
    c.import_legacy_hosts_json(hosts, Some("dmn_host".into()))
        .unwrap();

    let resp: Value = serde_json::from_str(
        &c.engage_lockdown_for_host_json("dmn_host".into(), false)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(resp["locked"], json!(true));
    wait_for_temp_store_cleanup(store.path());

    c.connect_with_failover(false).unwrap();
    assert!(
        !temp_store_files(store.path()).is_empty(),
        "active link holds its ephemeral store while connected"
    );
    c.disconnect();
    wait_for_temp_store_cleanup(store.path());
}

#[test]
fn sweep_stale_stores_removes_unlocked_tmp_and_legacy_files_but_keeps_active_and_hosts_json() {
    let (addr, _) = start_server();
    let store = tempfile::tempdir().unwrap();

    // Start a live controller connected in this process before creating stale files.
    let live = controller(&store);
    live.connect_direct_https(addr, Some(fixture().2), None)
        .unwrap();
    let live_files = temp_store_files(store.path());
    assert!(
        !live_files.is_empty(),
        "live connected controller must hold an active ephemeral store"
    );

    // Seed hosts.json, unlocked crash leftovers, legacy files, orphan sidecar, and an
    // externally locked store file.
    let hosts_body = br#"{"primary_daemon":"dmn_host","hosts":[]}"#;
    std::fs::write(store.path().join("hosts.json"), hosts_body).unwrap();

    let unlocked_tmp = [
        "ctl-tmp-99999-1.db",
        "ctl-tmp-99999-1.db-wal",
        "ctl-tmp-99999-1.db-shm",
        "ctl-tmp-99999-1.db-journal",
        "ctl-tmp-99999-1.db.lock",
        "ctl-tmp-99999-3.db-wal",
    ];
    let unlocked_legacy = [
        "ctl-0123456789abcdef-fedcba9876543210.db",
        "ctl-0123456789abcdef-fedcba9876543210.db.lock",
    ];
    for name in unlocked_tmp.iter().chain(unlocked_legacy.iter()) {
        std::fs::write(store.path().join(name), b"stale").unwrap();
    }

    let locked_db = store.path().join("ctl-tmp-99999-2.db");
    let locked_lock = store.path().join("ctl-tmp-99999-2.db.lock");
    std::fs::write(&locked_db, b"active-external").unwrap();
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&locked_lock)
        .unwrap();
    lock_file.try_lock().unwrap();

    // Sweeping on a fresh controller pointed at the same store dir.
    let sweeper = RemoteSomewhereController::with_signer(
        Arc::new(SoftwareP256Identity::generate().unwrap()),
        Arc::new(FixedClock),
    )
    .unwrap();
    sweeper.set_store_dir(store.path().display().to_string());

    // Preserved: hosts.json, externally locked store, and in-process live store.
    assert_eq!(
        std::fs::read(store.path().join("hosts.json")).unwrap(),
        hosts_body
    );
    assert!(locked_db.exists(), "externally locked db must survive");
    assert!(locked_lock.exists(), "externally locked lock must survive");
    for name in &live_files {
        assert!(
            store.path().join(name).exists(),
            "in-process live store file {name} must survive"
        );
    }
    let seats: Value = serde_json::from_str(&live.list_seats_json().unwrap()).unwrap();
    assert_eq!(seats["local"]["daemon"], json!("dmn_host"));

    // Removed: all unlocked ctl-tmp-* and legacy ctl-* files and sidecars.
    for name in unlocked_tmp.iter().chain(unlocked_legacy.iter()) {
        assert!(
            !store.path().join(name).exists(),
            "stale unlocked file {name} must be swept"
        );
    }

    drop(lock_file);
    drop(live);
    for name in &live_files {
        assert!(
            !store.path().join(name).exists(),
            "live store file {name} must be removed on drop"
        );
    }
}

#[test]
fn start_screen_signed_with_link_local_json_validates_and_omits_when_none() {
    let (addr, seen) = start_server();
    let store = tempfile::tempdir().unwrap();
    let c = controller(&store);
    c.connect_direct_https(addr, Some(fixture().2), None)
        .unwrap();

    // Backward-compatible method omits `viewer_link_local_ipv4` completely.
    let legacy: Value = serde_json::from_str(
        &c.start_screen_signed_json(
            "dmn_host".into(),
            "host".into(),
            "auto".into(),
            false,
            "vo-pin".into(),
            "vi-pin".into(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(legacy["seat_request_verified"], json!(true));
    let count_after_legacy = seen.lock().unwrap().len();
    assert_eq!(count_after_legacy, 1);
    assert!(
        seen.lock().unwrap()[0]
            .body
            .get("viewer_link_local_ipv4")
            .is_none(),
        "start_screen_signed_json must omit viewer_link_local_ipv4 completely"
    );

    // Invalid link-local values fail cleanly in the client before sending anything.
    for bad in [
        "",
        "   ",
        "not-an-ip",
        "192.168.1.5",
        "169.254.0.1",
        "169.254.255.1",
        "169.254.169.254",
        "169.254.170.2",
    ] {
        let err = c
            .start_screen_signed_with_link_local_json(
                "dmn_host".into(),
                "host".into(),
                "auto".into(),
                false,
                "vo-pin".into(),
                "vi-pin".into(),
                None,
                Some(bad.into()),
            )
            .unwrap_err();
        assert!(
            matches!(err, RemoteFfiError::Invalid { .. }),
            "expected Invalid for {bad:?}, got {err:?}"
        );
    }
    assert_eq!(
        seen.lock().unwrap().len(),
        count_after_legacy,
        "invalid viewer_link_local_ipv4 must never reach the daemon"
    );

    // Valid link-local address travels inside the signed HTTP request body.
    let started: Value = serde_json::from_str(
        &c.start_screen_signed_with_link_local_json(
            "dmn_host".into(),
            "host".into(),
            "auto".into(),
            false,
            "vo-pin".into(),
            "vi-pin".into(),
            None,
            Some("169.254.121.132".into()),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(started["seat_request_verified"], json!(true));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[1].body["viewer_link_local_ipv4"],
        json!("169.254.121.132")
    );
    assert_eq!(seen[1].bound_key_id, c.controller_key_id());
}
