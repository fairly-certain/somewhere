//! Wave 6 seat custody end to end, across the lanes: the real [`RemoteSomewhereController`]
//! (`sw-client-remote`, UniFFI surface) against the real `sw-transport` routers
//! (`remote_client_app` with its enrolment guard, `seat_redeem_app`) behind both carriers a
//! controller reaches a host on:
//!
//! 1. Direct HTTPS: a rustls TLS 1.3 listener with the tailnet listener's client half
//!    (`seat_redeem_app` before enrolment, every other request through
//!    `sw_federation::tailnet_clients::verify_client_binding` over this session's
//!    `EXPORTER-sw-tailnet-client-v1`), pinned by the leaf's SPKI from the `sw://pair` URI.
//! 2. `iroh` (`sw-client/1`): the real `IrohCarrier` in [`P256ClientMode`], binding every
//!    request to the QUIC connection's exporter.
//!
//! Over each: `pair` (local socket) -> `redeem_pair_uri` -> `list_seats_json` ->
//! `start_screen_signed_json` -> `stop_screen_json`, then a relayed G2 start and stop on a
//! second host that verifies the controller's own signature, and finally a signed
//! `lockdown_seat_json` that ends every session.
//!
//! The seat host is a faithful in-process stand-in for `swd`'s coordinator (it verifies with
//! the same `sw_transport::seat_crypto` and `seat_wire` code); `swd` itself is a binary the
//! carrier crates cannot link.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests: real TLS and iroh listeners on std threads and a real sw-core daemon"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::response::Response;
use http_body_util::BodyExt as _;
use hyper::service::Service as _;
use hyper_util::service::TowerToHyperService;
use jiff::{SignedDuration, Timestamp};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_core::HostClock;
use sw_client_core::seat_auth::{SeatPairUri, SoftwareP256Identity};
use sw_client_remote::{RelayDescriptorFfi, RemoteFfiError, RemoteSomewhereController};
use sw_core::{Clock, Composer, Daemon, DriverConfig, Open, driver};
use sw_federation::tailnet_clients::verify_client_binding;
use sw_federation::{ClientDeviceStore, Federation, Listener};
use sw_federation_iroh::{
    CarrierOptions, IrohCarrier, P256ClientMode, PeerOwnerGrants, SovereignEndpointConfig,
};
use sw_kernel::{
    Code, ContextId, EffectError, EffectFuture, KernelConfig, Reason, Refusal, RngIds,
};
use sw_transport::devices_seat::SEAT_REDEEM_PATH;
use sw_transport::seat_crypto::{
    self, ControllerKey, MAX_SIGNED_TIMESTAMP_AGE_S, TAILNET_EXPORTER_LABEL,
};
use sw_transport::seat_wire::{
    SeatAdminOp, SeatCapabilities, SeatRequestExpectations, SeatSessionRequestWire,
};
use sw_transport::{DeviceSeats, EnrollClientDeviceRequest, ScreenStartParams, Transport};

/// Every clock in this test: the daemon's, the controllers', the carriers'.
const NOW_S: i64 = 1_765_152_000;
const HOST: &str = "dmn_host";
const FAR: &str = "dmn_far";
const VO_PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VI_PIN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The repository's one synthetic self-signed P-256 pair for `node.example.ts.net`
/// (allowlisted in `.gitleaks.toml`; the tailnet listener's unit tests use it too).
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

fn pem_block(label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = PAIR_PEM
        .split_once(&begin)
        .and_then(|(_, rest)| rest.split_once(&end))
        .map(|(body, _)| body.split_whitespace().collect::<String>())
        .unwrap();
    seat_crypto::decode_b64(&body).unwrap()
}

#[derive(Debug)]
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(NOW_S).unwrap()
    }

    fn sleep(
        &self,
        _for_duration: SignedDuration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(std::future::ready(()))
    }
}

struct ControllerClock;

impl HostClock for ControllerClock {
    fn now_ms(&self) -> i64 {
        NOW_S * 1000 + 250
    }
    fn sleep_ms(&self, _ms: u64) {}
}

fn denied(reason: &'static str, message: impl Into<String>) -> EffectError {
    EffectError::new(Code::DecisionDenied, Reason::new(reason), message.into())
}

#[derive(Debug, Default)]
struct HostState {
    tokens: BTreeSet<String>,
    /// Device grants: key ID -> (SPKI, capabilities).
    grants: BTreeMap<String, (String, SeatCapabilities)>,
    nonces: BTreeSet<String>,
    locked: bool,
    /// Live hosted sessions: ID -> the owner (`device:<id>` or `daemon:<id>`).
    hosted: BTreeMap<String, String>,
    /// Sessions this host relayed to `far`: ID -> the controller device that owns them.
    relayed: BTreeMap<String, String>,
    next: u32,
}

/// An in-process stand-in for `swd`'s seat coordinator, verifying with `sw-transport`'s own
/// seat crypto: pairing and redemption, device grants, signed self-target and relayed (G2)
/// screen starts, exact-owner stops, and lockdown.
#[derive(Debug)]
struct SeatHost {
    daemon_id: &'static str,
    devices: Arc<ClientDeviceStore>,
    route: Mutex<(Option<String>, Vec<String>, Option<String>)>,
    state: Mutex<HostState>,
    far: Option<Arc<SeatHost>>,
}

impl SeatHost {
    fn new(
        daemon_id: &'static str,
        devices: Arc<ClientDeviceStore>,
        far: Option<Arc<Self>>,
    ) -> Self {
        Self {
            daemon_id,
            devices,
            route: Mutex::new((None, Vec::new(), None)),
            state: Mutex::new(HostState::default()),
            far,
        }
    }

    fn set_route(&self, tls_pin: Option<String>, addrs: Vec<String>, iroh: Option<String>) {
        *self.route.lock().unwrap() = (tls_pin, addrs, iroh);
    }

    fn grant_device(&self, key_id: &str, spki: &str, caps: SeatCapabilities) {
        self.state
            .lock()
            .unwrap()
            .grants
            .insert(key_id.to_owned(), (spki.to_owned(), caps));
    }

    fn sessions(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.hosted.len() + state.relayed.len()
    }

    /// Verifies a controller's signed request against this host, as `swd` does: only this
    /// daemon's exact ID unless the controller is this host's own client.
    fn admit(
        &self,
        request: &SeatSessionRequestWire,
        seat: &str,
        viewer: (Option<&str>, Option<&str>),
        self_target: bool,
    ) -> Result<SeatCapabilities, EffectError> {
        let mut state = self.state.lock().unwrap();
        if state.locked {
            return Err(denied(
                "SW_SEAT_LOCKDOWN_ACTIVE",
                "this host is locked down",
            ));
        }
        let names: Vec<&str> = if self_target {
            vec![self.daemon_id, "local"]
        } else {
            vec![self.daemon_id]
        };
        let key_id = request
            .verify(&SeatRequestExpectations {
                now_unix_s: NOW_S,
                target_daemons: &names,
                target_seat: seat,
                viewer_node_id: viewer.0,
                viewer_media_node_id: viewer.1,
            })
            .map_err(|e| denied(e.reason(), e.to_string()))?;
        if !state.nonces.insert(request.nonce.clone()) {
            return Err(denied("SW_SEAT_REQUEST_REPLAYED", "nonce reused"));
        }
        let (_, caps) = state
            .grants
            .get(&key_id)
            .ok_or_else(|| denied("SW_SEAT_GRANT_REQUIRED", format!("{key_id} holds no grant")))?;
        Ok(caps.intersect(&request.requested_caps))
    }

    fn open_session(&self, owner: String) -> String {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let sid = format!("screen-{}-{}", self.daemon_id, state.next);
        state.hosted.insert(sid.clone(), owner);
        sid
    }

    /// The far host's side of a relayed (G2) start: the relay holds no grant here, the
    /// controller's own signature, naming this daemon, admits the session.
    fn accept_relayed(
        &self,
        relay: &str,
        request: &SeatSessionRequestWire,
        seat: &str,
        viewer: (Option<&str>, Option<&str>),
    ) -> Result<Value, EffectError> {
        let effective = self.admit(request, seat, viewer, false)?;
        let sid = self.open_session(format!("daemon:{relay}"));
        Ok(json!({ "session_id": sid, "host": self.daemon_id, "input": effective.input }))
    }

    /// The far host's side of a relayed stop: only the relay that owns the exact session.
    fn stop_relayed(&self, relay: &str, sid: &str) -> Result<Value, EffectError> {
        let mut state = self.state.lock().unwrap();
        match state.hosted.get(sid) {
            Some(owner) if *owner == format!("daemon:{relay}") => {
                state.hosted.remove(sid);
                Ok(json!({ "stopped_session_id": sid, "host": self.daemon_id }))
            }
            Some(_) => Err(denied("SW_DEVICE_STOP_FORBIDDEN", "not the owner")),
            None => Err(denied("SW_SEAT_GRANT_REQUIRED", "owns no session")),
        }
    }

    fn redeem(
        &self,
        req: sw_transport::seat_wire::SeatRedeemRequest,
    ) -> Result<Value, EffectError> {
        let key = ControllerKey::from_spki_b64(&req.controller_spki_b64)
            .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        if let Some(claimed) = req.controller_key_id.as_deref() {
            key.expect_key_id(claimed)
                .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        }
        if !seat_crypto::fresh(NOW_S, req.timestamp_unix_s, MAX_SIGNED_TIMESTAMP_AGE_S) {
            return Err(denied("SW_SEAT_REQUEST_EXPIRED", "stale"));
        }
        let token = req.token.trim();
        key.verify(
            seat_crypto::seat_pair_message(token, &key.key_id, req.timestamp_unix_s).as_bytes(),
            &req.signature_b64,
        )
        .map_err(|e| denied("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
        if !self.state.lock().unwrap().tokens.remove(token) {
            return Err(denied("SW_SEAT_PAIR_TOKEN", "unknown or spent token"));
        }
        self.grant_device(
            &key.key_id,
            req.controller_spki_b64.trim(),
            SeatCapabilities::VIEW_AND_INPUT,
        );
        let enrolled = self
            .devices
            .enroll(EnrollClientDeviceRequest {
                device_id: None,
                device_key: key.key_id.clone(),
                principal: Some("me@studio".parse().unwrap()),
                login_or_owner_grant: "owner_grant:seat-pair:e2e".into(),
                allowed_contexts: BTreeSet::from([ContextId::new("default").unwrap()]),
                device_label: req.label,
            })
            .map_err(|e| denied("SW_DEVICE_ENROLL", e.to_string()))?;
        Ok(json!({
            "grant_id": format!("sgr_{}", &key.key_id[5..21]),
            "controller_key_id": key.key_id,
            "client_device_id": enrolled.device_id,
            "daemon_id": self.daemon_id,
        }))
    }
}

fn unsupported() -> EffectFuture<'static, Result<Value, EffectError>> {
    Box::pin(async { Err(denied("SW_TEST_UNSUPPORTED", "not part of this test")) })
}

impl DeviceSeats for SeatHost {
    fn seats(
        &self,
        caller_device_key: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let remote_client = caller_device_key.is_some();
        let peers: Vec<Value> = self
            .far
            .iter()
            .map(|f| json!({ "daemon": f.daemon_id, "reachable": true }))
            .collect();
        Box::pin(async move {
            Ok(json!({
                "local": { "daemon": self.daemon_id, "is_self": true, "remote_client": remote_client },
                "peers": peers,
            }))
        })
    }

    fn share(
        &self,
        _: String,
        _: String,
        _: bool,
        _: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn stop(
        &self,
        _: Option<String>,
        _: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn focus(&self, _: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn permission(&self, _: String) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn screen_start(
        &self,
        params: ScreenStartParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let request = params
                .seat_request
                .as_ref()
                .ok_or_else(|| denied("SW_SEAT_REQUEST_REQUIRED", "no seat_request"))?;
            let owner = params
                .owner_client_device_id
                .clone()
                .ok_or_else(|| denied("SW_TEST_LOCAL", "a remote client only"))?;
            let seat = params.seat.clone().unwrap_or_else(|| "host".into());
            let viewer = (
                params.viewer_node_id.as_deref(),
                params.viewer_media_node_id.as_deref(),
            );
            if params.peer == self.daemon_id || params.peer == "local" {
                let effective = self.admit(request, &seat, viewer, true)?;
                let sid = self.open_session(format!("device:{owner}"));
                return Ok(json!({
                    "session_id": sid,
                    "host": self.daemon_id,
                    "input": effective.input,
                    "viewer_link_local_ipv4": params.viewer_link_local_ipv4,
                }));
            }
            let far = self
                .far
                .as_ref()
                .filter(|f| f.daemon_id == params.peer)
                .ok_or_else(|| denied("SW_DEVICE_PEER_UNKNOWN", params.peer.clone()))?;
            if self.state.lock().unwrap().locked {
                return Err(denied(
                    "SW_SEAT_LOCKDOWN_ACTIVE",
                    "this host is locked down",
                ));
            }
            let mut answer = far.accept_relayed(self.daemon_id, request, &seat, viewer)?;
            let sid = answer["session_id"].as_str().unwrap().to_owned();
            self.state.lock().unwrap().relayed.insert(sid, owner);
            answer["relayed_by"] = json!(self.daemon_id);
            answer["viewer_link_local_ipv4"] = json!(params.viewer_link_local_ipv4);
            Ok(answer)
        })
    }

    fn screen_stop(
        &self,
        _peer: Option<String>,
        session_id: Option<String>,
        caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let sid = session_id.ok_or_else(|| denied("SW_INTENT_ARGUMENTS", "no session"))?;
            let caller = caller_client_device_id.unwrap_or_default();
            let relayed_owner = self.state.lock().unwrap().relayed.get(&sid).cloned();
            if let Some(owner) = relayed_owner {
                if owner != caller {
                    return Err(denied("SW_DEVICE_STOP_FORBIDDEN", "not the owner"));
                }
                let far = self.far.as_ref().unwrap();
                let answer = far.stop_relayed(self.daemon_id, &sid)?;
                self.state.lock().unwrap().relayed.remove(&sid);
                return Ok(answer);
            }
            let mut state = self.state.lock().unwrap();
            match state.hosted.get(&sid) {
                Some(owner) if *owner == format!("device:{caller}") => {
                    state.hosted.remove(&sid);
                    Ok(json!({ "stopped_session_id": sid, "host": self.daemon_id }))
                }
                _ => Err(denied("SW_DEVICE_STOP_FORBIDDEN", "not the owner")),
            }
        })
    }

    fn status(&self, _: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn presleep(
        &self,
        _: String,
        _: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        unsupported()
    }

    fn seat_admin(&self, op: SeatAdminOp) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            match op {
                SeatAdminOp::Pair(_) => {
                    let mut state = self.state.lock().unwrap();
                    state.next += 1;
                    let token = format!("{:032x}", 0xa11ce_u128 + u128::from(state.next));
                    state.tokens.insert(token.clone());
                    let (tls_pin, addrs, iroh) = self.route.lock().unwrap().clone();
                    let uri = SeatPairUri {
                        daemon: self.daemon_id.into(),
                        token: token.clone(),
                        tls_pin,
                        addrs,
                        iroh,
                        relays: Vec::new(),
                    };
                    Ok(json!({ "pair_uri": uri.format(), "token": token }))
                }
                SeatAdminOp::Redeem(req) => self.redeem(req),
                SeatAdminOp::Lockdown {
                    locked,
                    controller_key_id,
                } => {
                    let mut state = self.state.lock().unwrap();
                    if let Some(key_id) = &controller_key_id {
                        let authority =
                            locked && state.grants.get(key_id).is_some_and(|(_, caps)| caps.input);
                        if !authority {
                            return Err(denied("SW_SEAT_GRANT_REQUIRED", "no lockdown authority"));
                        }
                    }
                    state.locked = locked;
                    let closed = state.hosted.len() + state.relayed.len();
                    let relayed: Vec<String> =
                        std::mem::take(&mut state.relayed).into_keys().collect();
                    state.hosted.clear();
                    drop(state);
                    if let Some(far) = &self.far {
                        for sid in relayed {
                            let _ = far.stop_relayed(self.daemon_id, &sid);
                        }
                    }
                    Ok(json!({
                        "locked": locked,
                        "locked_down": locked,
                        "sessions_closed": closed,
                        "leases_revoked": 0,
                    }))
                }
                _ => Err(denied("SW_TEST_UNSUPPORTED", "not part of this test")),
            }
        })
    }

    fn controller_spki(&self, key_id: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .grants
            .get(key_id)
            .map(|(spki, _)| spki.clone())
    }
}

/// The routers a carrier serves controllers through.
#[derive(Clone)]
struct ControllerApps {
    redeem: Router,
    client: Router,
    spki: sw_federation::tailnet_clients::SpkiResolver,
}

/// A `swd` composition with the seat host behind both carriers.
struct Host {
    seats: Arc<SeatHost>,
    carrier: Option<IrohCarrier>,
    direct_addr: String,
    tls_pin: String,
    daemon: Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    _dir: tempfile::TempDir,
}

impl Host {
    async fn start(far: Arc<SeatHost>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut composer = Composer::new();
        composer.adapter("test");
        let fed = Arc::new(Federation::new(
            composer.daemon(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        sw_federation::register(&mut composer, &fed).unwrap();
        let comp = composer.compose(1).unwrap();
        let store_path = dir.path().join("swd.db");
        let started = driver::open(
            &comp,
            Open {
                path: &store_path,
                policy: common::allow_all_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(0x5ea7)),
                clock: Arc::new(FixedClock),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .unwrap();
        let devices = Arc::new(
            ClientDeviceStore::open(
                &sw_federation::client_devices::path_beside(&store_path),
                Arc::new(|| Timestamp::from_second(NOW_S).unwrap()),
            )
            .unwrap(),
        );
        let seats = Arc::new(SeatHost::new(HOST, Arc::clone(&devices), Some(far)));
        let transport = Transport::new(started.daemon.clone())
            .with_fleet(Arc::clone(&fed) as Arc<dyn sw_transport::Fleet>)
            .with_client_devices(Arc::clone(&devices) as Arc<dyn sw_transport::ClientDevices>)
            .with_device_seats(Arc::clone(&seats) as Arc<dyn DeviceSeats>);
        let redeem = sw_transport::devices_seat::seat_redeem_app(&transport);
        let client = sw_transport::remote_client_app(
            transport,
            Arc::clone(&devices) as Arc<dyn sw_transport::ClientDevices>,
        );
        let resolver_seats = Arc::clone(&seats);
        let spki: sw_federation::tailnet_clients::SpkiResolver =
            Arc::new(move |key: &str| resolver_seats.controller_spki(key));
        let apps = ControllerApps {
            redeem: redeem.clone(),
            client: client.clone(),
            spki: Arc::clone(&spki),
        };

        let carrier = IrohCarrier::start(
            CarrierOptions {
                endpoint: SovereignEndpointConfig::loopback_server(),
                max_streams_per_peer: 128,
                p256_clients: Some(P256ClientMode {
                    redeem,
                    spki,
                    now: Arc::new(|| NOW_S),
                }),
            },
            Arc::clone(&fed),
            Some(Arc::clone(&devices)),
            Some(client),
            Arc::new(PeerOwnerGrants::new()),
        )
        .await
        .unwrap();

        let (direct_addr, tls_pin) = start_direct(apps, tokio::runtime::Handle::current());
        seats.set_route(
            Some(tls_pin.clone()),
            vec![direct_addr.clone()],
            Some(carrier.endpoint_id().to_string()),
        );
        Self {
            seats,
            carrier: Some(carrier),
            direct_addr,
            tls_pin,
            daemon: started.daemon,
            thread: Some(started.thread),
            _dir: dir,
        }
    }

    fn iroh_addrs(&self) -> Vec<String> {
        self.carrier
            .as_ref()
            .unwrap()
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect()
    }

    async fn shutdown(mut self) {
        if let Some(carrier) = self.carrier.take() {
            carrier.shutdown().await;
        }
        self.daemon.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The tailnet listener's client half on a plain rustls TLS 1.3 listener: answers its
/// `host:port` and the leaf's SPKI pin.
fn start_direct(apps: ControllerApps, rt: tokio::runtime::Handle) -> (String, String) {
    let cert = pem_block("CERTIFICATE");
    let key = pem_block("PRIVATE KEY");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())))
        .unwrap();
    let spki = signing.public_key().unwrap();
    let pin = seat_crypto::hex(&Sha256::digest(spki.as_ref()));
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
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            let apps = apps.clone();
            let rt = rt.clone();
            std::thread::spawn(move || serve_tls(tcp, &config, &apps, &rt));
        }
    });
    (addr, pin)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn serve_tls(
    mut tcp: TcpStream,
    config: &Arc<ServerConfig>,
    apps: &ControllerApps,
    rt: &tokio::runtime::Handle,
) {
    let peer = tcp.peer_addr().unwrap();
    let mut conn = ServerConnection::new(Arc::clone(config)).unwrap();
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
    let mut tmp = [0u8; 8192];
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
        let len: usize = header(&head, "Content-Length").map_or(0, |v| v.parse().unwrap());
        while buf.len() < head_end + len {
            match tls.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let body = buf[head_end..head_end + len].to_vec();
        buf.drain(..head_end + len);
        let mut parts = head.lines().next().unwrap().split(' ');
        let (method, target) = (parts.next().unwrap(), parts.next().unwrap());
        let mut builder = axum::http::Request::builder().method(method).uri(target);
        for line in head.split("\r\n").skip(1).filter(|l| !l.is_empty()) {
            if let Some((k, v)) = line.split_once(':') {
                builder = builder.header(k.trim(), v.trim());
            }
        }
        let mut request = builder.body(Body::from(body)).unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        let (status, bytes) = rt.block_on(async {
            let response = if request.uri().path() == SEAT_REDEEM_PATH {
                call(apps.redeem.clone(), request).await
            } else {
                match verify_client_binding(
                    &request,
                    &exporter,
                    None,
                    Some(peer),
                    &*apps.spki,
                    NOW_S,
                ) {
                    Ok(evidence) => {
                        request.extensions_mut().insert(evidence);
                        call(apps.client.clone(), request).await
                    }
                    Err((reason, message)) => sw_transport::errors::raw(
                        StatusCode::FORBIDDEN,
                        &Refusal::new(Code::DecisionDenied, Reason::new(reason), message),
                    ),
                }
            };
            let status = response.status();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            (status, bytes)
        });
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Status"),
            bytes.len()
        );
        if tls.write_all(head.as_bytes()).is_err() || tls.write_all(&bytes).is_err() {
            return;
        }
        let _ = tls.flush();
    }
}

async fn call(router: Router, request: axum::http::Request<Body>) -> Response {
    match TowerToHyperService::new(router).call(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

fn controller(store: &tempfile::TempDir) -> Arc<RemoteSomewhereController> {
    let c = RemoteSomewhereController::with_signer(
        Arc::new(SoftwareP256Identity::generate().unwrap()),
        Arc::new(ControllerClock),
    )
    .unwrap();
    c.set_store_dir(store.path().display().to_string());
    c
}

fn parse(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap()
}

fn mint_pair(host: &SeatHost, rt: &tokio::runtime::Handle) -> String {
    // The local socket's `sw admin seat pair`.
    let answer = rt
        .block_on(host.seat_admin(SeatAdminOp::Pair(Default::default())))
        .unwrap();
    answer["pair_uri"].as_str().unwrap().to_owned()
}

/// `list` -> self-target signed start and stop -> relayed (G2) start and stop.
fn exercise_sessions(c: &RemoteSomewhereController, host: &SeatHost, far: &SeatHost) {
    let seats = parse(&c.list_seats_json().unwrap());
    assert_eq!(seats["local"]["daemon"], json!(HOST));
    assert_eq!(seats["peers"][0]["daemon"], json!(FAR));

    let start = |daemon: &str, interactive: bool| {
        c.start_screen_signed_json(
            daemon.into(),
            "host".into(),
            "auto".into(),
            interactive,
            VO_PIN.into(),
            VI_PIN.into(),
            None,
        )
    };
    let started = parse(&start(HOST, true).unwrap());
    assert_eq!(started["host"], json!(HOST));
    assert_eq!(started["input"], json!(true));
    assert_eq!(started["viewer_link_local_ipv4"], Value::Null);
    let sid = started["session_id"].as_str().unwrap().to_owned();
    assert_eq!(host.sessions(), 1);
    let stopped = parse(&c.stop_screen_json(sid.clone()).unwrap());
    assert_eq!(stopped["stopped_session_id"], json!(sid));
    assert_eq!(host.sessions(), 0);

    // Off-link USB bridge activation: viewer_link_local_ipv4 passes through sw_transport.
    for bad in ["192.168.1.5", "169.254.0.1", "not-an-ip"] {
        assert!(matches!(
            c.start_screen_signed_with_link_local_json(
                HOST.into(),
                "host".into(),
                "auto".into(),
                false,
                VO_PIN.into(),
                VI_PIN.into(),
                None,
                Some(bad.into()),
            ),
            Err(RemoteFfiError::Invalid { .. })
        ));
    }
    let usb_started = parse(
        &c.start_screen_signed_with_link_local_json(
            HOST.into(),
            "host".into(),
            "auto".into(),
            false,
            VO_PIN.into(),
            VI_PIN.into(),
            None,
            Some("169.254.121.132".into()),
        )
        .unwrap(),
    );
    assert_eq!(
        usb_started["viewer_link_local_ipv4"],
        json!("169.254.121.132")
    );
    let usb_sid = usb_started["session_id"].as_str().unwrap().to_owned();
    let _ = c.stop_screen_json(usb_sid).unwrap();
    assert_eq!(host.sessions(), 0);

    // G2: the relay forwards the controller's signed request; the far host verifies it
    // against its own grant, and the relay that carried it stops the exact session.
    let relayed = parse(&start(FAR, false).unwrap());
    assert_eq!(relayed["host"], json!(FAR));
    assert_eq!(relayed["relayed_by"], json!(HOST));
    assert_eq!(relayed["input"], json!(false));
    let far_sid = relayed["session_id"].as_str().unwrap().to_owned();
    assert_eq!(far.sessions(), 1);
    let stopped = parse(&c.stop_screen_json(far_sid.clone()).unwrap());
    assert_eq!(stopped["stopped_session_id"], json!(far_sid));
    assert_eq!(far.sessions(), 0);
    assert_eq!(host.sessions(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_pairs_starts_relays_stops_and_locks_down_over_direct_https_and_iroh() {
    let far_dir = tempfile::tempdir().unwrap();
    let far_devices = Arc::new(
        ClientDeviceStore::open(
            &far_dir.path().join("swd.client-devices.db"),
            Arc::new(|| Timestamp::from_second(NOW_S).unwrap()),
        )
        .unwrap(),
    );
    let far = Arc::new(SeatHost::new(FAR, far_devices, None));
    let host = Host::start(Arc::clone(&far)).await;
    let rt = tokio::runtime::Handle::current();
    let seats = Arc::clone(&host.seats);
    let (direct_addr, tls_pin, iroh_addrs) = (
        host.direct_addr.clone(),
        host.tls_pin.clone(),
        host.iroh_addrs(),
    );
    let iroh_id = host.carrier.as_ref().unwrap().endpoint_id().to_string();
    let far_for_script = Arc::clone(&far);

    tokio::task::spawn_blocking(move || {
        let far = far_for_script;
        let store = tempfile::tempdir().unwrap();

        // 1. Direct HTTPS: the URI alone finds, pins and binds the daemon.
        let phone = controller(&store);
        let uri = mint_pair(&seats, &rt);
        assert!(uri.contains(&format!("tls_pin={tls_pin}")), "{uri}");
        let redeemed = parse(&phone.redeem_pair_uri(uri.clone(), "Phone".into()).unwrap());
        assert_eq!(
            redeemed["controller_key_id"],
            json!(phone.controller_key_id())
        );
        assert!(phone.is_connected());
        // The token is single use.
        let again = controller(&store);
        assert!(matches!(
            again.redeem_pair_uri(uri, "Again".into()),
            Err(RemoteFfiError::Connect { .. } | RemoteFfiError::Daemon { .. })
        ));
        // The far host grants the phone's key on its own (`sw admin seat grant`).
        far.grant_device(
            &phone.controller_key_id(),
            &phone.controller_spki_b64(),
            SeatCapabilities::VIEW_ONLY,
        );
        exercise_sessions(&phone, &seats, &far);

        // A controller that never paired is refused by the enrolment guard, bound or not.
        let stranger = controller(&store);
        stranger
            .connect_direct_https(direct_addr.clone(), Some(tls_pin.clone()), None)
            .unwrap();
        assert!(matches!(
            stranger.list_seats_json(),
            Err(RemoteFfiError::AuthRefused { .. })
        ));
        // A wrong pin never reaches the daemon.
        let wrong = controller(&store);
        wrong
            .connect_direct_https(direct_addr, Some("00".repeat(32)), None)
            .unwrap();
        assert!(wrong.list_seats_json().is_err());

        // 2. iroh: the same flow on `sw-client/1`, every request bound to the QUIC exporter.
        let laptop = controller(&store);
        laptop
            .connect_iroh_with_addrs(iroh_id, iroh_addrs, RelayDescriptorFfi::default())
            .unwrap();
        let uri = mint_pair(&seats, &rt);
        let redeemed = parse(&laptop.redeem_pair_uri(uri, "Laptop".into()).unwrap());
        assert_eq!(
            redeemed["controller_key_id"],
            json!(laptop.controller_key_id())
        );
        far.grant_device(
            &laptop.controller_key_id(),
            &laptop.controller_spki_b64(),
            SeatCapabilities::VIEW_ONLY,
        );
        exercise_sessions(&laptop, &seats, &far);

        // 3. Signed lockdown from the iroh controller ends the phone's live sessions too.
        let live = parse(
            &phone
                .start_screen_signed_json(
                    HOST.into(),
                    "host".into(),
                    "auto".into(),
                    true,
                    VO_PIN.into(),
                    VI_PIN.into(),
                    None,
                )
                .unwrap(),
        );
        assert!(live["session_id"].is_string());
        let relayed = parse(
            &phone
                .start_screen_signed_json(
                    FAR.into(),
                    "host".into(),
                    "auto".into(),
                    false,
                    VO_PIN.into(),
                    VI_PIN.into(),
                    None,
                )
                .unwrap(),
        );
        assert!(relayed["session_id"].is_string());
        let locked = parse(&laptop.lockdown_seat_json().unwrap());
        assert_eq!(locked["locked"], json!(true));
        assert_eq!(locked["sessions_closed"], json!(2));
        assert_eq!(seats.sessions(), 0);
        assert_eq!(far.sessions(), 0);
        // Nothing starts while locked down, over either carrier.
        for c in [&phone, &laptop] {
            assert!(matches!(
                c.start_screen_signed_json(
                    HOST.into(),
                    "host".into(),
                    "auto".into(),
                    false,
                    VO_PIN.into(),
                    VI_PIN.into(),
                    None,
                ),
                Err(RemoteFfiError::AuthRefused { .. })
            ));
        }
        // A remote controller cannot clear it: only the local socket's unsigned clear does.
        let cleared = rt
            .block_on(seats.seat_admin(SeatAdminOp::Lockdown {
                locked: false,
                controller_key_id: None,
            }))
            .unwrap();
        assert_eq!(cleared["locked"], json!(false));
    })
    .await
    .unwrap();

    host.shutdown().await;
}

/// The far host refuses a request the controller signed for the relay itself: a relay
/// cannot replay a request meant for its own seat on another host (G2 confused deputy).
#[test]
fn far_host_refuses_a_request_signed_for_the_relay() {
    let dir = tempfile::tempdir().unwrap();
    let devices = Arc::new(
        ClientDeviceStore::open(
            &dir.path().join("swd.client-devices.db"),
            Arc::new(|| Timestamp::from_second(NOW_S).unwrap()),
        )
        .unwrap(),
    );
    let far = SeatHost::new(FAR, devices, None);
    let key = ControllerKeyFixture::new();
    far.grant_device(&key.key_id, &key.spki_b64, SeatCapabilities::VIEW_AND_INPUT);
    let for_relay = key.sign(HOST);
    let err = far
        .accept_relayed(HOST, &for_relay, "host", (Some(VO_PIN), Some(VI_PIN)))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_INVALID");
    let for_far = key.sign(FAR);
    assert!(
        far.accept_relayed(HOST, &for_far, "host", (Some(VO_PIN), Some(VI_PIN)))
            .is_ok()
    );
    // Another daemon cannot stop the relay's session.
    let sid = far
        .state
        .lock()
        .unwrap()
        .hosted
        .keys()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        far.stop_relayed("dmn_other", &sid)
            .unwrap_err()
            .reason
            .as_str(),
        "SW_DEVICE_STOP_FORBIDDEN"
    );
    assert!(far.stop_relayed(HOST, &sid).is_ok());
}

/// A client-core signed request, re-read as the daemon's wire type.
struct ControllerKeyFixture {
    key: sw_client_core::seat_auth::ControllerKey,
    key_id: String,
    spki_b64: String,
}

impl ControllerKeyFixture {
    fn new() -> Self {
        let key = sw_client_core::seat_auth::ControllerKey::new(Arc::new(
            SoftwareP256Identity::generate().unwrap(),
        ))
        .unwrap();
        let key_id = key.key_id().to_owned();
        let spki_b64 = key.spki_b64();
        Self {
            key,
            key_id,
            spki_b64,
        }
    }

    fn sign(&self, target: &str) -> SeatSessionRequestWire {
        let signed = sw_client_core::seat_auth::SeatSessionRequest::sign(
            &self.key,
            sw_client_core::seat_auth::SeatSessionParams {
                target_daemon: target.into(),
                target_seat: "host".into(),
                requested_caps: sw_client_core::seat_auth::SeatCapabilities::interactive(),
                viewer_vo_pin: VO_PIN.into(),
                viewer_vi_pin: VI_PIN.into(),
                issued_at_unix_s: NOW_S,
                ttl_s: 60,
            },
        )
        .unwrap();
        serde_json::from_value(serde_json::to_value(signed).unwrap()).unwrap()
    }
}
