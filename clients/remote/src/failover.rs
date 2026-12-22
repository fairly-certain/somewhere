//! Fast parallel-raced failover, generation fencing, signed peer access requests, and
//! priority out-of-band lockdown for [`RemoteSomewhereController`].

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::json;
use sw_client_core::Core;
use sw_client_core::seat_auth::{
    RelayDescriptor, SeatLockdownRequest, controller_short_code_from_spki_der,
    seat_access_request_message,
};

use crate::direct::{DirectHttpsConfig, DirectHttpsConnector};
use crate::endpoint::IrohClientBridge;
use crate::ffi::{
    Link, RelayDescriptorFfi, RemoteFfiError, RemoteSomewhereController, host_of, parse_pin,
};
use crate::hosts::{HostStore, SavedHost, ordered_candidates};
use crate::{EndpointAddr, EndpointId};

/// Bounded connect timeout per raced address during failover and out-of-band lockdown.
pub(crate) const FAILOVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Whether `err` represents a transport/reachability failure eligible for failover.
/// `AuthRefused` MUST NEVER trigger failover.
pub(crate) fn is_failover_eligible(err: &RemoteFfiError) -> bool {
    matches!(
        err,
        RemoteFfiError::Transport { .. } | RemoteFfiError::Connect { .. }
    )
}

pub(crate) struct ProbeSuccess {
    pub(crate) daemon: String,
    pub(crate) core: Arc<Core>,
    pub(crate) endpoint: String,
    pub(crate) bridge: Option<IrohClientBridge>,
    pub(crate) route_label: String,
    pub(crate) seats_json: String,
}

fn open_direct_core(
    controller: &RemoteSomewhereController,
    addr: &str,
    pin_hex: &str,
    timeout: Duration,
) -> Result<(Arc<Core>, String), RemoteFfiError> {
    let pin = parse_pin(pin_hex)?;
    let connector = Arc::new(
        DirectHttpsConnector::new(DirectHttpsConfig {
            addr: addr.to_owned(),
            server_name: host_of(addr),
            root_certs_der: Vec::new(),
            pinned_cert_der_sha256: Some(pin),
            require_pq_only: false,
        })?
        .with_connect_timeout(timeout)
        .with_tailnet_binding(controller.controller_key().clone(), controller.clock_arc()),
    );
    let endpoint = format!("https://{addr}");
    let core = controller.open_core(&endpoint, |cfg| connector.open_core(cfg))?;
    Ok((core, endpoint))
}

fn open_iroh_core(
    controller: &RemoteSomewhereController,
    iroh_id: &str,
    relays: &[String],
) -> Result<(Arc<Core>, String, IrohClientBridge), RemoteFfiError> {
    let id = EndpointId::from_str(iroh_id.trim()).map_err(|e| RemoteFfiError::Invalid {
        detail: format!("bad daemon endpoint ID: {e}"),
    })?;
    let target = EndpointAddr::new(id);
    let relay = RelayDescriptor::from(RelayDescriptorFfi {
        urls: relays.to_vec(),
        admission_token: None,
        region: None,
    });
    let bridge = IrohClientBridge::start_owned_with_relay(target, &relay)?
        .with_tailnet_binding(controller.controller_key().clone(), controller.clock_arc());
    let endpoint = format!("iroh://{id}");
    let core = controller.open_core(&endpoint, |cfg| bridge.open_core(cfg))?;
    Ok((core, endpoint, bridge))
}

/// Races all direct HTTPS addresses for `host` in parallel with a bounded timeout.
fn race_direct_host(
    controller: &Arc<RemoteSomewhereController>,
    host: &SavedHost,
    timeout: Duration,
    action: impl Fn(&Core) -> Result<String, RemoteFfiError> + Send + Sync + 'static,
) -> Result<(Arc<Core>, String, String, String), RemoteFfiError> {
    let Some(pin_hex) = host.tls_pin.clone() else {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no TLS pin for direct HTTPS", host.daemon),
        });
    };
    if host.addrs.is_empty() {
        return Err(RemoteFfiError::Connect {
            detail: format!("host {} has no direct HTTPS addresses", host.daemon),
        });
    }
    let action = Arc::new(action);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| RemoteFfiError::Connect {
            detail: format!("failed to build failover runtime: {e}"),
        })?;
    let outcome = rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for addr in host.addrs.clone() {
            let ctrl = Arc::clone(controller);
            let pin = pin_hex.clone();
            let action = Arc::clone(&action);
            tasks.spawn_blocking(move || {
                open_direct_core(&ctrl, &addr, &pin, timeout).and_then(|(core, ep)| {
                    let body = action(&core)?;
                    Ok((core, ep, format!("direct:{addr}"), body))
                })
            });
        }
        let mut last_err = None;
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(win)) => {
                    tasks.abort_all();
                    return Ok(win);
                }
                Ok(Err(err @ RemoteFfiError::AuthRefused { .. })) => {
                    tasks.abort_all();
                    return Err(err);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(err) => {
                    last_err = Some(RemoteFfiError::Transport {
                        detail: format!("direct dial task failed: {err}"),
                    });
                }
            }
        }
        Err(last_err.unwrap_or_else(|| RemoteFfiError::Transport {
            detail: format!("no direct address answered for {}", host.daemon),
        }))
    });
    // Don't block returning the winning route on a slow/dead peer's TCP connect timeout.
    rt.shutdown_background();
    outcome
}

fn probe_host(
    controller: &Arc<RemoteSomewhereController>,
    host: &SavedHost,
    iroh_only: bool,
) -> Result<ProbeSuccess, RemoteFfiError> {
    let mut last_err = None;
    if !iroh_only && host.tls_pin.is_some() && !host.addrs.is_empty() {
        match race_direct_host(controller, host, FAILOVER_CONNECT_TIMEOUT, |core| {
            Ok(core.devices_seats_refresh_json()?)
        }) {
            Ok((core, endpoint, route_label, seats_json)) => {
                return Ok(ProbeSuccess {
                    daemon: host.daemon.clone(),
                    core,
                    endpoint,
                    bridge: None,
                    route_label,
                    seats_json,
                });
            }
            Err(err @ RemoteFfiError::AuthRefused { .. }) => return Err(err),
            Err(err) => last_err = Some(err),
        }
    }
    if let Some(iroh_id) = host.iroh.as_deref() {
        let (core, endpoint, bridge) = open_iroh_core(controller, iroh_id, &host.relays)?;
        let seats_json = core.devices_seats_refresh_json()?;
        return Ok(ProbeSuccess {
            daemon: host.daemon.clone(),
            core,
            endpoint,
            bridge: Some(bridge),
            route_label: format!("iroh:{iroh_id}"),
            seats_json,
        });
    }
    Err(last_err.unwrap_or_else(|| RemoteFfiError::Connect {
        detail: format!("host {} has no reachable route", host.daemon),
    }))
}

fn connect_with_runner(
    controller: &Arc<RemoteSomewhereController>,
    primary_daemon: Option<&str>,
    candidates: &[SavedHost],
    expected_gen: u64,
    iroh_only: bool,
    mut runner: impl FnMut(&SavedHost, bool) -> Result<ProbeSuccess, RemoteFfiError>,
) -> Result<String, RemoteFfiError> {
    if candidates.is_empty() {
        return Err(RemoteFfiError::Connect {
            detail: "no saved hosts configured".into(),
        });
    }
    let mut last_err = None;
    let mut winner = None;
    for (idx, host) in candidates.iter().enumerate() {
        let is_primary =
            primary_daemon == Some(host.daemon.as_str()) || (primary_daemon.is_none() && idx == 0);
        match runner(host, iroh_only) {
            Ok(ok) => {
                winner = Some((ok, !is_primary));
                break;
            }
            Err(err @ RemoteFfiError::AuthRefused { .. }) => {
                if is_primary {
                    return Err(err);
                }
                last_err = Some(err);
            }
            Err(err) if is_failover_eligible(&err) => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    let Some((ok, is_failover)) = winner else {
        return Err(last_err.unwrap_or_else(|| RemoteFfiError::Transport {
            detail: "no saved host answered".into(),
        }));
    };
    if controller.generation.load(Ordering::SeqCst) != expected_gen {
        return Err(RemoteFfiError::Connect {
            detail: "connection attempt superseded by a newer disconnect or forget".into(),
        });
    }
    let machines_json = ok
        .core
        .view("machines".into(), None, None, None)
        .map(|v| v.body)
        .unwrap_or_default();
    let _ = controller
        .host_store()
        .merge_discovered_seats_json(&ok.seats_json);
    controller.install_link(Link {
        core: ok.core,
        endpoint: ok.endpoint,
        daemon: Some(ok.daemon.clone()),
        route_label: Some(ok.route_label.clone()),
        is_failover,
        _bridge: ok.bridge,
    });
    Ok(json!({
        "connected_daemon": ok.daemon,
        "is_failover": is_failover,
        "route_label": ok.route_label,
        "seats_json": ok.seats_json,
        "machines_json": machines_json,
    })
    .to_string())
}

fn lockdown_target_with_runner(
    controller: &RemoteSomewhereController,
    target_daemon: &str,
    signed: &SeatLockdownRequest,
    direct_try: impl Fn(&Core, &SeatLockdownRequest) -> Result<String, RemoteFfiError>,
    mut redial_try: impl FnMut(&str, &SeatLockdownRequest) -> Result<String, RemoteFfiError>,
) -> Result<String, RemoteFfiError> {
    let cached = controller.cached_core_for_daemon(target_daemon);
    if let Some(core) = cached {
        match direct_try(&core, signed) {
            Ok(body) => return Ok(body),
            Err(err @ RemoteFfiError::AuthRefused { .. }) => return Err(err),
            Err(err) if is_failover_eligible(&err) => {}
            Err(err) => return Err(err),
        }
    }
    redial_try(target_daemon, signed)
}

#[uniffi::export]
impl RemoteSomewhereController {
    /// Deterministic 8-character Crockford Base32 verification code (`XXXX-XXXX`) matching
    /// the desktop approval prompt.
    pub fn controller_short_code(&self) -> String {
        controller_short_code_from_spki_der(self.controller_key().spki_der())
    }

    /// One-shot import of legacy Android/iOS saved hosts JSON with validation and pin protection.
    pub fn import_legacy_hosts_json(
        &self,
        hosts_json: String,
        primary_daemon: Option<String>,
    ) -> Result<String, RemoteFfiError> {
        let store = self.host_store();
        let _ = store.import_legacy_json(&hosts_json, primary_daemon)?;
        Ok(self.saved_hosts_json())
    }

    /// Current host store + active connection metadata as JSON.
    pub fn saved_hosts_json(&self) -> String {
        let data = self.host_store().load();
        let (connected_daemon, is_failover, route_label) = self.active_link_meta();
        json!({
            "primary_daemon": data.primary_daemon,
            "connected_daemon": connected_daemon,
            "is_failover": is_failover,
            "route_label": route_label,
            "hosts": data.hosts,
        })
        .to_string()
    }

    /// Forgets one saved host and bumps the generation fence.
    pub fn forget_host(&self, daemon: String) -> Result<String, RemoteFfiError> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let target = daemon.trim();
        let _ = self.host_store().forget_host(target)?;
        if self.active_link_meta().0.as_deref() == Some(target) {
            self.clear_link();
        }
        Ok(self.saved_hosts_json())
    }

    /// Forgets every saved host, bumps the generation fence, and disconnects.
    pub fn forget_all_hosts(&self) -> Result<(), RemoteFfiError> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.clear_link();
        self.host_store().forget_all()
    }

    /// Connects primary-first, racing direct HTTPS addresses with a bounded 3 s timeout,
    /// failing over strictly on transport/connect errors (never `AuthRefused`).
    pub fn connect_with_failover(
        self: &Arc<Self>,
        iroh_only: bool,
    ) -> Result<String, RemoteFfiError> {
        let _guard = self
            .connect_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let data = self.host_store().load();
        let candidates = ordered_candidates(&data);
        connect_with_runner(
            self,
            data.primary_daemon.as_deref(),
            &candidates,
            expected_gen,
            iroh_only,
            |host, iroh_only| probe_host(self, host, iroh_only),
        )
    }

    /// Refreshes seats and machines on the current link; fails over once on transport errors
    /// only (never on `AuthRefused`).
    pub fn refresh_with_failover(
        self: &Arc<Self>,
        force_refresh: bool,
        iroh_only: bool,
    ) -> Result<String, RemoteFfiError> {
        let active = self.active_core_and_meta();
        if let Some(active) = active {
            let seats_res = if force_refresh {
                active.core.devices_seats_refresh_json()
            } else {
                active.core.devices_seats_json()
            };
            match seats_res.map_err(RemoteFfiError::from) {
                Ok(seats_json) => {
                    let machines_json = active
                        .core
                        .view("machines".into(), None, None, None)
                        .map(|v| v.body)
                        .unwrap_or_default();
                    let _ = self.host_store().merge_discovered_seats_json(&seats_json);
                    return Ok(json!({
                        "connected_daemon": active.daemon,
                        "is_failover": active.is_failover,
                        "route_label": active.route_label,
                        "seats_json": seats_json,
                        "machines_json": machines_json,
                    })
                    .to_string());
                }
                Err(err @ RemoteFfiError::AuthRefused { .. }) => return Err(err),
                Err(err) if is_failover_eligible(&err) => {}
                Err(err) => return Err(err),
            }
        }
        self.connect_with_failover(iroh_only)
    }

    /// Signs `sw-seat-access-request-v1` with the controller's P-256 key and posts it to
    /// `POST /v1/devices/seat/access-request`.
    pub fn request_peer_access_signed_json(
        &self,
        peer_daemon: String,
        label: String,
    ) -> Result<String, RemoteFfiError> {
        let peer = peer_daemon.trim();
        if peer.is_empty() {
            return Err(RemoteFfiError::Invalid {
                detail: "peer_daemon must not be empty".into(),
            });
        }
        let clean_label = {
            let l = label.trim();
            if l.is_empty() { "controller" } else { l }
        };
        let ts = self.now_s();
        let msg =
            seat_access_request_message(self.controller_key().key_id(), peer, clean_label, ts);
        let sig = self.controller_key().sign_b64(&msg)?;
        let body = json!({
            "peer": peer,
            "controller_key_id": self.controller_key().key_id(),
            "controller_spki_b64": self.controller_key().spki_b64(),
            "label": clean_label,
            "timestamp_unix_s": ts,
            "signature_b64": sig,
        })
        .to_string();
        Ok(self.core()?.devices_seat_access_request_json(body)?)
    }

    /// Priority out-of-band emergency lockdown targeting strictly `target_daemon`. Never waits
    /// on `connect_lock`, never fails over to another host, and redials `target_daemon` if the
    /// cached link is missing or dead.
    pub fn engage_lockdown_for_host_json(
        self: &Arc<Self>,
        target_daemon: String,
        iroh_only: bool,
    ) -> Result<String, RemoteFfiError> {
        let target = target_daemon.trim();
        if target.is_empty() {
            return Err(RemoteFfiError::Invalid {
                detail: "target_daemon must not be empty".into(),
            });
        }
        let signed = SeatLockdownRequest::sign(self.controller_key(), self.now_s())?;
        lockdown_target_with_runner(
            self,
            target,
            &signed,
            |core, req| Ok(core.devices_seat_lockdown_signed_json(req.clone())?),
            |daemon, req| {
                let data = self.host_store().load();
                let Some(host) = data.hosts.iter().find(|h| h.daemon == daemon) else {
                    return Err(RemoteFfiError::Invalid {
                        detail: format!("target daemon {daemon:?} is not in saved hosts"),
                    });
                };
                if !iroh_only && host.tls_pin.is_some() && !host.addrs.is_empty() {
                    let req = req.clone();
                    match race_direct_host(self, host, FAILOVER_CONNECT_TIMEOUT, move |core| {
                        Ok(core.devices_seat_lockdown_signed_json(req.clone())?)
                    }) {
                        Ok((_, _, _, body)) => return Ok(body),
                        Err(err @ RemoteFfiError::AuthRefused { .. }) => return Err(err),
                        Err(err) if host.iroh.is_none() => return Err(err),
                        Err(_) => {}
                    }
                }
                let Some(iroh_id) = host.iroh.as_deref() else {
                    return Err(RemoteFfiError::Connect {
                        detail: format!("host {daemon} has no reachable lockdown route"),
                    });
                };
                let (core, _, _bridge) = open_iroh_core(self, iroh_id, &host.relays)?;
                Ok(core.devices_seat_lockdown_signed_json(req.clone())?)
            },
        )
    }
}

pub(crate) fn host_store_for(dir: &std::path::Path) -> HostStore {
    HostStore::in_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::RemoteSomewhereController;
    use sw_client_core::seat_auth::SeatAuthError;

    fn make_ctrl() -> (Arc<RemoteSomewhereController>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctrl = RemoteSomewhereController::new_with_software_key(None).expect("controller");
        ctrl.set_store_dir(dir.path().display().to_string());
        (ctrl, dir)
    }

    #[test]
    fn error_classification_never_fails_over_on_auth_refused() {
        let auth = RemoteFfiError::from(sw_client_core::CoreError::Refused {
            status: 403,
            code: "decision-denied".into(),
            reason: Some("SW_CLIENT_DEVICE_REVOKED".into()),
            message: "revoked".into(),
            hint: None,
            body: "{}".into(),
        });
        assert!(matches!(auth, RemoteFfiError::AuthRefused { .. }));
        assert!(!is_failover_eligible(&auth));

        let unreach = RemoteFfiError::from(sw_client_core::CoreError::Unreachable {
            socket: "https://100.64.1.1:7443".into(),
            detail: "connection refused".into(),
        });
        assert!(matches!(unreach, RemoteFfiError::Transport { .. }));
        assert!(is_failover_eligible(&unreach));

        let _ = SeatAuthError::Invalid {
            detail: "check import".into(),
        };
    }

    #[test]
    fn connect_with_runner_refuses_to_fail_over_on_primary_auth_refused() {
        let (ctrl, _dir) = make_ctrl();
        let candidates = vec![
            SavedHost {
                daemon: "dmn_primary".into(),
                ..SavedHost::default()
            },
            SavedHost {
                daemon: "dmn_backup".into(),
                ..SavedHost::default()
            },
        ];
        let mut called = Vec::new();
        let err = connect_with_runner(
            &ctrl,
            Some("dmn_primary"),
            &candidates,
            ctrl.generation.load(Ordering::SeqCst),
            false,
            |host, _| {
                called.push(host.daemon.clone());
                Err(RemoteFfiError::AuthRefused {
                    reason: "SW_CLIENT_DEVICE_REVOKED".into(),
                    detail: "revoked on primary".into(),
                })
            },
        )
        .unwrap_err();
        assert!(matches!(err, RemoteFfiError::AuthRefused { .. }));
        assert_eq!(called, vec!["dmn_primary"]);
    }

    #[test]
    fn lockdown_runner_targets_strictly_target_daemon_and_redials_on_transport_error() {
        let (ctrl, _dir) = make_ctrl();
        let signed = SeatLockdownRequest::sign(ctrl.controller_key(), 1_796_840_000).unwrap();
        let mut redialed = Vec::new();
        let out = lockdown_target_with_runner(
            &ctrl,
            "dmn_target",
            &signed,
            |_, _| unreachable!("no cached core"),
            |daemon, _| {
                redialed.push(daemon.to_owned());
                Ok(r#"{"locked":true}"#.into())
            },
        )
        .expect("lockdown succeeds");
        assert_eq!(out, r#"{"locked":true}"#);
        assert_eq!(redialed, vec!["dmn_target"]);
    }

    #[test]
    fn connect_with_runner_fails_over_on_transport_error_and_respects_generation_fence() {
        let (ctrl, dir) = make_ctrl();
        let sock = dir.path().join("unused.sock");
        let cfg = sw_client_core::default_config(
            sock.display().to_string(),
            dir.path().join("c.db").display().to_string(),
            "failover-test".into(),
        );
        let dummy_core = sw_client_core::Core::new(cfg).expect("dummy core");
        let candidates = vec![
            SavedHost {
                daemon: "dmn_primary".into(),
                ..SavedHost::default()
            },
            SavedHost {
                daemon: "dmn_backup".into(),
                ..SavedHost::default()
            },
        ];
        let mut called = Vec::new();
        let expected_gen = ctrl.generation.load(Ordering::SeqCst);
        let out = connect_with_runner(
            &ctrl,
            Some("dmn_primary"),
            &candidates,
            expected_gen,
            false,
            |host, _| {
                called.push(host.daemon.clone());
                if host.daemon == "dmn_primary" {
                    Err(RemoteFfiError::Transport {
                        detail: "primary sleeping".into(),
                    })
                } else {
                    Ok(ProbeSuccess {
                        daemon: host.daemon.clone(),
                        core: Arc::clone(&dummy_core),
                        endpoint: "https://100.64.1.2:7443".into(),
                        bridge: None,
                        route_label: "direct:100.64.1.2:7443".into(),
                        seats_json:
                            r#"{"local":{"daemon":"dmn_backup","is_self":true},"peers":[]}"#.into(),
                    })
                }
            },
        )
        .expect("failover succeeds");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(parsed["connected_daemon"], json!("dmn_backup"));
        assert_eq!(parsed["is_failover"], json!(true));
        assert_eq!(called, vec!["dmn_primary", "dmn_backup"]);

        // Stale generation fence rejects installation after disconnect/forget.
        ctrl.generation.fetch_add(1, Ordering::SeqCst);
        let fenced = connect_with_runner(
            &ctrl,
            Some("dmn_backup"),
            &candidates[1..],
            expected_gen,
            false,
            |host, _| {
                Ok(ProbeSuccess {
                    daemon: host.daemon.clone(),
                    core: Arc::clone(&dummy_core),
                    endpoint: "https://100.64.1.2:7443".into(),
                    bridge: None,
                    route_label: "direct:100.64.1.2:7443".into(),
                    seats_json: "{}".into(),
                })
            },
        )
        .unwrap_err();
        assert!(matches!(fenced, RemoteFfiError::Connect { .. }));
    }

    #[test]
    fn signed_access_request_posts_verifiable_signature_over_wire() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let (ctrl, dir) = make_ctrl();
        let sock = dir.path().join("mock.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = format!(
                r#"{{"contract_version":{},"status":"pending"}}"#,
                sw_client_core::session::CONTRACT_VERSION
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            req
        });
        let cfg = sw_client_core::default_config(
            sock.display().to_string(),
            dir.path().join("s.db").display().to_string(),
            "signed-req-test".into(),
        );
        let core = sw_client_core::Core::new(cfg).expect("core");
        ctrl.install_link(Link {
            core,
            endpoint: sock.display().to_string(),
            daemon: Some("dmn_relay".into()),
            route_label: Some("unix".into()),
            is_failover: false,
            _bridge: None,
        });
        let resp = ctrl
            .request_peer_access_signed_json("dmn_target".into(), "Field Phone".into())
            .expect("signed request");
        assert!(resp.contains("pending"));
        let raw_http = server.join().expect("server");
        let (_, body) = raw_http.split_once("\r\n\r\n").expect("http body");
        let payload: serde_json::Value = serde_json::from_str(body).expect("json body");
        let key_id = payload["controller_key_id"].as_str().expect("key_id");
        let spki = payload["controller_spki_b64"].as_str().expect("spki");
        let label = payload["label"].as_str().expect("label");
        let ts = payload["timestamp_unix_s"].as_i64().expect("ts");
        let sig = payload["signature_b64"].as_str().expect("sig");
        assert_eq!(label, "Field Phone");
        let msg = seat_access_request_message(key_id, "dmn_target", label, ts);
        sw_client_core::seat_auth::verify_b64(key_id, spki, &msg, sig)
            .expect("signature must verify");
    }
}
