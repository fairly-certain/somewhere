//! Composition-root Plugged-In device-seat coordinator (`swd/src/serve/devices.rs`).
//!
//! Bridges:
//! - Local user-session `plugged-in-agent` over its peer-UID-verified Unix socket (`seat.sock`)
//! - `sw-federation`'s [`PeerSeatBackend`] (`/v1/peers/seat/*` over Tailscale HTTPS)
//! - `sw-transport`'s [`DeviceSeats`] (`/v1/devices/*` over `swd`'s local Unix socket)
//!
//! `swd` remains a pure control plane: zero input or QUIC traffic ever passes through `swd`.
//! The KVM seat's direction is settled by [`arb::DirectionArbiter`], whose lock is never held
//! across an `.await`, so two hosts racing `A → B` against `B → A` cannot deadlock.

pub(super) mod agent_status;
pub(super) mod arb;
pub(super) mod route;
// The OS pre-sleep hook lives beside this file, `serve/presleep.rs`, and is declared here so
// the composition root's `serve.rs` stays within its Rule 12 ceiling.
#[path = "presleep.rs"]
pub(super) mod presleep;
pub(super) mod sanitize;
pub(super) mod sanitize_self;
mod screen_cleanup;
pub(super) use screen_cleanup::{SCREEN_CLEANUP_TIMEOUT, retry_screen_cleanups};
pub(super) mod seat_access_request;
pub(super) mod seat_admin;
pub(super) mod seat_authz;
pub(super) mod seat_enrolment;
pub(super) mod seat_iroh;
pub(super) mod seat_model;
pub(super) mod seat_store;
#[cfg(test)]
pub(super) mod seat_tests;
#[cfg(test)]
mod seat_tests_discovery;
#[cfg(test)]
mod seat_tests_enrolment;
#[cfg(test)]
mod seat_tests_federated;
#[cfg(test)]
mod seat_tests_flows;
#[cfg(test)]
mod seat_tests_grants;
#[cfg(test)]
mod seat_tests_shift_left;
pub(super) mod status;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::Clock;
use sw_federation::{Federation, PeerSeatBackend, PeerSeatCaller};
use sw_kernel::{EffectError, EffectFuture};
use sw_transport::seat_wire::SeatAdminOp;
use sw_transport::{DeviceSeats, ScreenReplaceParams, ScreenStartParams, SeatAttachment};
use tokio::sync::Mutex as AsyncMutex;

use super::devices_agent::{
    HostedScreenLink, ViewedScreenLink, call_local_agent, call_local_agent_at,
    derive_modifier_policy, generate_session_id, locked, normalize_edge, os_permissions_of,
    peer_display_name, sanitize_remote_descriptor, select_enrolled_peer, summarize_descriptor,
};

const PEER_STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const PEER_STATUS_CACHE_TTL: Duration = Duration::from_secs(6);
const MAX_CONCURRENT_PEER_PROBES: usize = 4;

use arb::stop_local_session;

#[derive(Debug)]
pub(super) struct Coordinator {
    pub(super) federation: Arc<Federation>,
    pub(super) clock: Arc<dyn Clock>,
    edges: sw_store::Guarded<BTreeMap<String, String>>,
    arbiter: arb::DirectionArbiter,
    remediation_policy: route::RemediationPolicy,
    /// The screen sessions this host shows to other devices, one per viewing device.
    pub(super) hosted_screens: Arc<Mutex<Vec<HostedScreenLink>>>,
    pub(super) host_rollbacks: Mutex<tokio::task::JoinSet<()>>,
    pub(super) host_stop_retries: Arc<Mutex<std::collections::BTreeSet<u64>>>,
    /// The remote screens viewed through this daemon: at most one for the local owner and one
    /// for each enrolled client device.
    pub(super) viewed_screens: Mutex<Vec<ViewedScreenLink>>,
    pub(super) pending_screen_cleanups: Mutex<Vec<ViewedScreenLink>>,
    pub(super) cleanup_notify: tokio::sync::Notify,
    pub(super) usb_bridges: super::devices_screen::UsbBridgeRegistry,
    next_screen_gen: AtomicU64,
    pub(super) peer_cache: Mutex<BTreeMap<String, (u64, u64, i64, Value)>>,
    pub(super) peer_cache_epoch: AtomicU64,
    pub(super) peer_cache_seq: AtomicU64,
    pub(super) screen_host_lock: Arc<AsyncMutex<()>>,
    pub(super) screen_view_lock: AsyncMutex<()>,
    pub(super) seat_socket_override: Option<PathBuf>,
    /// Target-local seat access grants, the request nonce cache and the sovereign relays.
    pub(crate) seat: seat_authz::SeatGate,
}

impl Coordinator {
    pub(super) fn new(federation: Arc<Federation>, home: &Path, clock: Arc<dyn Clock>) -> Self {
        let edges_path = home.join("device_edges.json");
        let grants_path = home.join("device_grants.json");
        let edges = sw_store::Guarded::load_or_default(
            edges_path.clone(),
            |m| serde_json::to_vec_pretty(m).map_err(|e| e.to_string()),
            |b| serde_json::from_slice(b).map_err(|e| e.to_string()),
        )
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "devices: could not load edges; starting empty");
            sw_store::Guarded::new(edges_path, BTreeMap::new(), |m| {
                serde_json::to_vec_pretty(m).map_err(|e| e.to_string())
            })
        });
        let now = clock.now().as_second();
        let store =
            seat_store::SeatGrantStore::open(&home.join("swd.seat-grants.db"), &grants_path, now);
        let next_epoch = store
            .hosted()
            .unwrap_or_default()
            .iter()
            .map(|h| h.generation.saturating_add(1))
            .max()
            .unwrap_or(1);
        let pending = store.pending_screen_cleanups().unwrap_or_else(|error| {
            tracing::warn!(error = %error.message, "seat.screen: could not restore pending stops");
            Vec::new()
        });
        let seat = seat_authz::SeatGate::new(store, seat_model::relay_descriptor_from_env());
        Self {
            federation,
            clock,
            edges,
            arbiter: arb::DirectionArbiter::new(),
            remediation_policy: route::RemediationPolicy::from_env(),
            hosted_screens: Arc::default(),
            host_rollbacks: Mutex::default(),
            host_stop_retries: Arc::default(),
            viewed_screens: Mutex::default(),
            pending_screen_cleanups: Mutex::new(pending),
            cleanup_notify: tokio::sync::Notify::new(),
            usb_bridges: super::devices_screen::UsbBridgeRegistry::new(),
            next_screen_gen: AtomicU64::new(next_epoch),
            peer_cache: Mutex::new(BTreeMap::new()),
            peer_cache_epoch: AtomicU64::new(0),
            peer_cache_seq: AtomicU64::new(0),
            screen_host_lock: Arc::default(),
            screen_view_lock: AsyncMutex::new(()),
            seat_socket_override: None,
            seat,
        }
    }

    #[cfg(test)]
    pub(super) fn with_seat_socket(mut self, path: PathBuf) -> Self {
        self.seat_socket_override = Some(path);
        self
    }

    pub(super) async fn call_agent(&self, req: &Value) -> Result<Value, EffectError> {
        call_local_agent_at(self.seat_socket_override.as_deref(), req).await
    }

    pub(super) fn next_screen_generation(&self) -> u64 {
        self.next_screen_gen.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn own_daemon_id_str(&self) -> String {
        self.federation
            .own_daemon_id()
            .map_or_else(crate::config::short_host_name, |id| id.to_string())
    }

    fn cached_peer_os(&self, daemon_id: &str) -> Option<String> {
        let guard = locked(&self.peer_cache);
        guard
            .get(daemon_id)
            .and_then(|(_, _, _, val)| val.get("os").and_then(Value::as_str).map(str::to_owned))
    }

    fn remembered_edge(&self, peer_id: &str) -> String {
        self.edges.read(|map| {
            map.get(peer_id)
                .cloned()
                .unwrap_or_else(|| "left".to_owned())
        })
    }

    fn save_edge(&self, peer_id: &str, edge: &str) -> Result<(), sw_store::GuardedError> {
        self.edges.mutate(|map| {
            drop(map.insert(peer_id.to_owned(), edge.to_owned()));
        })
    }

    /// Mac → Mac keeps physical modifiers while Mac → Linux swaps Cmd/Ctrl.
    async fn modifier_policy_for(&self, daemon: &str) -> &'static str {
        let remote_os = match self.cached_peer_os(daemon) {
            Some(os) if os != "unknown" => Some(os),
            _ => tokio::time::timeout(
                PEER_STATUS_TIMEOUT,
                self.federation.peer_seat_status(daemon),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|s| s.get("os").and_then(Value::as_str).map(str::to_owned)),
        };
        derive_modifier_policy(std::env::consts::OS, remote_os.as_deref())
    }
}

impl PeerSeatBackend for Coordinator {
    fn seat_status(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let mut summary = match self.call_agent(&json!({ "op": "status" })).await {
                Ok(resp) => {
                    let desc = resp.get("descriptor").unwrap_or(&resp);
                    summarize_descriptor(desc)
                }
                Err(err) if err.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => {
                    let kind =
                        agent_status::probe_local_unavailable(self.seat_socket_override.as_deref());
                    agent_status::unavailable_seat_summary(kind)
                }
                Err(err) => return Err(err),
            };
            self.attach_seat_status_discovery(&mut summary).await;
            Ok(summary)
        })
    }

    fn accept_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        self.accept_offer_with_switch(caller, offer, modifier_policy, false)
    }

    fn accept_offer_with_switch(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
        switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.accept_kvm_offer(caller, offer, modifier_policy, switch_direction))
    }

    fn stop_session(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if !self.is_authorized_caller(&caller) {
                return Err(seat_model::grant_required(
                    &format!("peer daemon {}", caller.peer.daemon),
                    seat_model::HOST_SEAT,
                ));
            }
            // Fenced by owner and session: a late stop from a losing session changes nothing.
            self.arbiter.validate_and_clear_inbound_stop(
                &caller.peer.daemon,
                &caller.peer.node,
                &session_id,
            )?;
            call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await
        })
    }

    fn accept_screen_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.accept_screen_offer_impl(caller, offer))
    }

    fn stop_screen_session(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.stop_screen_session_impl(caller, session_id))
    }

    fn replace_screen_session(
        &self,
        caller: PeerSeatCaller,
        request: Value,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.accept_screen_replace_impl(caller, request))
    }

    fn receive_access_request(
        &self,
        caller: PeerSeatCaller,
        req: sw_federation::PeerSeatAccessRequest,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move { self.receive_access_request_impl(caller, req) })
    }
}

impl Coordinator {
    pub(super) async fn render_seats(
        &self,
        snapshot: status::Snapshot,
        caller_device_key: Option<String>,
    ) -> Value {
        let remote_client = caller_device_key.is_some();
        let own_daemon = self.own_daemon_id_str();
        let host_name = crate::config::short_host_name();
        let local_direct_route = self.local_direct_route().await;
        let mut local = match &snapshot.local {
            Ok(descriptor) => {
                let summary = summarize_descriptor(descriptor);
                let display_name = descriptor
                    .get("host_label")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| host_name.clone(), str::to_owned);
                let safe_descriptor = if remote_client {
                    sanitize_remote_descriptor(descriptor)
                } else {
                    descriptor.clone()
                };
                let mut obj = json!({
                    "daemon": own_daemon,
                    "display_name": display_name,
                    "peer": "local",
                    "is_self": true,
                    "agent_running": true,
                    "readiness": summary.get("readiness").cloned().unwrap_or_else(|| json!("unavailable")),
                    "os": summary.get("os").cloned().unwrap_or_else(|| json!(std::env::consts::OS)),
                    "form_factor": summary.get("form_factor").cloned().unwrap_or_else(|| json!("desktop")),
                    "roles": summary.get("roles").cloned().unwrap_or_else(|| json!([])),
                    "descriptor": safe_descriptor,
                    "direct_route": local_direct_route,
                });
                if let (Some(perms), Some(map)) =
                    (os_permissions_of(descriptor), obj.as_object_mut())
                {
                    drop(map.insert("os_permissions".to_owned(), perms.clone()));
                }
                if let (Some(sources), Some(map)) = (
                    summary.get("sources").filter(|v| v.is_array()),
                    obj.as_object_mut(),
                ) {
                    drop(map.insert("sources".to_owned(), sources.clone()));
                }
                obj
            }
            Err(error) => json!({
                "daemon": own_daemon,
                "display_name": host_name,
                "peer": "local",
                "is_self": true,
                "agent_running": false,
                "readiness": agent_status::readiness_for_local_error(error),
                "os": std::env::consts::OS,
                "form_factor": "desktop",
                "roles": [],
                "error": error,
                "direct_route": local_direct_route,
            }),
        };
        let descriptor = snapshot.local.as_ref().ok();
        let mut peers: Vec<Value> = snapshot
            .peers
            .into_iter()
            .map(|(peer, mut row)| {
                let active_ip = route::active_session_peer_ip(descriptor, &peer.daemon);
                let path =
                    route::classify_peer_route(snapshot.tailscale.as_ref(), &peer, active_ip);
                route::attach_route_truth(&mut row, &path, self.remediation_policy);
                row
            })
            .collect();
        let mut out = json!({
            "seat_locked_down": self.seat.store.is_locked_down(),
            "relay_descriptor": self.seat.relay,
        });
        self.project_seats_for_caller(
            &mut local,
            &mut peers,
            caller_device_key.as_deref(),
            &mut out,
        );
        if let Some(obj) = out.as_object_mut() {
            let _ = obj.insert("local".to_owned(), local);
            let _ = obj.insert("peers".to_owned(), Value::Array(peers));
        }
        if let Some(err_msg) = snapshot.peers_error
            && let Some(obj) = out.as_object_mut()
        {
            let _ = obj.insert("peers_error".to_owned(), json!(err_msg));
        }
        out
    }
}

impl DeviceSeats for Coordinator {
    fn seats(
        &self,
        caller_device_key: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        self.seats_with_refresh(caller_device_key, false)
    }

    fn seats_with_refresh(
        &self,
        caller_device_key: Option<String>,
        refresh: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let snapshot = self.snapshot_with_refresh(refresh).await;
            Ok(self.render_seats(snapshot, caller_device_key).await)
        })
    }

    fn share(
        &self,
        peer_query: String,
        edge: String,
        enable_clipboard: bool,
        switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let edge = normalize_edge(&edge)?;
            let remote_peers = self.federation.enrolled_remote_peers().await?;
            let target = select_enrolled_peer(remote_peers, &peer_query)?;
            let modifier_policy = self.modifier_policy_for(&target.daemon).await;
            let peer_label = peer_display_name(&target);
            let session_id = generate_session_id("seat-");

            // Reserve the seat before any agent or peer I/O; no lock is held past this call.
            let own_id = self.own_daemon_id_str();
            let res = self
                .arbiter
                .reserve_outbound(
                    &own_id,
                    &target.daemon,
                    &target.node,
                    session_id.clone(),
                    switch_direction,
                )
                .map_err(arb::ReverseControlConflict::into_effect_error)?;
            // Cleanly stop a displaced link so no previously armed receiver is orphaned.
            if let Some(prev) = &res.preempted_local {
                stop_local_session(&prev.session_id).await;
                let _ = self
                    .federation
                    .peer_seat_stop(&prev.peer_daemon, Some(&prev.session_id))
                    .await;
            }

            let prepare = json!({
                "op": "prepare_sender",
                "session_id": session_id,
                "peer_daemon_id": target.daemon,
                "peer_label": peer_label,
                "trigger_edge": edge,
                "enable_clipboard": enable_clipboard,
            });
            let commit = match self
                .offer_and_commit(&target, prepare, modifier_policy, switch_direction)
                .await
            {
                Ok(commit) => commit,
                Err((offered, err)) => {
                    let remote = offered.then_some(target.daemon.as_str());
                    self.abort_outbound(remote, &session_id, res.generation)
                        .await;
                    return Err(err);
                }
            };
            if !self.arbiter.commit(res.generation, &session_id) {
                // Preempted while the RPC was in flight: undo ours, leave the winner alone.
                let _ = self
                    .federation
                    .peer_seat_stop(&target.daemon, Some(&session_id))
                    .await;
                stop_local_session(&session_id).await;
                return Err(self.arbiter.superseded_error(&session_id));
            }

            if let Err(error) = self.save_edge(&target.daemon, edge) {
                tracing::error!(peer = %target.daemon, edge, %error, "devices: failed to persist edge");
            }
            self.invalidate_peer_cache(&target.daemon);
            let connected = commit
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let message = commit
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Mouse & keyboard sharing armed")
                .to_owned();

            Ok(json!({
                "message": message,
                "connected": connected,
                "session_id": session_id,
                "peer": target.daemon,
                "peer_label": peer_label,
                "edge": edge,
            }))
        })
    }

    fn stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let remembered = self.arbiter.snapshot();
            let local_res = call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await;
            let target_peer = peer.or_else(|| remembered.as_ref().map(|l| l.peer_daemon.clone()));
            let target_sess =
                session_id.or_else(|| remembered.as_ref().map(|l| l.session_id.clone()));
            // Being controlled ends once the local agent stops it; the controller's own
            // arbiter refuses a stop from the controlled side, so none is sent.
            let inbound = remembered.as_ref().is_some_and(|l| {
                l.direction == arb::SeatDirection::Inbound
                    && target_sess.as_deref() == Some(l.session_id.as_str())
                    && target_peer.as_deref() == Some(l.peer_daemon.as_str())
            });
            if inbound
                && local_res.is_ok()
                && let Some(sid) = &target_sess
            {
                let _ = self.arbiter.clear_if_session(sid);
            }

            let mut remote_err: Option<String> = None;
            if let Some(ref remote_id) = target_peer {
                self.invalidate_peer_cache(remote_id);
                if !inbound && let Some(ref sid) = target_sess {
                    match self
                        .federation
                        .peer_seat_stop(remote_id, Some(sid.as_str()))
                        .await
                    {
                        Ok(_) => {
                            let _ = self.arbiter.clear_if_session(sid);
                        }
                        Err(e) => remote_err = Some(e.message),
                    }
                }
            }

            let local_msg = match local_res {
                Ok(resp) => resp
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Mouse & keyboard sharing stopped")
                    .to_owned(),
                Err(e) if !inbound && remote_err.is_none() && target_peer.is_some() => {
                    format!(
                        "Stopped remote peer (local agent unavailable: {})",
                        e.message
                    )
                }
                Err(e) => return Err(e),
            };
            let message = match remote_err {
                Some(re) => format!("{local_msg} (remote cleanup pending: {re})"),
                None => local_msg,
            };
            Ok(json!({ "message": message }))
        })
    }

    fn focus(&self, remote: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            call_local_agent(&json!({
                "op": "request_focus",
                "remote": remote,
            }))
            .await
        })
    }

    fn permission(&self, kind: String) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if kind == "reveal" {
                return call_local_agent(&json!({ "op": "reveal_agent_in_finder" })).await;
            }
            call_local_agent(&json!({
                "op": "request_permission",
                "kind": kind,
            }))
            .await
        })
    }

    fn screen_start(
        &self,
        params: ScreenStartParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.screen_start_impl(params))
    }

    fn screen_stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
        caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.screen_stop_impl(peer, session_id, caller_client_device_id))
    }

    fn screen_replace(
        &self,
        params: ScreenReplaceParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.screen_replace_impl(params))
    }

    fn revoke_client_device(&self, device_id: String) -> EffectFuture<'_, Result<(), EffectError>> {
        Box::pin(async move { self.revoke_client_device_screens(&device_id).await })
    }

    fn status(&self, delegated: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.status_impl(delegated))
    }

    fn presleep(
        &self,
        action: String,
        reason: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.presleep_impl(action, reason))
    }

    fn seat_admin(&self, op: SeatAdminOp) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.seat_admin_impl(op))
    }

    fn controller_spki(&self, key_id: &str) -> Option<String> {
        self.seat.store.spki_for(key_id)
    }

    fn attach(&self, attachment: SeatAttachment) {
        match attachment {
            SeatAttachment::ClientDevices(devices, owner) => {
                if self
                    .seat
                    .client_devices
                    .set((devices.clone(), owner))
                    .is_ok()
                {
                    self.on_client_devices_attached(devices);
                }
            }
            SeatAttachment::IrohEndpoint(id) => {
                let _ = self.seat.iroh_endpoint.set(id);
            }
        }
    }
}

pub(super) fn adapter(
    federation: Arc<Federation>,
    home: &Path,
    clock: Arc<dyn Clock>,
) -> Arc<Coordinator> {
    let coordinator = Arc::new(Coordinator::new(federation.clone(), home, clock));
    federation.set_seat_backend(coordinator.clone());
    coordinator
}

#[cfg(test)]
mod edges_tests {
    use super::*;

    fn decode_edges(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }

    #[test]
    fn save_edge_surfaces_write_error_and_leaves_in_memory_state_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (coord, _clock) = seat_tests::coordinator(dir.path());
        coord
            .save_edge("dmn_peer", "top")
            .expect("initial edge write succeeds");
        assert_eq!(coord.remembered_edge("dmn_peer"), "top");

        // Block durable::replace's temp file with a non-empty directory so the real OS write
        // fails loudly even when running as root.
        let tmp_blocker = dir.path().join("device_edges.json.tmp");
        std::fs::create_dir_all(tmp_blocker.join("keep")).expect("create blocker dir");
        let err = coord
            .save_edge("dmn_peer", "bottom")
            .expect_err("blocked durable::replace must surface an error");
        assert!(
            matches!(err, sw_store::GuardedError::Persist { .. }),
            "{err:?}"
        );
        assert_eq!(
            coord.remembered_edge("dmn_peer"),
            "top",
            "in-memory edge must NOT diverge from disk when save_edge fails"
        );
        let on_disk: BTreeMap<String, String> =
            decode_edges(&std::fs::read(dir.path().join("device_edges.json")).expect("read"))
                .expect("decode");
        assert_eq!(on_disk.get("dmn_peer").map(String::as_str), Some("top"));

        // Removing the blocker allows subsequent saves to succeed and persist.
        std::fs::remove_dir_all(&tmp_blocker).expect("remove blocker");
        coord
            .save_edge("dmn_peer", "right")
            .expect("edge write recovers");
        assert_eq!(coord.remembered_edge("dmn_peer"), "right");
        let on_disk: BTreeMap<String, String> =
            decode_edges(&std::fs::read(dir.path().join("device_edges.json")).expect("read"))
                .expect("decode");
        assert_eq!(on_disk.get("dmn_peer").map(String::as_str), Some("right"));
    }
}
