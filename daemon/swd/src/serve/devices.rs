//! Composition-root Plugged-In device-seat coordinator (`swd/src/serve/devices.rs`).
//!
//! Bridges:
//! - Local user-session `plugged-in-agent` over its peer-UID-verified Unix socket (`seat.sock`)
//! - `sw-federation`'s [`PeerSeatBackend`] (`/v1/peers/seat/*` over Tailscale HTTPS)
//! - `sw-transport`'s [`DeviceSeats`] (`/v1/devices/*` over `swd`'s local Unix socket)
//!
//! `swd` remains a pure control plane: zero input or QUIC traffic ever passes through `swd`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::join_all;
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_federation::{Federation, PeerSeatBackend, PeerSeatCaller};
use sw_kernel::{Code, EffectError, EffectFuture};
use sw_transport::DeviceSeats;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::Instant;

use super::devices_agent::{
    HostedScreenLink, ViewedScreenLink, call_local_agent, derive_modifier_policy, fail,
    generate_session_id, normalize_edge, peer_display_name, peer_status_row,
    sanitize_answer_candidates, select_enrolled_peer, summarize_descriptor,
};

const PEER_STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const PEER_STATUS_CACHE_TTL: Duration = Duration::from_secs(6);
const MAX_CONCURRENT_PEER_PROBES: usize = 4;

#[derive(Debug, Clone)]
pub(super) struct ActivePeerLink {
    pub(super) daemon: String,
    pub(super) node: String,
    pub(super) session_id: String,
}

#[derive(Debug)]
pub(super) struct Coordinator {
    pub(super) federation: Arc<Federation>,
    pub(super) clock: Arc<dyn Clock>,
    edges_path: PathBuf,
    pub(super) grants_path: PathBuf,
    edges: Mutex<BTreeMap<String, String>>,
    active_remote: Mutex<Option<ActivePeerLink>>,
    pub(super) active_hosted_screen: Mutex<Option<HostedScreenLink>>,
    pub(super) active_viewed_screen: Mutex<Option<ViewedScreenLink>>,
    pub(super) pending_screen_cleanups: Mutex<Vec<ViewedScreenLink>>,
    next_screen_gen: AtomicU64,
    peer_cache: Mutex<BTreeMap<String, (Instant, Value)>>,
    op_lock: AsyncMutex<()>,
    pub(super) screen_host_lock: AsyncMutex<()>,
    pub(super) screen_view_lock: AsyncMutex<()>,
}

impl Coordinator {
    pub(super) fn new(federation: Arc<Federation>, home: &Path, clock: Arc<dyn Clock>) -> Self {
        let edges_path = home.join("device_edges.json");
        let grants_path = home.join("device_grants.json");
        let edges = std::fs::read_to_string(&edges_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default();
        Self {
            federation,
            clock,
            edges_path,
            grants_path,
            edges: Mutex::new(edges),
            active_remote: Mutex::new(None),
            active_hosted_screen: Mutex::new(None),
            active_viewed_screen: Mutex::new(None),
            pending_screen_cleanups: Mutex::new(Vec::new()),
            next_screen_gen: AtomicU64::new(1),
            peer_cache: Mutex::new(BTreeMap::new()),
            op_lock: AsyncMutex::new(()),
            screen_host_lock: AsyncMutex::new(()),
            screen_view_lock: AsyncMutex::new(()),
        }
    }

    pub(super) fn next_screen_generation(&self) -> u64 {
        self.next_screen_gen.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn invalidate_peer_cache(&self, daemon_id: &str) {
        let _ = self
            .peer_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(daemon_id);
    }

    fn cached_peer_os(&self, daemon_id: &str) -> Option<String> {
        let guard = self
            .peer_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(daemon_id)
            .and_then(|(_, val)| val.get("os").and_then(Value::as_str).map(str::to_owned))
    }

    fn remembered_edge(&self, peer_id: &str) -> String {
        self.edges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
            .unwrap_or_else(|| "left".to_owned())
    }

    fn save_edge(&self, peer_id: &str, edge: &str) {
        let snapshot = {
            let mut map = self
                .edges
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            drop(map.insert(peer_id.to_owned(), edge.to_owned()));
            map.clone()
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) {
            drop(sw_store::durable::replace(&self.edges_path, &bytes));
        }
    }

    fn has_explicit_grant(&self, daemon_id: &str) -> bool {
        std::fs::read_to_string(&self.grants_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .is_some_and(|list| list.iter().any(|id| id == daemon_id))
    }

    pub(super) fn is_authorized_caller(&self, caller: &PeerSeatCaller) -> bool {
        if let (Some(remote_login), Some(local_login)) = (
            caller.caller_login.as_deref(),
            caller.local_login.as_deref(),
        ) && !remote_login.is_empty()
            && remote_login.eq_ignore_ascii_case(local_login)
        {
            return true;
        }
        self.has_explicit_grant(&caller.peer.daemon)
    }
}

impl PeerSeatBackend for Coordinator {
    fn seat_status(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let resp = call_local_agent(&json!({ "op": "status" })).await?;
            let desc = resp.get("descriptor").unwrap_or(&resp);
            Ok(summarize_descriptor(desc))
        })
    }

    fn accept_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if !self.is_authorized_caller(&caller) {
                let label = peer_display_name(&caller.peer);
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_DEVICE_GRANT_REQUIRED",
                    format!(
                        "peer {label} ({}) is not under the same Tailscale login and has no explicit input-control grant in {}",
                        caller.peer.daemon,
                        self.grants_path.display()
                    ),
                ));
            }
            let session_id = offer
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    fail(
                        Code::Failed,
                        "SW_INTENT_ARGUMENTS",
                        "offer is missing non-empty session_id",
                    )
                })?
                .to_owned();
            let resp = call_local_agent(&json!({
                "op": "accept_offer",
                "offer": offer,
                "peer_daemon_id": caller.peer.daemon,
                "modifier_policy": modifier_policy,
            }))
            .await?;
            let answer = resp.get("answer").cloned().unwrap_or(resp);
            if answer.get("readiness").and_then(Value::as_str) == Some("ready") {
                let mut active = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *active = Some(ActivePeerLink {
                    daemon: caller.peer.daemon,
                    node: caller.peer.node,
                    session_id,
                });
            }
            Ok(answer)
        })
    }

    fn stop_session(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            if !self.is_authorized_caller(&caller) {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_DEVICE_GRANT_REQUIRED",
                    format!(
                        "peer {} is not authorized to stop this seat",
                        caller.peer.daemon
                    ),
                ));
            }
            let matches_owner = {
                let guard = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.as_ref().is_some_and(|link| {
                    link.daemon == caller.peer.daemon
                        && link.node == caller.peer.node
                        && link.session_id == session_id
                })
            };
            if !matches_owner {
                return Err(fail(
                    Code::DecisionDenied,
                    "SW_DEVICE_STOP_FORBIDDEN",
                    format!(
                        "peer {} does not own active seat session {session_id}",
                        caller.peer.daemon
                    ),
                ));
            }
            let resp = call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await?;
            {
                let mut guard = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard
                    .as_ref()
                    .is_some_and(|link| link.session_id == session_id)
                {
                    *guard = None;
                }
            }
            Ok(resp)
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
}

impl DeviceSeats for Coordinator {
    fn seats(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let local = match call_local_agent(&json!({ "op": "status" })).await {
                Ok(resp) => json!({
                    "agent_running": true,
                    "descriptor": resp.get("descriptor").cloned().unwrap_or(resp),
                }),
                Err(err) => json!({
                    "agent_running": false,
                    "error": err.message,
                }),
            };

            let (remote_peers, peers_error) = match self.federation.enrolled_remote_peers().await {
                Ok(list) => (list, None),
                Err(err) => (Vec::new(), Some(err.message)),
            };

            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PEER_PROBES));
            #[allow(clippy::disallowed_methods)] // composition-root ephemeral peer-probe cache TTL
            let now = Instant::now();
            let probes = remote_peers.into_iter().map(|peer| {
                let fed = self.federation.clone();
                let remembered_edge = self.remembered_edge(&peer.daemon);
                let sem = Arc::clone(&sem);
                let cached = {
                    let guard = self
                        .peer_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.get(&peer.daemon).and_then(|(ts, val)| {
                        if now.duration_since(*ts) < PEER_STATUS_CACHE_TTL {
                            Some(val.clone())
                        } else {
                            None
                        }
                    })
                };
                async move {
                    let display_name = peer_display_name(&peer);
                    let daemon_id = peer.daemon.clone();
                    if let Some(mut cached_row) = cached {
                        if let Some(obj) = cached_row.as_object_mut() {
                            let _ =
                                obj.insert("remembered_edge".to_owned(), json!(remembered_edge));
                        }
                        return (daemon_id, None, cached_row);
                    }
                    let _permit = sem.acquire_owned().await.ok();
                    let probe = tokio::time::timeout(
                        PEER_STATUS_TIMEOUT,
                        fed.peer_seat_status(&peer.daemon),
                    )
                    .await;
                    let row = peer_status_row(&peer.daemon, &display_name, &remembered_edge, probe);
                    (daemon_id, Some(row.clone()), row)
                }
            });
            let results = join_all(probes).await;
            let mut peers = Vec::with_capacity(results.len());
            {
                let mut cache = self
                    .peer_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                #[allow(clippy::disallowed_methods)]
                // composition-root ephemeral peer-probe cache TTL
                let stamp = Instant::now();
                for (daemon_id, fresh, row) in results {
                    if let Some(val) = fresh {
                        let _ = cache.insert(daemon_id, (stamp, val));
                    }
                    peers.push(row);
                }
            }

            let mut out = json!({
                "local": local,
                "peers": peers,
            });
            if let Some(err_msg) = peers_error
                && let Some(obj) = out.as_object_mut()
            {
                let _ = obj.insert("peers_error".to_owned(), json!(err_msg));
            }
            Ok(out)
        })
    }

    fn share(
        &self,
        peer_query: String,
        edge: String,
        enable_clipboard: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(async move {
            let _op_guard = self.op_lock.lock().await;
            let edge = normalize_edge(&edge)?;
            let remote_peers = self.federation.enrolled_remote_peers().await?;
            let target = select_enrolled_peer(remote_peers, &peer_query)?;

            // Cleanly stop any prior active remote peer before starting a new share so we never
            // orphan a previously armed receiver.
            let prior = {
                self.active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            };
            if let Some(prev) = prior {
                let _ = call_local_agent(&json!({
                    "op": "stop_session",
                    "session_id": prev.session_id,
                }))
                .await;
                let _ = self
                    .federation
                    .peer_seat_stop(&prev.daemon, Some(&prev.session_id))
                    .await;
                let mut guard = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard
                    .as_ref()
                    .is_some_and(|l| l.session_id == prev.session_id)
                {
                    *guard = None;
                }
            }

            // Determine remote OS (using cache or quick status probe) so Mac -> Mac keeps physical
            // modifiers while Mac -> Linux swaps Cmd/Ctrl.
            let remote_os = match self.cached_peer_os(&target.daemon) {
                Some(os) if os != "unknown" => Some(os),
                _ => tokio::time::timeout(
                    PEER_STATUS_TIMEOUT,
                    self.federation.peer_seat_status(&target.daemon),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|s| s.get("os").and_then(Value::as_str).map(str::to_owned)),
            };
            let modifier_policy =
                derive_modifier_policy(std::env::consts::OS, remote_os.as_deref());

            let peer_label = peer_display_name(&target);
            let session_id = generate_session_id("seat-");

            // 1. Prepare ephemeral mutually-pinned sender offer on local plugged-in-agent.
            let prep = call_local_agent(&json!({
                "op": "prepare_sender",
                "session_id": session_id,
                "peer_daemon_id": target.daemon,
                "peer_label": peer_label,
                "trigger_edge": edge,
                "enable_clipboard": enable_clipboard,
            }))
            .await?;
            let offer = prep.get("offer").cloned().ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_PROTOCOL",
                    "local plugged-in-agent did not return an offer",
                )
            })?;

            // 2. Relay offer over Tailscale HTTPS to remote peer's swd -> activates remote agent.
            let peer_answer = self
                .federation
                .peer_seat_offer(&target.daemon, offer, modifier_policy)
                .await?;
            let mut verified_ts_ips = vec![peer_answer.remote_ip];
            for ip in self.federation.peer_tailscale_ips(&target).await {
                if !verified_ts_ips.contains(&ip) {
                    verified_ts_ips.push(ip);
                }
            }
            let mut answer = peer_answer.answer;
            sanitize_answer_candidates(&mut answer, &target, &verified_ts_ips);

            // 3. Commit mutually-pinned QUIC sender on local plugged-in-agent. If commit fails for
            // any reason after remote accepted the offer, immediately send compensating stop!
            let commit = match call_local_agent(&json!({
                "op": "commit_sender",
                "session_id": session_id,
                "answer": answer,
            }))
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    let _ = self
                        .federation
                        .peer_seat_stop(&target.daemon, Some(&session_id))
                        .await;
                    let _ = call_local_agent(&json!({
                        "op": "stop_session",
                        "session_id": session_id,
                    }))
                    .await;
                    return Err(err);
                }
            };

            self.save_edge(&target.daemon, edge);
            self.invalidate_peer_cache(&target.daemon);
            {
                let mut active = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *active = Some(ActivePeerLink {
                    daemon: target.daemon.clone(),
                    node: target.node.clone(),
                    session_id: session_id.clone(),
                });
            }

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
            let _op_guard = self.op_lock.lock().await;
            let local_res = call_local_agent(&json!({
                "op": "stop_session",
                "session_id": session_id,
            }))
            .await;

            let remembered = {
                self.active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            };
            let target_peer = peer.or_else(|| remembered.as_ref().map(|l| l.daemon.clone()));
            let target_sess =
                session_id.or_else(|| remembered.as_ref().map(|l| l.session_id.clone()));

            let mut remote_err: Option<String> = None;
            if let Some(ref remote_id) = target_peer {
                self.invalidate_peer_cache(remote_id);
                if let Some(ref sid) = target_sess {
                    match self
                        .federation
                        .peer_seat_stop(remote_id, Some(sid.as_str()))
                        .await
                    {
                        Ok(_) => {
                            let mut guard = self
                                .active_remote
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if guard.as_ref().is_some_and(|l| l.daemon == *remote_id) {
                                *guard = None;
                            }
                        }
                        Err(e) => {
                            remote_err = Some(e.message);
                        }
                    }
                }
            } else {
                let mut guard = self
                    .active_remote
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = None;
            }

            let local_msg = match local_res {
                Ok(resp) => resp
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Mouse & keyboard sharing stopped")
                    .to_owned(),
                Err(e) if remote_err.is_none() && target_peer.is_some() => {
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
        peer: String,
        source_mode: String,
        allow_input: bool,
        viewer_node_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.screen_start_impl(peer, source_mode, allow_input, viewer_node_id))
    }

    fn screen_stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        Box::pin(self.screen_stop_impl(peer, session_id))
    }
}

pub(super) fn adapter(
    federation: Arc<Federation>,
    home: &Path,
    clock: Arc<dyn Clock>,
) -> Arc<dyn DeviceSeats> {
    let coordinator = Arc::new(Coordinator::new(federation.clone(), home, clock));
    federation.set_seat_backend(coordinator.clone());
    coordinator
}
