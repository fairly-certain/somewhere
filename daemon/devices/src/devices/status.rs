//! The read-only device diagnostic projection behind `GET /v1/devices/status` (`W3-08`), and
//! the peer probe it shares with `GET /v1/devices/seats`.
//!
//! The projection names only what diagnoses a seat: readiness, OS permissions, drain state,
//! the canonical route and its remediation hints, and the router policy. It never carries an
//! active session, a binding token, a remembered edge or a socket path, so a delegated run
//! holding a diagnostics grant learns nothing it could use to drive a seat.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use futures_util::future::join_all;
use serde_json::{Map, Value, json};
use sw_federation::Peer;
use sw_federation::localapi::{BackendState, Status};
use sw_kernel_types::EffectError;
use tokio::sync::Semaphore;

use super::super::devices_agent::{
    locked, os_permissions_of, peer_display_name, peer_status_row, summarize_descriptor,
};
use super::route::{self, NetworkPath, RemediationPolicy};
use super::{Coordinator, MAX_CONCURRENT_PEER_PROBES, PEER_STATUS_CACHE_TTL, PEER_STATUS_TIMEOUT};

/// The scope a diagnostic projection answers under.
pub(crate) const SCOPE: &str = "diagnostics:read";

/// One probe of the local agent, the enrolled peers and the host's `tailscaled`.
#[derive(Debug)]
pub(crate) struct Snapshot {
    /// The local agent's descriptor, or why the agent did not answer.
    pub(crate) local: Result<Value, String>,
    /// Each enrolled remote peer with its probed (or cached) seat row.
    pub(crate) peers: Vec<(Peer, Value)>,
    pub(crate) peers_error: Option<String>,
    /// Sampled once after the probes so `Active`/`CurAddr` reflect their traffic.
    pub(crate) tailscale: Option<Status>,
}

/// What the projection needs beyond the snapshot.
#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub(crate) own_daemon: String,
    pub(crate) draining: bool,
    pub(crate) delegated: bool,
    pub(crate) policy: RemediationPolicy,
    pub(crate) draining_peers: BTreeSet<String>,
}

impl Coordinator {
    pub(in super::super) fn invalidate_peer_cache(&self, _daemon_id: &str) {
        self.invalidate_all_peer_cache();
    }

    pub(super) fn invalidate_all_peer_cache(&self) {
        let mut cache = locked(&self.peer_cache);
        let _ = self.peer_cache_epoch.fetch_add(1, Ordering::AcqRel);
        cache.clear();
    }

    pub(super) fn current_peer_cache_epoch(&self) -> u64 {
        self.peer_cache_epoch.load(Ordering::Acquire)
    }

    pub(super) fn next_peer_probe_seq(&self) -> u64 {
        self.peer_cache_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Writes a peer probe result into `peer_cache` only if no cache invalidation occurred
    /// since `probe_epoch` and no newer probe in the same epoch has already written a result.
    pub(super) fn store_peer_cache_if_fresh(
        &self,
        daemon_id: String,
        probe_epoch: u64,
        probe_seq: u64,
        val: Value,
    ) -> bool {
        let mut cache = locked(&self.peer_cache);
        if self.peer_cache_epoch.load(Ordering::Acquire) != probe_epoch {
            return false;
        }
        if let Some((existing_epoch, existing_seq, _, _)) = cache.get(&daemon_id)
            && *existing_epoch == probe_epoch
            && *existing_seq > probe_seq
        {
            return false;
        }
        let stamp_ms = self.clock.now().as_millisecond();
        cache.insert(daemon_id, (probe_epoch, probe_seq, stamp_ms, val));
        true
    }

    /// Probes the local agent and every enrolled peer (cached for [`PEER_STATUS_CACHE_TTL`],
    /// at most [`MAX_CONCURRENT_PEER_PROBES`] at once), then `tailscaled` once.
    pub(super) async fn snapshot(&self) -> Snapshot {
        self.snapshot_with_refresh(false).await
    }

    /// Like [`Self::snapshot`], bypassing [`Self::peer_cache`] when `refresh` is true so
    /// newly approved or revoked grants on peers are reflected immediately.
    pub(super) async fn snapshot_with_refresh(&self, refresh: bool) -> Snapshot {
        let local = self
            .call_agent(&json!({ "op": "status" }))
            .await
            .map(|resp| resp.get("descriptor").cloned().unwrap_or(resp))
            .map_err(|err| err.message);
        let (remote_peers, peers_error) = match self.federation.enrolled_remote_peers().await {
            Ok(list) => (list, None),
            Err(err) => (Vec::new(), Some(err.message)),
        };
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PEER_PROBES));
        let epoch = self.current_peer_cache_epoch();
        let probe_seq = self.next_peer_probe_seq();
        let now_ms = self.clock.now().as_millisecond();
        let ttl_ms = i64::try_from(PEER_STATUS_CACHE_TTL.as_millis()).unwrap_or(6_000);
        let probes = remote_peers.into_iter().map(|peer| {
            let fed = self.federation.clone();
            let remembered_edge = self.remembered_edge(&peer.daemon);
            let sem = Arc::clone(&sem);
            let cached = if refresh {
                None
            } else {
                locked(&self.peer_cache)
                    .get(&peer.daemon)
                    .and_then(|(_, _, ts_ms, val)| {
                        (now_ms >= *ts_ms && now_ms.saturating_sub(*ts_ms) < ttl_ms)
                            .then(|| val.clone())
                    })
            };
            async move {
                if let Some(mut row) = cached {
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert("remembered_edge".to_owned(), json!(remembered_edge));
                    }
                    return (peer, None, row);
                }
                let display_name = peer_display_name(&peer);
                let _permit = sem.acquire_owned().await.ok();
                let probe =
                    tokio::time::timeout(PEER_STATUS_TIMEOUT, fed.peer_seat_status(&peer.daemon))
                        .await;
                let row = peer_status_row(&peer.daemon, &display_name, &remembered_edge, probe);
                (peer, Some(row.clone()), row)
            }
        });
        let results = join_all(probes).await;
        let tailscale = self.federation.tailscale_status(true).await.ok();
        let mut peers = Vec::with_capacity(results.len());
        for (peer, fresh, row) in results {
            if let Some(val) = fresh {
                let _ = self.store_peer_cache_if_fresh(peer.daemon.clone(), epoch, probe_seq, val);
            }
            peers.push((peer, row));
        }
        Snapshot {
            local,
            peers,
            peers_error,
            tailscale,
        }
    }

    /// `GET /v1/devices/status`: the diagnostic projection of a fresh [`Self::snapshot`].
    pub(super) async fn status_impl(&self, delegated: bool) -> Result<Value, EffectError> {
        let snapshot = self.snapshot().await;
        let draining_peers = snapshot
            .peers
            .iter()
            .filter(|(peer, _)| self.federation.is_peer_draining(&peer.daemon))
            .map(|(peer, _)| peer.daemon.clone())
            .collect();
        let context = Context {
            own_daemon: self.own_daemon_id_str(),
            draining: self.federation.is_draining(),
            delegated,
            policy: self.remediation_policy,
            draining_peers,
        };
        let mut out = project(&snapshot, &context);
        if let Some(obj) = out.as_object_mut() {
            drop(obj.insert(
                "seat_locked_down".into(),
                json!(self.seat.store.is_locked_down()),
            ));
            if !delegated {
                drop(obj.insert(
                    "screen_cleanups".into(),
                    match self.seat.store.cleanup_status(self.now_s()) {
                        Ok(rows) => Value::Array(rows),
                        Err(error) => {
                            tracing::warn!(error=%error.message,"seat.screen: cleanup status unavailable");
                            Value::Null
                        }
                    },
                ));
            }
            drop(obj.insert("relay_descriptor".into(), json!(self.seat.relay)));
        }
        Ok(out)
    }

    /// `POST /v1/devices/presleep`: a best-effort goodbye to every enrolled peer, or a wake.
    pub(super) async fn presleep_impl(
        &self,
        action: String,
        reason: Option<String>,
    ) -> Result<Value, EffectError> {
        let (action, report) = if action.trim().eq_ignore_ascii_case("wake") {
            let report = self.federation.notify_wake().await;
            ("wake", serde_json::to_value(report))
        } else {
            let report = self
                .federation
                .broadcast_presleep_goodbye(reason.as_deref())
                .await;
            ("sleep", serde_json::to_value(report))
        };
        let mut out = report.unwrap_or_else(|_| json!({}));
        if let Some(obj) = out.as_object_mut() {
            obj.insert("action".to_owned(), json!(action));
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(super) fn with_remediation_policy(mut self, policy: RemediationPolicy) -> Self {
        self.remediation_policy = policy;
        self
    }

    #[cfg(test)]
    pub(super) fn seed_peer_cache_for_test(&self, daemon_id: &str, val: Value) {
        let epoch = self.current_peer_cache_epoch();
        let seq = self.next_peer_probe_seq();
        let _ = self.store_peer_cache_if_fresh(daemon_id.to_owned(), epoch, seq, val);
    }
}

/// The local and peer diagnostic projection of `snapshot`. Only allow-listed fields pass.
pub(crate) fn project(snapshot: &Snapshot, context: &Context) -> Value {
    let tailscale_running = snapshot
        .tailscale
        .as_ref()
        .is_some_and(|s| s.backend_state == BackendState::Running);
    let peers: Vec<Value> = snapshot
        .peers
        .iter()
        .map(|(peer, row)| {
            let active_ip = snapshot
                .local
                .as_ref()
                .ok()
                .and_then(|desc| route::active_session_peer_ip(Some(desc), &peer.daemon));
            let path = route::classify_peer_route(snapshot.tailscale.as_ref(), peer, active_ip);
            let draining = context.draining_peers.contains(&peer.daemon);
            peer_projection(row, &path, context.policy, tailscale_running, draining)
        })
        .collect();
    let mut out = json!({
        "scope": SCOPE,
        "delegated": context.delegated,
        "policy": {
            "allow_router_portmapping_hints": context.policy.allow_router_portmapping_hints,
        },
        "local": local_projection(snapshot, context),
        "peers": peers,
    });
    if let (Some(err), Some(obj)) = (&snapshot.peers_error, out.as_object_mut()) {
        obj.insert("peers_error".to_owned(), json!(err));
    }
    out
}

fn local_projection(snapshot: &Snapshot, context: &Context) -> Value {
    let (summary, error) = match &snapshot.local {
        Ok(desc) => (summarize_descriptor(desc), None),
        Err(err) => (
            json!({
                "os": std::env::consts::OS,
                "form_factor": "desktop",
                "roles": [],
                "readiness": super::agent_status::readiness_for_local_error(err),
            }),
            Some(err.as_str()),
        ),
    };
    let mut local = Map::new();
    local.insert("daemon".to_owned(), json!(context.own_daemon));
    local.insert("draining".to_owned(), json!(context.draining));
    local.insert("agent_running".to_owned(), json!(error.is_none()));
    for key in ["readiness", "os", "form_factor", "roles"] {
        local.insert(
            key.to_owned(),
            summary.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    if let Some(perms) = snapshot.local.as_ref().ok().and_then(os_permissions_of) {
        drop(local.insert("os_permissions".to_owned(), perms.clone()));
    }
    if let Some(sources) = summary.get("sources").filter(|v| v.is_array()) {
        drop(local.insert("sources".to_owned(), sources.clone()));
    }
    local.insert(
        "tailscale".to_owned(),
        tailscale_projection(snapshot.tailscale.as_ref()),
    );
    if let Some(err) = error {
        local.insert("error".to_owned(), json!(err));
    }
    Value::Object(local)
}

fn tailscale_projection(status: Option<&Status>) -> Value {
    match status {
        Some(s) => json!({
            "reachable": true,
            "backend_state": s.backend_state.to_string(),
            "health_warnings": s.health,
        }),
        None => json!({ "reachable": false, "health_warnings": [] }),
    }
}

const PEER_FIELDS: [&str; 8] = [
    "daemon",
    "display_name",
    "reachable",
    "agent_running",
    "readiness",
    "os",
    "form_factor",
    "roles",
];

fn peer_projection(
    row: &Value,
    path: &NetworkPath,
    policy: RemediationPolicy,
    tailscale_running: bool,
    draining: bool,
) -> Value {
    let mut out = Map::new();
    for key in PEER_FIELDS {
        out.insert(key.to_owned(), row.get(key).cloned().unwrap_or(Value::Null));
    }
    out.insert("draining".to_owned(), json!(draining));
    if let Some(perms) = row.get("os_permissions").filter(|v| v.is_object()) {
        drop(out.insert("os_permissions".to_owned(), perms.clone()));
    }
    if let Some(sources) = row.get("sources").filter(|v| v.is_array()) {
        drop(out.insert("sources".to_owned(), sources.clone()));
    }
    let hints = route::diagnostic_remediation_hints(path, policy, tailscale_running, draining);
    out.insert(
        "network_path".to_owned(),
        serde_json::to_value(path).unwrap_or_else(|_| json!({ "kind": path.slug() })),
    );
    out.insert("network_path_kind".to_owned(), json!(path.slug()));
    out.insert("remediation_hints".to_owned(), json!(hints));
    let reachable = row.get("reachable").and_then(Value::as_bool) == Some(true);
    let agent_running = row.get("agent_running").and_then(Value::as_bool) == Some(true);
    if (!reachable || !agent_running)
        && let Some(err) = row.get("error")
    {
        out.insert("error".to_owned(), err.clone());
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(daemon: &str, node: &str) -> Peer {
        serde_json::from_value(json!({
            "daemon": daemon,
            "epoch": 1,
            "node": node,
            "display_name": "Remote",
            "address": null,
            "roles": ["authority"],
            "this": false,
            "enrolled_at": "2026-01-01T00:00:00Z"
        }))
        .expect("peer")
    }

    fn tailscale(nodes: Value) -> Status {
        serde_json::from_value(json!({
            "BackendState": "Running",
            "Health": ["Some peers are relayed"],
            "Peer": nodes,
        }))
        .expect("status")
    }

    fn reachable_row(daemon: &str) -> Value {
        json!({
            "daemon": daemon,
            "display_name": "Remote",
            "reachable": true,
            "agent_running": true,
            "readiness": "needs_consent",
            "os": "macos",
            "form_factor": "laptop",
            "roles": ["host"],
            "remembered_edge": "left",
            "os_permissions": { "screen_recording": "denied", "accessibility": "granted" },
            "session_binding_token": "0123456789abcdef0123456789abcdef",
            "active_session": { "session_id": "seat-1" },
            "known_controllers": [{
                "controller_key_id": "p256:secret-controller",
                "controller_spki_b64": "SECRET_SPKI",
                "label": "Private iPad",
                "lease_expires_at_unix_s": 1_900_000_000,
            }],
            "direct_route": {
                "daemon_id": daemon,
                "swd_tls_spki_sha256": "deadbeef",
                "tailnet_addrs": ["100.64.1.10:7443"],
                "iroh_endpoint_id": "iroh-secret",
            },
        })
    }

    fn context(policy: RemediationPolicy, draining_peers: &[&str]) -> Context {
        Context {
            own_daemon: "dmn_local".into(),
            draining: true,
            delegated: true,
            policy,
            draining_peers: draining_peers.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn snapshot(local: Result<Value, String>, tailscale: Option<Status>) -> Snapshot {
        let lan = peer("dmn_lan", "tailscale:nLan");
        let derp = peer("dmn_derp", "tailscale:nDerp");
        let gone = peer("dmn_gone", "tailscale:nGone");
        let asleep = peer("dmn_asleep", "tailscale:nAsleep");
        let unreachable = json!({
            "daemon": "dmn_gone", "display_name": "Gone", "reachable": false,
            "agent_running": false, "readiness": "unavailable", "os": "unknown",
            "form_factor": "desktop", "roles": [], "remembered_edge": "top",
            "error": "timed out probing peer seat status",
        });
        Snapshot {
            local,
            peers: vec![
                (lan, reachable_row("dmn_lan")),
                (derp, reachable_row("dmn_derp")),
                (gone, unreachable),
                (asleep, reachable_row("dmn_asleep")),
            ],
            peers_error: None,
            tailscale,
        }
    }

    fn running() -> Status {
        tailscale(json!({
            "nodekey:derp": {
                "ID": "nDerp", "DNSName": "derp.example.ts.net.", "TailscaleIPs": ["100.64.0.7"],
                "Online": true, "Active": true, "Relay": "fra",
            },
        }))
    }

    fn local_descriptor() -> Value {
        json!({
            "protocol_version": 2,
            "os": "linux",
            "form_factor": "desktop",
            "roles": ["host", "viewer"],
            "readiness": "ready",
            "os_permissions": { "input": "granted" },
            "active_session": {
                "session_id": "seat-abc",
                "peer_daemon_id": "dmn_lan",
                "peer_addr": "192.168.1.20:41000",
                "session_binding_token": "0123456789abcdef0123456789abcdef",
            },
            "socket_path": "/run/user/1000/plugged-in/seat.sock",
        })
    }

    #[test]
    fn projection_surfaces_diagnostics_and_strips_session_internals() {
        let snap = snapshot(Ok(local_descriptor()), Some(running()));
        let out = project(
            &snap,
            &context(RemediationPolicy::default(), &["dmn_asleep"]),
        );
        assert_eq!(out["scope"], "diagnostics:read");
        assert_eq!(out["delegated"], true);
        assert_eq!(out["policy"]["allow_router_portmapping_hints"], false);
        assert!(out.get("peers_error").is_none());

        let local = &out["local"];
        assert_eq!(local["daemon"], "dmn_local");
        assert_eq!(local["draining"], true);
        assert_eq!(local["agent_running"], true);
        assert_eq!(local["readiness"], "ready");
        assert_eq!(local["os"], "linux");
        assert_eq!(local["roles"], json!(["host", "viewer"]));
        assert_eq!(local["os_permissions"], json!({ "input": "granted" }));
        assert_eq!(local["tailscale"]["reachable"], true);
        assert_eq!(local["tailscale"]["backend_state"], "Running");
        assert_eq!(
            local["tailscale"]["health_warnings"],
            json!(["Some peers are relayed"])
        );
        assert!(local.get("error").is_none());

        let peers = out["peers"].as_array().expect("peers");
        let by = |d: &str| peers.iter().find(|p| p["daemon"] == d).expect(d).clone();
        // The active LAN session wins over Tailscale state.
        let lan = by("dmn_lan");
        assert_eq!(lan["network_path_kind"], "direct_lan");
        assert_eq!(lan["remediation_hints"], json!([]));
        assert_eq!(lan["readiness"], "needs_consent");
        assert_eq!(
            lan["os_permissions"],
            json!({ "screen_recording": "denied", "accessibility": "granted" })
        );
        assert_eq!(lan["draining"], false);
        assert!(lan.get("error").is_none());
        let derp = by("dmn_derp");
        assert_eq!(
            derp["network_path"],
            json!({ "kind": "tailscale_derp", "region": "fra" })
        );
        let ids: Vec<&str> = derp["remediation_hints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 3);
        assert!(!ids.contains(&"enable_router_upnp_nat_pmp"));
        let gone = by("dmn_gone");
        assert_eq!(gone["reachable"], false);
        assert_eq!(gone["error"], "timed out probing peer seat status");
        assert_eq!(gone["network_path_kind"], "unavailable");
        assert_eq!(
            gone["remediation_hints"][0]["id"],
            "check_peer_online_and_enrolled"
        );
        let asleep = by("dmn_asleep");
        assert_eq!(asleep["draining"], true);
        assert_eq!(
            asleep["remediation_hints"][0]["id"],
            "peer_sleeping_or_draining"
        );

        let text = out.to_string();
        for secret in [
            "session_binding_token",
            "active_session",
            "remembered_edge",
            "seat.sock",
            "socket_path",
            "seat-abc",
            "192.168.1.20",
            "known_controllers",
            "direct_route",
            "secret-controller",
            "SECRET_SPKI",
            "iroh-secret",
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
    }

    #[test]
    fn projection_without_agent_or_tailscale_names_the_cause() {
        let mut snap = snapshot(Err("local plugged-in-agent is not running".into()), None);
        snap.peers_error = Some("federation offline".into());
        let permissive = RemediationPolicy {
            allow_router_portmapping_hints: true,
        };
        let out = project(&snap, &context(permissive, &[]));
        assert_eq!(out["policy"]["allow_router_portmapping_hints"], true);
        assert_eq!(out["peers_error"], "federation offline");
        let local = &out["local"];
        assert_eq!(local["agent_running"], false);
        assert_eq!(local["readiness"], "unavailable");
        assert_eq!(local["error"], "local plugged-in-agent is not running");
        assert!(local.get("os_permissions").is_none());
        assert_eq!(
            local["tailscale"],
            json!({ "reachable": false, "health_warnings": [] })
        );
        for p in out["peers"].as_array().unwrap() {
            assert_eq!(p["network_path_kind"], "unavailable", "{p}");
            assert_eq!(
                p["remediation_hints"],
                json!([route::diagnostic_remediation_hints(
                    &NetworkPath::Unavailable,
                    permissive,
                    false,
                    false
                )[0]])
            );
            assert_eq!(p["remediation_hints"][0]["id"], "check_tailscale_running");
        }
    }

    #[test]
    fn legacy_object_permissions_surface_as_os_permissions() {
        let legacy =
            json!({ "readiness": "ready", "permissions": { "screen_recording": "granted" } });
        let snap = Snapshot {
            local: Ok(legacy),
            peers: Vec::new(),
            peers_error: None,
            tailscale: None,
        };
        let out = project(&snap, &context(RemediationPolicy::default(), &[]));
        assert_eq!(
            out["local"]["os_permissions"],
            json!({ "screen_recording": "granted" })
        );
        let string_perm = Snapshot {
            local: Ok(json!({ "permissions": "view_only" })),
            ..snap
        };
        let out = project(&string_perm, &context(RemediationPolicy::default(), &[]));
        assert!(out["local"].get("os_permissions").is_none());
    }

    #[test]
    fn projection_preserves_reachable_peer_when_agent_is_stopped() {
        let p = peer("dmn_linux", "tailscale:nLinux");
        let row = json!({
            "daemon": "dmn_linux",
            "display_name": "actuallymaybe-linux",
            "reachable": true,
            "agent_running": false,
            "readiness": "no_gui_session",
            "os": "linux",
            "form_factor": "desktop",
            "roles": [],
            "remembered_edge": "left",
            "error": "desktop session is not signed in yet; sign in on this computer to start plugged-in-agent",
        });
        let snap = Snapshot {
            local: Ok(local_descriptor()),
            peers: vec![(p, row)],
            peers_error: None,
            tailscale: Some(tailscale(json!({
                "nodekey:linux": {
                    "ID": "nLinux",
                    "DNSName": "linux.example.ts.net.",
                    "TailscaleIPs": ["100.64.0.9"],
                    "Online": true,
                    "Active": true,
                    "CurAddr": "192.168.1.9:41641",
                },
            }))),
        };
        let out = project(&snap, &context(RemediationPolicy::default(), &[]));
        let projected = &out["peers"][0];
        assert_eq!(projected["reachable"], true);
        assert_eq!(projected["agent_running"], false);
        assert_eq!(projected["os"], "linux");
        assert_eq!(projected["readiness"], "no_gui_session");
        assert_eq!(projected["network_path_kind"], "tailscale_direct");
        assert_eq!(
            projected["error"],
            "desktop session is not signed in yet; sign in on this computer to start plugged-in-agent"
        );
        assert!(!out.to_string().contains("seat.sock"));
    }

    #[tokio::test]
    async fn coordinator_status_uses_the_remediation_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let composer = sw_core::Composer::new();
        let fed = Arc::new(sw_federation::Federation::new(
            composer.daemon(),
            None,
            sw_federation::Listener::off(),
            None,
            Vec::new(),
        ));
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-20T12:00:00Z".parse().expect("ts"),
        ));
        let coordinator =
            Coordinator::new(fed, dir.path(), clock).with_remediation_policy(RemediationPolicy {
                allow_router_portmapping_hints: true,
            });
        let out = coordinator.status_impl(false).await.expect("status");
        assert_eq!(out["delegated"], false);
        assert_eq!(out["scope"], SCOPE);
        assert_eq!(out["policy"]["allow_router_portmapping_hints"], true);
        assert_eq!(out["local"]["draining"], false);
        assert_eq!(out["local"]["tailscale"]["reachable"], false);
    }
}
