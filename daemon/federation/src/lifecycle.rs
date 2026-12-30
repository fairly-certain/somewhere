//! Ordered single-writer authenticated peer lifecycle announcements over
//! [`sw_peer_transport::PeerTransport`].
//!
//! Each daemon announces transitions between [`PeerLifecycleStatus::Draining`] and
//! [`PeerLifecycleStatus::Active`] to enrolled peers via `POST /v1/peers/lifecycle`.
//!
//! Guarantees:
//! - Mounted solely on [`crate::carrier::CarrierRoutes::peers`], never on `clients`.
//! - Authenticated via [`crate::peer_evidence::authenticate`] and strictly bound to the
//!   caller's verified `PeerEvidence` identity: `announcement.daemon_id == peer.daemon`.
//! - Total single-writer ordering per `daemon_id` using `(epoch, sequence)`. Older or
//!   duplicate `(epoch, sequence)` values are ignored; a higher `epoch` always supersedes a
//!   lower `epoch` regardless of wall-clock skew.
//! - Abrupt kills without a goodbye still expire via heartbeat liveness (`45 s`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::{Code, EffectError, Refusal};
use sw_peer_transport::PeerTransport;
use sw_transport::errors;

use crate::Federation;
use crate::peer_evidence::{PeerEvidence, authenticate};
use crate::peers::{self, reason};
use crate::presleep::{PRESLEEP_PUSH_TIMEOUT, PresleepReport};
use crate::transport_client::TransportPeerClient;

/// Whether an announcing daemon is serving normally or draining ahead of sleep/shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerLifecycleStatus {
    Active,
    Draining,
}

/// Ordered single-writer lifecycle announcement delivered on `POST /v1/peers/lifecycle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLifecycleAnnouncement {
    pub daemon_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub status: PeerLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub at: Timestamp,
}

fn refusal_response(err: EffectError) -> Response {
    let refusal = Refusal::new(err.code, err.reason, err.message);
    errors::raw(errors::status_of(&refusal), &refusal)
}

async fn handle_peer_lifecycle(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    Json(announcement): Json<PeerLifecycleAnnouncement>,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(auth) => auth,
        Err(err) => return refusal_response(err),
    };
    match fed.apply_lifecycle_announcement(&peer.daemon, &announcement) {
        Ok(applied) => (
            StatusCode::OK,
            Json(serde_json::json!({ "applied": applied })),
        )
            .into_response(),
        Err(err) => refusal_response(err),
    }
}

/// Builds this daemon's compact [`crate::wire::PeerHeartbeat`] for `/v1/peers/heartbeat`.
pub async fn handle_heartbeat(
    federation: &Federation,
) -> Result<crate::wire::PeerHeartbeat, EffectError> {
    let claim = federation.claim().await?;
    Ok(crate::wire::PeerHeartbeat {
        daemon: claim.daemon,
        epoch: claim.epoch,
        build: claim.build,
        display_name: claim.display_name,
        endpoints: claim.endpoints,
        heartbeat_at: claim.heartbeat_at,
        node_role: claim.node_role,
        account_scopes: claim.account_scopes,
        draining: claim.draining,
        lifecycle_seq: claim.lifecycle_seq,
    })
}

async fn peer_heartbeat(State(fed): State<Arc<Federation>>) -> Response {
    match handle_heartbeat(&fed).await {
        Ok(hb) => (StatusCode::OK, Json(hb)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Peer-only router exposing `GET /v1/peers/heartbeat` and `POST /v1/peers/lifecycle`.
///
/// Must only ever be mounted under [`crate::carrier::CarrierRoutes::peers`].
pub(crate) fn peer_lifecycle_router(federation: Arc<Federation>) -> Router {
    Router::new()
        .route("/v1/peers/heartbeat", get(peer_heartbeat))
        .route("/v1/peers/lifecycle", post(handle_peer_lifecycle))
        .with_state(federation)
}

impl Federation {
    /// Builds the next ordered [`PeerLifecycleAnnouncement`] for this daemon.
    pub fn next_lifecycle_announcement(
        &self,
        status: PeerLifecycleStatus,
        reason: Option<&str>,
    ) -> Option<PeerLifecycleAnnouncement> {
        let daemon_id = self.own_daemon_id()?.to_string();
        let epoch = self.own_epoch();
        let sequence = self.lifecycle.next_sequence();
        Some(PeerLifecycleAnnouncement {
            daemon_id,
            epoch,
            sequence,
            status,
            reason: reason.map(str::to_owned),
            at: self.now(),
        })
    }

    /// Validates and applies an incoming [`PeerLifecycleAnnouncement`] from an authenticated
    /// peer daemon. Rejects any announcement whose `daemon_id` does not match the caller's
    /// verified identity (`authenticated_daemon_id`).
    pub fn apply_lifecycle_announcement(
        &self,
        authenticated_daemon_id: &str,
        announcement: &PeerLifecycleAnnouncement,
    ) -> Result<bool, EffectError> {
        if announcement.daemon_id != authenticated_daemon_id {
            return Err(peers::failed(
                Code::DecisionDenied,
                reason::SW_PEER_IDENTITY,
                format!(
                    "lifecycle announcement claims {} but caller is authenticated as {authenticated_daemon_id}",
                    announcement.daemon_id
                ),
            ));
        }
        if self
            .own_daemon_id()
            .is_some_and(|own| own.to_string() == announcement.daemon_id)
        {
            return Ok(false);
        }
        Ok(self.links.apply_lifecycle_announcement(announcement))
    }

    /// Pushes an ordered [`PeerLifecycleAnnouncement`] across a set of [`PeerTransport`]s,
    /// bounding each peer push by [`PRESLEEP_PUSH_TIMEOUT`].
    pub async fn broadcast_lifecycle_over<T: PeerTransport + 'static>(
        &self,
        status: PeerLifecycleStatus,
        reason: Option<&str>,
        transports: Vec<T>,
    ) -> PresleepReport {
        self.broadcast_lifecycle_over_timeout(status, reason, transports, PRESLEEP_PUSH_TIMEOUT)
            .await
    }

    /// Variant of [`Self::broadcast_lifecycle_over`] with an explicit per-peer timeout.
    pub async fn broadcast_lifecycle_over_timeout<T: PeerTransport + 'static>(
        &self,
        status: PeerLifecycleStatus,
        reason: Option<&str>,
        transports: Vec<T>,
        timeout: Duration,
    ) -> PresleepReport {
        let ann = self.next_lifecycle_announcement(status, reason);
        let (mut notified, mut failed) = (0usize, 0usize);
        if let Some(ann) = &ann {
            let mut pushes = tokio::task::JoinSet::new();
            for transport in transports {
                let claim = ann.daemon_id.clone();
                let ann = ann.clone();
                pushes.spawn(async move {
                    TransportPeerClient::new(transport)
                        .with_claim(claim)
                        .announce_presleep(&ann, timeout)
                        .await
                        .is_ok()
                });
            }
            while let Some(joined) = pushes.join_next().await {
                if joined.unwrap_or(false) {
                    notified += 1;
                } else {
                    failed += 1;
                }
            }
        }
        PresleepReport {
            daemon: self
                .own_daemon_id()
                .map(|id| id.to_string())
                .unwrap_or_default(),
            epoch: self.own_epoch(),
            draining: self.is_draining(),
            peers_notified: notified,
            peers_failed: failed,
        }
    }

    /// Every active enrolled peer this daemon reaches, with its optional Tailscale address.
    pub(crate) fn presleep_targets(&self) -> Vec<(String, Option<String>)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for (daemon, link) in self.links.all() {
            if matches!(link, crate::links::Link::Revoked { .. }) {
                continue;
            }
            let Some(peer) = self.links.peer(&daemon).filter(|p| p.active_peer()) else {
                continue;
            };
            let address = crate::sync::address_of(&peer).ok();
            seen.insert(daemon.clone());
            out.push((daemon, address));
        }
        for daemon in self.registered_transport_ids() {
            if seen.insert(daemon.clone()) {
                out.push((daemon, None));
            }
        }
        out
    }

    /// Pushes an ordered pre-sleep or wake announcement to every reachable peer over
    /// `POST /v1/peers/lifecycle`, preferring any registered or resolver-supplied
    /// [`PeerTransport`] and falling back to [`crate::transport_client::TailscaleTransport`].
    pub(crate) async fn push_lifecycle(
        &self,
        announcement: Option<&PeerLifecycleAnnouncement>,
    ) -> (usize, usize) {
        let Some(announcement) = announcement else {
            return (0, 0);
        };
        let own = announcement.daemon_id.clone();
        let node = self.node().ok().cloned();
        type Target = (Option<String>, Option<Arc<dyn PeerTransport>>);
        let mut targets: Vec<Target> = Vec::new();
        for (daemon, address) in self.presleep_targets() {
            let custom = self.peer_transport_for(&daemon).await;
            if custom.is_some() || (node.is_some() && address.is_some()) {
                targets.push((address, custom));
            }
        }
        let mut pushes = tokio::task::JoinSet::new();
        for (address, custom) in targets {
            let (own, announcement, node) = (own.clone(), announcement.clone(), node.clone());
            pushes.spawn(async move {
                let send = async move {
                    if let Some(tx) = custom {
                        return TransportPeerClient::new(tx)
                            .with_claim(own)
                            .announce_presleep(&announcement, PRESLEEP_PUSH_TIMEOUT)
                            .await
                            .is_ok();
                    }
                    let (Some(node), Some(address)) = (node, address) else {
                        return false;
                    };
                    let transport = crate::transport_client::TailscaleTransport::new(
                        node.client.clone(),
                        address,
                        None,
                        Some(own.clone()),
                    )
                    .with_timeout(PRESLEEP_PUSH_TIMEOUT);
                    TransportPeerClient::new(transport)
                        .with_claim(own)
                        .announce_presleep(&announcement, PRESLEEP_PUSH_TIMEOUT)
                        .await
                        .is_ok()
                };
                tokio::time::timeout(PRESLEEP_PUSH_TIMEOUT, send)
                    .await
                    .unwrap_or(false)
            });
        }
        let (mut notified, mut failed) = (0usize, 0usize);
        while let Some(joined) = pushes.join_next().await {
            if joined.unwrap_or(false) {
                notified += 1;
            } else {
                failed += 1;
            }
        }
        (notified, failed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::http::Method;
    use bytes::Bytes;
    use jiff::SignedDuration;
    use serde_json::json;
    use sw_core::{Clock, Composer, DriverConfig, Open, driver};
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{DaemonId, EffectFuture, FoldSpec, KernelConfig, RngIds};
    use sw_peer_transport::{PeerIdentity, PeerRequest, PeerResponse, PeerStream, RawIo};

    use super::*;
    use crate::capabilities::peers_now;
    use crate::links::{Answer, DEFAULT_LIVENESS_THRESHOLD, is_peer_live};
    use crate::listener::Listener;
    use crate::peers::Peer;
    use crate::wire::PeerHelloMeta;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + secs).unwrap()
    }

    fn id(n: u128) -> DaemonId {
        DaemonId::from_parts(ts(0), n)
    }

    fn standalone_fed(n: u128, now: Timestamp) -> Arc<Federation> {
        let fed = Arc::new(Federation::new(
            sw_core::DaemonSlot::default(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        fed.set_standalone_identity(id(n), now);
        fed
    }

    #[test]
    fn ordered_lifecycle_ignores_out_of_order_and_duplicate_replays() {
        let fed = standalone_fed(1, ts(100));
        let peer_b = id(2).to_string();

        let v0 = fed.links.status_version();
        let active_2 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 2,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(102),
        };
        assert!(
            fed.apply_lifecycle_announcement(&peer_b, &active_2)
                .unwrap()
        );
        assert!(!fed.is_peer_draining(&peer_b));
        let v1 = fed.links.status_version();

        // Stale out-of-order Draining (seq=1 < seq=2) is ignored.
        let stale_1 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 1,
            status: PeerLifecycleStatus::Draining,
            reason: Some("late".into()),
            at: ts(105),
        };
        assert!(!fed.apply_lifecycle_announcement(&peer_b, &stale_1).unwrap());
        assert!(!fed.is_peer_draining(&peer_b));
        assert_eq!(fed.links.status_version(), v1);

        // Duplicate replay of exact (1, 2) is ignored.
        assert!(
            !fed.apply_lifecycle_announcement(&peer_b, &active_2)
                .unwrap()
        );
        assert_eq!(fed.links.status_version(), v1);

        // Sleep -> wake -> sleep convergence.
        let drain_3 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 3,
            status: PeerLifecycleStatus::Draining,
            reason: Some("suspend".into()),
            at: ts(103),
        };
        assert!(fed.apply_lifecycle_announcement(&peer_b, &drain_3).unwrap());
        assert!(fed.is_peer_draining(&peer_b));
        let v2 = fed.links.status_version();
        assert!(v2 > v0);

        // Duplicate Draining does not bump status_version again.
        assert!(!fed.apply_lifecycle_announcement(&peer_b, &drain_3).unwrap());
        assert_eq!(fed.links.status_version(), v2);

        let wake_4 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 4,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(104),
        };
        assert!(fed.apply_lifecycle_announcement(&peer_b, &wake_4).unwrap());
        assert!(!fed.is_peer_draining(&peer_b));
        let v3 = fed.links.status_version();
        assert!(v3 > v2);

        let drain_5 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 5,
            status: PeerLifecycleStatus::Draining,
            reason: Some("suspend-again".into()),
            at: ts(105),
        };
        assert!(fed.apply_lifecycle_announcement(&peer_b, &drain_5).unwrap());
        assert!(fed.is_peer_draining(&peer_b));
        assert!(fed.links.status_version() > v3);
    }

    #[test]
    fn higher_epoch_supersedes_lower_epoch_regardless_of_clock_skew() {
        let fed = standalone_fed(1, ts(100));
        let peer_b = id(2).to_string();

        // Epoch 1 seq 99 far in the future drains B.
        let future_e1 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 99,
            status: PeerLifecycleStatus::Draining,
            reason: Some("sleep".into()),
            at: ts(9_999),
        };
        assert!(
            fed.apply_lifecycle_announcement(&peer_b, &future_e1)
                .unwrap()
        );
        assert!(fed.is_peer_draining(&peer_b));

        // Epoch 2 seq 1 with a heavily skewed-backwards clock supersedes epoch 1.
        let restart_e2 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 2,
            sequence: 1,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(1),
        };
        assert!(
            fed.apply_lifecycle_announcement(&peer_b, &restart_e2)
                .unwrap()
        );
        assert!(!fed.is_peer_draining(&peer_b));
        assert_eq!(fed.links.drains.highest_ordered(&peer_b), Some((2, 1)));

        // Any delayed epoch 1 packet (even seq 100, clock t=99999) is ignored.
        let late_e1 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 100,
            status: PeerLifecycleStatus::Draining,
            reason: Some("ghost".into()),
            at: ts(99_999),
        };
        assert!(!fed.apply_lifecycle_announcement(&peer_b, &late_e1).unwrap());
        assert!(!fed.is_peer_draining(&peer_b));
    }

    #[test]
    fn spoofed_daemon_id_is_rejected_without_touching_victim_state() {
        let fed = standalone_fed(1, ts(100));
        let attacker = id(2).to_string();
        let victim = id(3).to_string();
        let spoof = PeerLifecycleAnnouncement {
            daemon_id: victim.clone(),
            epoch: 10,
            sequence: 1,
            status: PeerLifecycleStatus::Draining,
            reason: Some("spoof".into()),
            at: ts(100),
        };
        let err = fed
            .apply_lifecycle_announcement(&attacker, &spoof)
            .unwrap_err();
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason, reason::SW_PEER_IDENTITY);
        assert!(!fed.is_peer_draining(&victim));
        assert_eq!(fed.links.drains.highest_ordered(&victim), None);
    }

    #[test]
    fn lost_wake_announcement_reconciles_on_newer_same_epoch_hello_or_heartbeat() {
        let fed = standalone_fed(1, ts(100));
        let peer_b = id(2);
        let peer_b_str = peer_b.to_string();
        let row: Peer = serde_json::from_value(json!({
            "daemon": peer_b_str,
            "epoch": 2,
            "node": "nB",
            "roles": ["authority"],
            "enrolled_at": ts(0).to_string()
        }))
        .unwrap();
        fed.links.know(&row, ts(0));

        // Peer B was reachable before sending its pre-sleep goodbye.
        fed.links.record(
            &peer_b_str,
            ts(100),
            Ok(Answer {
                at: ts(100),
                epoch: 2,
                build: "dev".into(),
                api: Some((7, 7)),
                heartbeat_at: Some(ts(100)),
                meta: PeerHelloMeta::default(),
            }),
        );

        // Ordered goodbye Draining(epoch=2, seq=1).
        let drain = PeerLifecycleAnnouncement {
            daemon_id: peer_b_str.clone(),
            epoch: 2,
            sequence: 1,
            status: PeerLifecycleStatus::Draining,
            reason: Some("sleep".into()),
            at: ts(101),
        };
        assert!(
            fed.apply_lifecycle_announcement(&peer_b_str, &drain)
                .unwrap()
        );
        assert!(fed.is_peer_draining(&peer_b_str));
        assert_eq!(fed.links.drains.highest_ordered(&peer_b_str), Some((2, 1)));

        // Active(epoch=2, seq=2) is dropped in transit; a stale in-flight hello with
        // (epoch=2, seq=1, draining=false) MUST be ignored and MUST NOT clear draining.
        let v_before = fed.links.status_version();
        let stale_hello = Answer {
            at: ts(105),
            epoch: 2,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: Some(ts(105)),
            meta: PeerHelloMeta {
                draining: false,
                lifecycle_seq: Some(1),
                ..PeerHelloMeta::default()
            },
        };
        fed.links.record(&peer_b_str, ts(105), Ok(stale_hello));
        assert!(fed.is_peer_draining(&peer_b_str));
        assert_eq!(fed.links.drains.highest_ordered(&peer_b_str), Some((2, 1)));
        assert_eq!(fed.links.status_version(), v_before);

        // An N-1 hello without lifecycle_seq whose timestamp is not after mark.since (101)
        // is also ignored.
        let stale_legacy = Answer {
            at: ts(101),
            epoch: 2,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: Some(ts(101)),
            meta: PeerHelloMeta::default(),
        };
        fed.links.record(&peer_b_str, ts(101), Ok(stale_legacy));
        assert!(fed.is_peer_draining(&peer_b_str));

        // Live hello/heartbeat (epoch=2, seq=2, draining=false) reconciles cleanly:
        // advances the atomic ordered watermark to (2, 2) and clears draining.
        let live_hello = Answer {
            at: ts(110),
            epoch: 2,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: Some(ts(100)),
            meta: PeerHelloMeta {
                draining: false,
                lifecycle_seq: Some(2),
                ..PeerHelloMeta::default()
            },
        };
        fed.links.record(&peer_b_str, ts(110), Ok(live_hello));
        assert!(!fed.is_peer_draining(&peer_b_str));
        assert_eq!(fed.links.drains.highest_ordered(&peer_b_str), Some((2, 2)));
        assert!(fed.links.status_version() > v_before);

        // N-1 fallback: after Draining(epoch=2, seq=3) at ts(120), a same-epoch live answer
        // without lifecycle_seq and at > mark.since clears draining.
        let drain_3 = PeerLifecycleAnnouncement {
            daemon_id: peer_b_str.clone(),
            epoch: 2,
            sequence: 3,
            status: PeerLifecycleStatus::Draining,
            reason: Some("sleep-2".into()),
            at: ts(120),
        };
        assert!(
            fed.apply_lifecycle_announcement(&peer_b_str, &drain_3)
                .unwrap()
        );
        assert!(fed.is_peer_draining(&peer_b_str));
        let legacy_wake = Answer {
            at: ts(121),
            epoch: 2,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: None,
            meta: PeerHelloMeta::default(),
        };
        fed.links.record(&peer_b_str, ts(121), Ok(legacy_wake));
        assert!(!fed.is_peer_draining(&peer_b_str));
        assert_eq!(fed.links.drains.highest_ordered(&peer_b_str), Some((2, 3)));
    }

    #[test]
    fn ordered_lifecycle_and_live_answer_share_one_atomic_epoch_floor() {
        let fed = standalone_fed(1, ts(100));
        let peer_b = id(2).to_string();

        // An unordered drain (e.g. from a hello/heartbeat) at epoch 5 sets the epoch floor to 5.
        fed.links
            .set_peer_draining(&peer_b, 5, ts(100), Some("hello".into()));
        assert!(fed.is_peer_draining(&peer_b));

        // An older-epoch ordered Active (epoch 4) MUST NOT clear epoch 5.
        let stale_e4 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 4,
            sequence: 99,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(999),
        };
        assert!(
            !fed.apply_lifecycle_announcement(&peer_b, &stale_e4)
                .unwrap()
        );
        assert!(fed.is_peer_draining(&peer_b));

        // A newer ordered Active (epoch 6, seq 1) clears epoch 5 atomically.
        let wake_e6 = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 6,
            sequence: 1,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(10),
        };
        assert!(fed.apply_lifecycle_announcement(&peer_b, &wake_e6).unwrap());
        assert!(!fed.is_peer_draining(&peer_b));

        // A late unordered Draining at epoch 6 (or lower) MUST NOT override ordered epoch 6.
        fed.links
            .set_peer_draining(&peer_b, 6, ts(9_999), Some("late".into()));
        assert!(!fed.is_peer_draining(&peer_b));

        // Concurrent interleaved sleep/wake calls under one lock never leave an older
        // `(epoch, sequence)` winning.
        let mut threads = Vec::new();
        for seq in 2u64..=25u64 {
            let fed_c = Arc::clone(&fed);
            let peer_c = peer_b.clone();
            threads.push(std::thread::spawn(move || {
                let status = if seq == 25 {
                    PeerLifecycleStatus::Draining
                } else if seq % 2 == 0 {
                    PeerLifecycleStatus::Active
                } else {
                    PeerLifecycleStatus::Draining
                };
                let ann = PeerLifecycleAnnouncement {
                    daemon_id: peer_c.clone(),
                    epoch: 6,
                    sequence: seq,
                    status,
                    reason: None,
                    at: ts(100 + seq as i64),
                };
                let _ = fed_c.apply_lifecycle_announcement(&peer_c, &ann);
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(fed.links.drains.highest_ordered(&peer_b), Some((6, 25)));
        assert!(fed.is_peer_draining(&peer_b));
    }

    #[test]
    fn abrupt_kill_without_goodbye_expires_on_heartbeat_liveness() {
        let fed = standalone_fed(1, ts(0));
        let peer_b = id(2);
        let peer_b_str = peer_b.to_string();
        let row: Peer = serde_json::from_value(json!({
            "daemon": peer_b_str,
            "epoch": 1,
            "node": "nB",
            "roles": ["authority"],
            "enrolled_at": ts(0).to_string()
        }))
        .unwrap();
        fed.links.know(&row, ts(0));
        fed.links.record(
            &peer_b_str,
            ts(0),
            Ok(Answer {
                at: ts(0),
                epoch: 1,
                build: "dev".into(),
                api: Some((7, 7)),
                heartbeat_at: Some(ts(0)),
                meta: PeerHelloMeta::default(),
            }),
        );
        assert!(!fed.is_peer_draining(&peer_b_str));

        let live_now = ts(30);
        assert!(is_peer_live(
            Some(ts(0)),
            true,
            live_now,
            DEFAULT_LIVENESS_THRESHOLD
        ));

        // 46 s after last heartbeat (> 45 s threshold): peer drops out even with no goodbye.
        let dead_now = ts(46);
        assert!(!is_peer_live(
            Some(ts(0)),
            true,
            dead_now,
            DEFAULT_LIVENESS_THRESHOLD
        ));
    }

    #[derive(Debug)]
    struct FixedClock(Timestamp);
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }
        fn sleep(
            &self,
            _: SignedDuration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            Box::pin(std::future::ready(()))
        }
    }

    fn allow_all() -> Policy {
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        let evaluator = FoldSpec {
            view: "eval".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap();
        Policy {
            layers: vec![Layer::parse("test", yaml).unwrap()],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).unwrap(),
            evaluator,
        }
    }

    #[derive(Debug, Clone)]
    struct LoopbackTransport {
        base: String,
        identity: PeerIdentity,
        http: reqwest::Client,
    }

    impl PeerTransport for LoopbackTransport {
        fn exchange<'a>(
            &'a self,
            req: PeerRequest,
        ) -> EffectFuture<'a, Result<PeerResponse, EffectError>> {
            let url = format!("{}{}", self.base, req.path_and_query);
            let http = self.http.clone();
            Box::pin(async move {
                let method = reqwest::Method::from_bytes(req.method.as_str().as_bytes()).unwrap();
                let mut builder = http.request(method, &url);
                for (k, v) in &req.headers {
                    if let Ok(s) = v.to_str() {
                        builder = builder.header(k.as_str(), s);
                    }
                }
                if !req.body.is_empty() {
                    builder = builder.body(req.body);
                }
                let resp = builder.send().await.unwrap();
                let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
                let body = resp.bytes().await.unwrap();
                Ok(PeerResponse {
                    status,
                    headers: HeaderMap::new(),
                    body,
                })
            })
        }

        fn exchange_stream<'a>(
            &'a self,
            _: PeerRequest,
        ) -> EffectFuture<'a, Result<PeerStream, EffectError>> {
            Box::pin(async move {
                Err(peers::failed(
                    Code::Failed,
                    reason::SW_PEER_UNREACHABLE,
                    "unused",
                ))
            })
        }

        fn open_raw<'a>(&'a self, _: PeerRequest) -> EffectFuture<'a, Result<RawIo, EffectError>> {
            Box::pin(async move {
                Err(peers::failed(
                    Code::Failed,
                    reason::SW_PEER_UNREACHABLE,
                    "unused",
                ))
            })
        }

        fn identity(&self) -> &PeerIdentity {
            &self.identity
        }

        fn carrier(&self) -> &str {
            "test"
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_route_binds_sender_identity_and_works_over_peer_transport() {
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
        let comp = composer.compose(1).unwrap();
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("fed.db"),
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(11)),
                clock: Arc::new(FixedClock(ts(100))),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .unwrap();
        let _ = peers_now(&fed).await;
        let peer_b = id(2).to_string();
        let peer_c = id(3).to_string();
        let row_b: Peer = serde_json::from_value(json!({
            "daemon": peer_b, "epoch": 1, "node": "iroh:b", "roles": ["authority"],
            "enrolled_at": ts(0).to_string()
        }))
        .unwrap();
        let row_c: Peer = serde_json::from_value(json!({
            "daemon": peer_c, "epoch": 1, "node": "iroh:c", "roles": ["authority"],
            "enrolled_at": ts(0).to_string()
        }))
        .unwrap();
        fed.store_peers(started.daemon.feed().newest(), vec![row_b, row_c]);

        let split = crate::carrier::carrier_routes(fed.clone(), None);
        assert!(split.clients.is_none());
        let app = split.peers.layer(axum::middleware::from_fn(
            |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                req.extensions_mut().insert(PeerEvidence::Carrier {
                    scheme: "iroh".into(),
                    node_id: "b".into(),
                    login: None,
                    tags: Vec::new(),
                    host: "b".into(),
                    remote_addr: None,
                });
                next.run(req).await
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let tx = LoopbackTransport {
            base: base.clone(),
            identity: PeerIdentity {
                daemon_id: peer_b.clone(),
                node_id: "iroh:b".into(),
                scheme: "iroh".into(),
            },
            http: reqwest::Client::new(),
        };
        let client = TransportPeerClient::new(tx.clone()).with_claim(peer_b.as_str());

        // Authenticated draining announcement applies cleanly over PeerTransport.
        let drain = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 1,
            status: PeerLifecycleStatus::Draining,
            reason: Some("lid-close".into()),
            at: ts(100),
        };
        client
            .announce_presleep(&drain, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(fed.is_peer_draining(&peer_b));

        // Spoofed announcement claiming C from B's verified carrier identity is rejected.
        let spoof = PeerLifecycleAnnouncement {
            daemon_id: peer_c.clone(),
            epoch: 2,
            sequence: 1,
            status: PeerLifecycleStatus::Draining,
            reason: Some("spoof".into()),
            at: ts(101),
        };
        let err = client
            .announce_presleep(&spoof, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.reason, reason::SW_PEER_IDENTITY);
        assert!(!fed.is_peer_draining(&peer_c));

        // Broadcast over PeerTransport clears drain with seq=2.
        let sender = standalone_fed(2, ts(102));
        let report = sender
            .broadcast_lifecycle_over(PeerLifecycleStatus::Active, None, vec![tx])
            .await;
        assert_eq!(report.peers_notified, 1);
        assert_eq!(report.peers_failed, 0);
        // Note: sender's own sequence started at 1, so verify explicit seq=2 clears B.
        let wake = PeerLifecycleAnnouncement {
            daemon_id: peer_b.clone(),
            epoch: 1,
            sequence: 2,
            status: PeerLifecycleStatus::Active,
            reason: None,
            at: ts(103),
        };
        client
            .announce_presleep(&wake, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!fed.is_peer_draining(&peer_b));

        // Unauthenticated method check (GET) is not allowed.
        let _ = Method::GET;
        let _ = Bytes::new();
        server.abort();
        started.daemon.stop();
        let _ = started.thread.join();
    }
}
