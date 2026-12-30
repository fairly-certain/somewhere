//! Authority replication exchange loop and link-level replication helper for [`crate::sync`].

use std::sync::atomic::Ordering;

use jiff::SignedDuration;
use sw_kernel::{Code, EffectError};

use super::{Exchanged, LARGE_LAG_RESNAPSHOT_THRESHOLD};
use crate::client::PeerError;
use crate::link_state::SyncState;
use crate::links::Answer;
use crate::peers::{Peer, failed};
use crate::replica::{Ask, Position, Replica, reason};
use crate::sync_endpoints::{
    PeerEndpoints, addresses_of, check_peer_identity, fetch_page_with_fallback,
    fetch_snapshot_with_fallback, peer_error_to_effect,
};
use crate::{Federation, Node};

/// The most requests one exchange makes, so one authority with a long log cannot hold its
/// probe; the next pass reads on.
const REQUESTS: usize = 64;
/// Maximum elapsed clock time spent in one exchange turn before yielding and rescheduling.
const EXCHANGE_TURN_BUDGET: SignedDuration = SignedDuration::from_secs(20);

/// Replicates `peer` until it has caught up or the exchange made its most requests: pages
/// after the cursor, a bounded snapshot when there is none or the authority says the
/// cursor is outside what it holds. Prefers any custom [`sw_peer_transport::PeerTransport`]
/// registered for `peer.daemon` before falling back to Tailscale `node`.
pub(crate) async fn exchange(
    federation: &Federation,
    node: Option<&Node>,
    peer: &Peer,
) -> Result<Exchanged, EffectError> {
    let daemon = federation.daemon()?;
    let me = daemon.info().id.to_string();
    let registry = daemon.registry();
    let heartbeat = sw_kernel::HEARTBEAT;
    let custom_tx = federation.peer_transport_for(&peer.daemon).await;
    if let Some(tx) = &custom_tx {
        crate::transport_registry::verify_transport_identity(peer, tx.identity())?;
    }
    let mut endpoints = if custom_tx.is_none() {
        Some(PeerEndpoints::new(addresses_of(peer)?))
    } else {
        None
    };
    let custom_client = custom_tx
        .map(|tx| crate::transport_client::TransportPeerClient::new(tx).with_claim(me.clone()));
    let replicas = &federation.replicas;
    let empty = replicas.empty().clone();
    replicas.with(&peer.daemon, |r| r.observe_enrolled_epoch(peer.epoch));
    let started = federation.now();
    let mut out = Exchanged {
        through: 0,
        last: 0,
        snapshots: 0,
        pages: 0,
        sync_state: SyncState::Current,
    };
    let mut result = Ok(());
    let mut discretionary_resnapshot = false;
    let mut caught_up = false;
    let mut snapshot_expired_count = 0u32;
    for step in 0..REQUESTS {
        if step > 0 && federation.now().duration_since(started) >= EXCHANGE_TURN_BUDGET {
            break;
        }
        let Some(ask) = replicas.with(&peer.daemon, |r| r.ask()) else {
            break;
        };
        match ask {
            Ask::Page { after } => {
                let fetched = if let Some(client) = &custom_client {
                    client
                        .page(after, super::BYTES, crate::client::REPLICATION_TIMEOUT)
                        .await
                        .map_err(|err| {
                            if err.reason == reason::SW_REPLICA_RESNAPSHOT {
                                PeerError::Expired {
                                    address: peer.daemon.clone(),
                                    reason: err.reason.as_str().to_owned(),
                                    message: err.message,
                                }
                            } else {
                                crate::transport_client::peer_error_from_effect(&peer.daemon, err)
                            }
                        })
                        .map(|body| (body, None))
                } else if let (Some(node), Some(eps)) = (node, endpoints.as_mut()) {
                    fetch_page_with_fallback(node, peer, &me, after, eps)
                        .await
                        .map(|ans| (ans.body, Some(ans.identity)))
                } else {
                    result = Err(failed(
                        Code::AuthorityUnavailable,
                        crate::peers::reason::SW_PEER_UNREACHABLE,
                        format!("{} has no reachable peer transport", peer.daemon),
                    ));
                    break;
                };
                match fetched {
                    Ok((page_body, ts_identity)) => {
                        if let (Some(identity), Some(eps)) = (ts_identity, endpoints.as_ref())
                            && let Err(e) = check_peer_identity(eps.active(), peer, &identity)
                        {
                            result = Err(e);
                            break;
                        }
                        let page_through = crate::wire::u64_of(page_body.through);
                        let page_last = crate::wire::u64_of(page_body.last);
                        out.pages += 1;
                        out.through = page_through;
                        out.last = page_last;
                        let receipt = replicas
                            .with(&peer.daemon, |r| {
                                let before_rev = r.fold_revision();
                                let before_hb = r.heartbeat_at();
                                let res = r.receive(&page_body, registry, &me, heartbeat);
                                let fold_changed = r.fold_revision() != before_rev;
                                let hb_changed = r.heartbeat_at() != before_hb;
                                (res, fold_changed, hb_changed)
                            })
                            .unwrap_or_else(|| {
                                (
                                    Err(failed(
                                        Code::Failed,
                                        reason::SW_REPLICA_ENTRY,
                                        "the replicas are poisoned",
                                    )),
                                    false,
                                    false,
                                )
                            });
                        if receipt.1 {
                            replicas.view_folds.fetch_add(1, Ordering::Relaxed);
                        }
                        if receipt.1 || receipt.2 {
                            replicas.bump_revision();
                        }
                        if receipt.0.as_ref().is_ok_and(|receipt| receipt.added != 0) {
                            replicas.journal_changes.send_replace(());
                        }
                        match receipt.0 {
                            Ok(receipt) if receipt.caught_up => {
                                caught_up = true;
                                break;
                            }
                            Ok(_) => {
                                let lag = page_last.saturating_sub(page_through);
                                if lag > LARGE_LAG_RESNAPSHOT_THRESHOLD && !discretionary_resnapshot
                                {
                                    discretionary_resnapshot = true;
                                    tracing::info!(
                                        origin = %peer.daemon,
                                        through = page_through,
                                        last = page_last,
                                        lag,
                                        "federation.replica: large backlog detected; switching to bounded snapshot"
                                    );
                                    replicas.with(&peer.daemon, Replica::resnapshot);
                                }
                            }
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                    Err(PeerError::Expired { message, .. }) => {
                        tracing::info!(origin = %peer.daemon, %message, "federation.replica: resnapshot");
                        replicas.with(&peer.daemon, Replica::resnapshot);
                    }
                    Err(e) => {
                        result = Err(peer_error_to_effect(peer, e));
                        break;
                    }
                }
            }
            Ask::Snapshot { seq, offset } => {
                let fetched = if let Some(client) = &custom_client {
                    client
                        .snapshot(
                            seq,
                            offset,
                            super::BYTES,
                            crate::client::REPLICATION_TIMEOUT,
                        )
                        .await
                        .map_err(|err| {
                            if err.reason == reason::SW_REPLICA_RESNAPSHOT {
                                PeerError::Expired {
                                    address: peer.daemon.clone(),
                                    reason: err.reason.as_str().to_owned(),
                                    message: err.message,
                                }
                            } else {
                                crate::transport_client::peer_error_from_effect(&peer.daemon, err)
                            }
                        })
                        .map(|body| (body, None))
                } else if let (Some(node), Some(eps)) = (node, endpoints.as_mut()) {
                    fetch_snapshot_with_fallback(node, peer, &me, seq, offset, eps)
                        .await
                        .map(|ans| (ans.body, Some(ans.identity)))
                } else {
                    result = Err(failed(
                        Code::AuthorityUnavailable,
                        crate::peers::reason::SW_PEER_UNREACHABLE,
                        format!("{} has no reachable peer transport", peer.daemon),
                    ));
                    break;
                };
                match fetched {
                    Ok((snap_body, ts_identity)) => {
                        if let (Some(identity), Some(eps)) = (ts_identity, endpoints.as_ref())
                            && let Err(e) = check_peer_identity(eps.active(), peer, &identity)
                        {
                            result = Err(e);
                            break;
                        }
                        let snap_seq = crate::wire::u64_of(snap_body.seq);
                        let whole = replicas
                            .with(&peer.daemon, |r| {
                                r.snapshot(snap_body, &empty, &me, heartbeat)
                            })
                            .unwrap_or(Ok(false));
                        match whole {
                            Ok(true) => {
                                replicas.journal_changes.send_replace(());
                                out.snapshots += 1;
                                out.through = snap_seq;
                                out.last = out.last.max(snap_seq);
                                replicas.view_folds.fetch_add(1, Ordering::Relaxed);
                                replicas.bump_revision();
                            }
                            Ok(false) => {}
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                    Err(PeerError::Expired { message, .. }) => {
                        snapshot_expired_count += 1;
                        tracing::info!(origin = %peer.daemon, %message, "federation.replica: snapshot restarted");
                        replicas.with(&peer.daemon, Replica::resnapshot);
                        if snapshot_expired_count >= 3 {
                            result = Err(failed(
                                Code::Failed,
                                reason::SW_REPLICA_SNAPSHOT,
                                format!(
                                    "{} expired its snapshot repeatedly during one exchange: {message}",
                                    peer.daemon
                                ),
                            ));
                            break;
                        }
                    }
                    Err(e) => {
                        result = Err(peer_error_to_effect(peer, e));
                        break;
                    }
                }
            }
        }
    }
    if result.is_ok() {
        let now = federation.now();
        out.sync_state = replicas
            .with(&peer.daemon, |r| {
                r.contact = Some(now);
                match r.position() {
                    Position::Snapshotting(staged) => SyncState::Snapshotting {
                        offset: staged.next,
                        total: staged.total,
                    },
                    Position::Unplaced => SyncState::Snapshotting {
                        offset: 0,
                        total: 0,
                    },
                    Position::Following { .. } if !caught_up && out.through < out.last => {
                        SyncState::CatchingUp {
                            through: out.through,
                            last: out.last,
                        }
                    }
                    Position::Following { .. } => SyncState::Current,
                }
            })
            .unwrap_or(SyncState::Current);
    }
    replicas.save(&peer.daemon).await;
    result.map(|()| out)
}

/// One exchange as the link records it: the authority's epoch, build, newest replicated
/// heartbeat, and whether replication is still catching up.
pub(crate) async fn replicate(
    federation: &Federation,
    node: Option<&Node>,
    peer: &Peer,
) -> Result<(Answer, SyncState), (Option<String>, String)> {
    let exchanged = exchange(federation, node, peer)
        .await
        .map_err(|e| (Some(e.reason.as_str().to_owned()), e.message))?;
    let (epoch, build, heartbeat_at) = federation
        .replicas
        .with(&peer.daemon, |r| {
            (
                r.epoch(),
                r.build().unwrap_or_default().to_owned(),
                r.heartbeat_at(),
            )
        })
        .unwrap_or_default();
    Ok((
        Answer {
            at: federation.now(),
            epoch,
            build,
            api: None,
            heartbeat_at,
            meta: crate::wire::PeerHelloMeta {
                node_role: peer.node_role,
                account_scopes: peer.account_scopes.clone(),
                draining: false,
                lifecycle_seq: None,
            },
        },
        exchanged.sync_state,
    ))
}
