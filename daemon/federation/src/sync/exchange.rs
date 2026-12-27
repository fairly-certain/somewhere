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
/// cursor is outside what it holds. Each answer must come from the peer's enrolled node.
pub(crate) async fn exchange(
    federation: &Federation,
    node: &Node,
    peer: &Peer,
) -> Result<Exchanged, EffectError> {
    let daemon = federation.daemon()?;
    let me = daemon.info().id.to_string();
    let registry = daemon.registry();
    let heartbeat = sw_kernel::HEARTBEAT;
    let mut endpoints = PeerEndpoints::new(addresses_of(peer)?);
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
                match fetch_page_with_fallback(node, peer, &me, after, &mut endpoints).await {
                    Ok(answer) => {
                        let address = endpoints.active();
                        if let Err(e) = check_peer_identity(address, peer, &answer.identity) {
                            result = Err(e);
                            break;
                        }
                        out.pages += 1;
                        out.through = answer.body.through;
                        out.last = answer.body.last;
                        let receipt = replicas
                            .with(&peer.daemon, |r| {
                                let before_rev = r.fold_revision();
                                let before_hb = r.heartbeat_at();
                                let res = r.receive(&answer.body, registry, &me, heartbeat);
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
                                let lag = answer.body.last.saturating_sub(answer.body.through);
                                if lag > LARGE_LAG_RESNAPSHOT_THRESHOLD && !discretionary_resnapshot
                                {
                                    discretionary_resnapshot = true;
                                    tracing::info!(
                                        origin = %peer.daemon,
                                        through = answer.body.through,
                                        last = answer.body.last,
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
                match fetch_snapshot_with_fallback(node, peer, &me, seq, offset, &mut endpoints)
                    .await
                {
                    Ok(answer) => {
                        let address = endpoints.active();
                        if let Err(e) = check_peer_identity(address, peer, &answer.identity) {
                            result = Err(e);
                            break;
                        }
                        let snap_seq = answer.body.seq;
                        let whole = replicas
                            .with(&peer.daemon, |r| {
                                r.snapshot(answer.body, &empty, &me, heartbeat)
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
    node: &Node,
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
                hlc: None,
                draining: false,
            },
        },
        exchanged.sync_state,
    ))
}
