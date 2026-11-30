//! `swd --rebuild-catalogue` (core-and-federation.md: "A catalogue is rebuilt from
//! authorities when lost. Document the recovery time."). With the daemon stopped, it drops
//! the replicas of origins that are no longer enrolled authorities, then, for each enrolled
//! authority whose hello answers, forgets its replica, takes its bounded snapshot and the
//! entries after it, and verifies the result: one more page must hold nothing new, the
//! cursor must meet the authority's newest position, and every catalogue View must have
//! been restored by this build's fold. An authority whose hello does not answer keeps its
//! replica, and the report says so. The recovery time is the rebuild's own duration, which
//! depends on the authorities' logs and the path to them, so it is reported each time.
//!
//! The first hello is asked again after each connection failure, one second after the
//! first and doubling to ten, until one answers or two minutes pass: a host's `tailscaled`
//! can report itself running before its paths are up.

use std::collections::BTreeMap;
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;

use crate::Federation;
use crate::capabilities::peers_now;
use crate::client::{GREETING_TIMEOUT, PeerError};
use crate::links::Exchange;
use crate::sync;

/// How long the first hello is asked again after a connection failure.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(120);

/// What a rebuild found of one authority.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Verification {
    pub origin: String,
    /// The last position the replica folded, and the authority's newest when asked again.
    pub seq: u64,
    pub last: u64,
    /// The fold digest of each catalogue View the snapshot restored.
    pub folds: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// A rebuild: when it started, how long it took, the first hello's attempts, and each
/// authority's verification.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub started: Timestamp,
    pub seconds: f64,
    pub hello_attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hello_ready_seconds: Option<f64>,
    pub authorities: Vec<Verification>,
}

/// Whether a peer error means this node cannot reach the peer at all yet.
fn connection(error: &PeerError) -> bool {
    matches!(
        error,
        PeerError::Unreachable { .. } | PeerError::Timeout { .. } | PeerError::NotANode { .. }
    )
}

/// Rebuilds the replica of every enrolled authority whose hello answers.
pub async fn rebuild(federation: &Federation) -> Report {
    let started = federation.now();
    let elapsed =
        || Duration::try_from(federation.now().duration_since(started)).unwrap_or_default();
    let mut report = Report {
        started,
        seconds: 0.0,
        hello_attempts: 0,
        hello_ready_seconds: None,
        authorities: Vec::new(),
    };
    let failed = |origin: &str, failure: String| Verification {
        origin: origin.to_owned(),
        failure: Some(failure),
        ..Verification::default()
    };
    let (Ok(daemon), Ok(node)) = (federation.daemon(), federation.node()) else {
        report.authorities.push(failed(
            "",
            "swd runs without its tailnet node, so it reaches no authority".into(),
        ));
        return report;
    };
    let own = daemon.info().id.to_string();
    federation.replicas.load();
    let peers = match peers_now(federation).await {
        Ok(peers) => peers,
        Err(e) => {
            report.authorities.push(failed("", e.message));
            return report;
        }
    };
    let authorities: Vec<_> = peers
        .into_iter()
        .filter(|p| p.active_peer() && Exchange::of(p) == Exchange::Replicate)
        .collect();
    federation
        .replicas
        .prune(&authorities.iter().map(|p| p.daemon.clone()).collect())
        .await;
    let mut wait = Duration::from_secs(1);
    let mut waited = Duration::ZERO;
    let mut greeted: BTreeMap<String, Result<(), String>> = BTreeMap::new();
    while !authorities.is_empty() {
        report.hello_attempts += 1;
        let mut answered = false;
        for peer in &authorities {
            let outcome = match sync::address_of(peer) {
                Ok(address) => {
                    node.client
                        .hello(&address, Some(&own), GREETING_TIMEOUT)
                        .await
                }
                Err(e) => Err(PeerError::Address(e.message)),
            };
            answered |= match &outcome {
                Ok(_) => true,
                Err(e) => !connection(e),
            };
            greeted.insert(
                peer.daemon.clone(),
                outcome.map(|_| ()).map_err(|e| e.to_string()),
            );
        }
        if answered {
            report.hello_ready_seconds = Some(elapsed().as_secs_f64());
            break;
        }
        if elapsed().max(waited) + wait > HELLO_DEADLINE {
            break;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the catalogue rebuild backs off between retries"
        )]
        tokio::time::sleep(wait).await;
        waited = waited.saturating_add(wait);
        wait = (wait * 2).min(Duration::from_secs(10));
    }
    for peer in &authorities {
        if let Some(Err(failure)) = greeted.get(&peer.daemon) {
            report.authorities.push(failed(
                &peer.daemon,
                format!("its hello did not answer, so its replica is kept: {failure}"),
            ));
            continue;
        }
        federation.replicas.forget(&peer.daemon).await;
        let mut v = Verification {
            origin: peer.daemon.clone(),
            ..Verification::default()
        };
        // The snapshot and the entries after it, then one more exchange that must find
        // nothing new.
        for _ in 0..3 {
            match sync::exchange(federation, node, peer).await {
                Ok(exchanged) => {
                    v.seq = exchanged.through;
                    v.last = exchanged.last;
                    if exchanged.pages > 0 && exchanged.through >= exchanged.last {
                        break;
                    }
                }
                Err(e) => {
                    v.failure = Some(e.message);
                    break;
                }
            }
        }
        if v.failure.is_none() {
            let folds = federation.replicas.each(|r| {
                (r.origin == peer.daemon).then(|| {
                    let folds: BTreeMap<String, String> = r
                        .fold()
                        .states()
                        .into_iter()
                        .map(|s| (s.view, s.fold))
                        .collect();
                    let skipped: Vec<String> = r.fold().unfolded().map(str::to_owned).collect();
                    (folds, skipped)
                })
            });
            if let Some((folds, skipped)) = folds.into_iter().flatten().next() {
                v.folds = folds;
                v.skipped = skipped;
            }
            v.verified = v.seq == v.last && v.skipped.is_empty() && !v.folds.is_empty();
        }
        report.authorities.push(v);
    }
    report.seconds = elapsed().as_secs_f64();
    report
}
