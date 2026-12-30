//! Per-peer concurrent QUIC stream quotas for `sw-peers/1`.
//!
//! Enforced directly in [`crate::router::IrohCarrierRouter`] on every accepted `sw-peers/1`
//! bidirectional stream (HTTP/1.1 requests and `Upgrade: sw-tcp` peer tunnels alike) so a single
//! enrolled peer cannot exhaust daemon file descriptors or worker tasks.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use iroh::EndpointId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Default maximum concurrent active `sw-peers/1` bi-streams permitted per peer (`<= 128`).
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 128;

/// Per-peer concurrent `sw-peers/1` stream quota tracker.
#[derive(Debug)]
pub struct PeerStreamQuotas {
    max_per_peer: usize,
    peers: Mutex<HashMap<EndpointId, Arc<Semaphore>>>,
}

impl PeerStreamQuotas {
    /// Creates a quota table permitting at most `max_per_peer` concurrent streams per peer
    /// endpoint.
    #[must_use]
    pub fn new(max_per_peer: usize) -> Self {
        Self {
            max_per_peer: max_per_peer.max(1),
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Configured per-peer stream limit.
    #[must_use]
    pub fn max_per_peer(&self) -> usize {
        self.max_per_peer
    }

    /// Attempts to acquire one stream permit for `peer` without blocking.
    pub fn try_acquire(&self, peer: EndpointId) -> Option<OwnedSemaphorePermit> {
        let sem = {
            let mut map = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(
                map.entry(peer)
                    .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_peer))),
            )
        };
        sem.try_acquire_owned().ok()
    }

    /// Current active stream count for `peer`.
    #[must_use]
    pub fn active_for(&self, peer: EndpointId) -> usize {
        let map = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&peer).map_or(0, |sem| {
            self.max_per_peer.saturating_sub(sem.available_permits())
        })
    }
}

impl Default for PeerStreamQuotas {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_STREAMS_PER_PEER)
    }
}
