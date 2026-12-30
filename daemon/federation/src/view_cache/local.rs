//! Cursor-keyed local `peers` View and own-heartbeat cache slots hosted by
//! [`super::CatalogueCache`] so [`crate::Federation`] maintains a single unified cache.

use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use sw_kernel::Cursor;

use crate::peers::Peer;

#[derive(Debug, Default)]
struct LocalViewSlots {
    peers: Option<(Option<Cursor>, u64, Arc<Vec<Peer>>)>,
    peers_gen: u64,
    heartbeat: Option<(Option<Cursor>, Option<Timestamp>)>,
}

/// Unified cache slot for daemon-local `peers` View rows and own heartbeat timestamp.
#[derive(Debug, Default)]
pub(super) struct LocalCache(Mutex<LocalViewSlots>);

impl LocalCache {
    pub(super) fn cached_heartbeat(&self, newest: Option<Cursor>) -> Option<Option<Timestamp>> {
        let local = self.0.lock().ok()?;
        let (at, hb) = local.heartbeat?;
        (at == newest).then_some(hb)
    }

    pub(super) fn store_heartbeat(&self, newest: Option<Cursor>, hb: Option<Timestamp>) {
        if let Ok(mut local) = self.0.lock() {
            local.heartbeat = Some((newest, hb));
        }
    }

    pub(super) fn cached_peers(
        &self,
        newest: Option<Cursor>,
    ) -> Option<(u64, Arc<Vec<Peer>>)> {
        let local = self.0.lock().ok()?;
        let (at, generation, peers) = local.peers.as_ref()?;
        (*at == newest).then(|| (*generation, Arc::clone(peers)))
    }

    pub(super) fn store_peers(
        &self,
        newest: Option<Cursor>,
        peers: Vec<Peer>,
    ) -> (u64, Arc<Vec<Peer>>) {
        let Ok(mut local) = self.0.lock() else {
            return (0, Arc::new(peers));
        };
        let unchanged = local
            .peers
            .as_ref()
            .is_some_and(|(_, _, prev)| prev.as_ref() == &peers);
        if !unchanged || local.peers_gen == 0 {
            local.peers_gen = local.peers_gen.wrapping_add(1);
        }
        let generation = local.peers_gen;
        let arc = if unchanged && let Some((_, _, prev)) = &local.peers {
            Arc::clone(prev)
        } else {
            Arc::new(peers)
        };
        local.peers = Some((newest, generation, Arc::clone(&arc)));
        (generation, arc)
    }

    pub(super) fn invalidate_peers(&self) {
        if let Ok(mut local) = self.0.lock() {
            local.peers = None;
        }
    }
}
