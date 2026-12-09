//! Live connection registry and instant revocation teardown.
//!
//! Tracks active `iroh` connections via [`WeakConnectionHandle`] so the registry never keeps
//! dropped connections alive or leaks `Arc` handles on long-lived daemons. Each connection
//! cleans up its own entry when [`WeakConnectionHandle::closed`] resolves, and revocation
//! calls (`revoke_endpoint`, `revoke_daemon`, `revoke_client_device`) immediately invoke
//! [`Connection::close`] and flip the connection's cancellation channel so active tunnels and
//! SSE streams abort mid-flight.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use iroh::EndpointId;
use iroh::endpoint::{Connection, WeakConnectionHandle};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::{APP_ERR_REVOKED, iroh_endpoint_from_key};

/// Who owns a tracked connection, for indexed revocation by daemon ID or client device ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionSubject {
    /// Unenrolled or enrolling node on `sw-hello/1`.
    Hello,
    /// Enrolled peer daemon on `sw-peers/1`.
    PeerDaemon { daemon_id: String },
    /// Enrolled remote/mobile client device on `sw-client/1`.
    ClientDevice {
        device_id: String,
        device_key: String,
    },
}

#[derive(Debug)]
struct TrackedConnection {
    stable_id: usize,
    weak: WeakConnectionHandle,
    alpn: Vec<u8>,
    subject: ConnectionSubject,
    cancel_tx: watch::Sender<bool>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    by_endpoint: HashMap<EndpointId, Vec<TrackedConnection>>,
    by_daemon: HashMap<String, HashSet<EndpointId>>,
    by_device: HashMap<String, HashSet<EndpointId>>,
}

impl RegistryInner {
    fn prune_empty_indexes(&mut self, endpoint_id: EndpointId) {
        if let Some(entries) = self.by_endpoint.get(&endpoint_id) {
            if !entries.is_empty() {
                return;
            }
            self.by_endpoint.remove(&endpoint_id);
        }
        self.by_daemon.retain(|_, set| {
            set.remove(&endpoint_id);
            !set.is_empty()
        });
        self.by_device.retain(|_, set| {
            set.remove(&endpoint_id);
            !set.is_empty()
        });
    }

    fn remove_stable_id(&mut self, endpoint_id: EndpointId, stable_id: usize) {
        if let Some(entries) = self.by_endpoint.get_mut(&endpoint_id) {
            entries.retain(|entry| entry.stable_id != stable_id);
        }
        self.prune_empty_indexes(endpoint_id);
    }
}

/// Active `iroh` connection registry supporting instant live revocation.
#[derive(Debug, Default)]
pub struct ConnectionRegistry {
    inner: Mutex<RegistryInner>,
    reapers: Mutex<JoinSet<()>>,
}

impl ConnectionRegistry {
    /// Creates an empty connection registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active [`Connection`] under `subject` and returns a cancellation receiver
    /// that turns `true` as soon as the connection is revoked or explicitly closed.
    ///
    /// Uses a [`WeakConnectionHandle`] internally and spawns a lightweight cleanup task bound
    /// to `weak.closed()` so closed connections are pruned automatically without leaking.
    pub fn register(
        self: &Arc<Self>,
        conn: &Connection,
        subject: ConnectionSubject,
    ) -> watch::Receiver<bool> {
        let endpoint_id = conn.remote_id();
        let stable_id = conn.stable_id();
        let alpn = conn.alpn().to_vec();
        let weak = conn.weak_handle();
        let closed = weak.closed();
        let (cancel_tx, cancel_rx) = watch::channel(false);

        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            match &subject {
                ConnectionSubject::PeerDaemon { daemon_id } => {
                    inner
                        .by_daemon
                        .entry(daemon_id.clone())
                        .or_default()
                        .insert(endpoint_id);
                }
                ConnectionSubject::ClientDevice { device_id, .. } => {
                    inner
                        .by_device
                        .entry(device_id.clone())
                        .or_default()
                        .insert(endpoint_id);
                }
                ConnectionSubject::Hello => {}
            }
            inner
                .by_endpoint
                .entry(endpoint_id)
                .or_default()
                .push(TrackedConnection {
                    stable_id,
                    weak,
                    alpn,
                    subject,
                    cancel_tx,
                });
        }

        let registry = Arc::downgrade(self);
        let mut reapers = self.reapers.lock().unwrap_or_else(PoisonError::into_inner);
        while reapers.try_join_next().is_some() {}
        reapers.spawn(async move {
            let _ = closed.await;
            if let Some(reg) = registry.upgrade() {
                let mut inner = reg.inner.lock().unwrap_or_else(PoisonError::into_inner);
                inner.remove_stable_id(endpoint_id, stable_id);
            }
        });

        cancel_rx
    }

    /// Immediately closes every active connection for `id` with `reason`.
    pub fn revoke_endpoint(&self, id: EndpointId, reason: &[u8]) -> usize {
        let drained = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let entries = inner.by_endpoint.remove(&id).unwrap_or_default();
            inner.prune_empty_indexes(id);
            entries
        };
        close_tracked(drained, reason)
    }

    /// Immediately closes every active connection associated with peer daemon `daemon_id`.
    pub fn revoke_daemon(&self, daemon_id: &str) -> usize {
        let to_close = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let endpoints = inner.by_daemon.remove(daemon_id).unwrap_or_default();
            let mut drained = Vec::new();
            for endpoint_id in endpoints {
                if let Some(entries) = inner.by_endpoint.get_mut(&endpoint_id) {
                    let mut keep = Vec::with_capacity(entries.len());
                    for entry in entries.drain(..) {
                        let matches = match &entry.subject {
                            ConnectionSubject::PeerDaemon { daemon_id: id } => id == daemon_id,
                            ConnectionSubject::Hello => true,
                            ConnectionSubject::ClientDevice { .. } => false,
                        };
                        if matches {
                            drained.push(entry);
                        } else {
                            keep.push(entry);
                        }
                    }
                    *entries = keep;
                }
                inner.prune_empty_indexes(endpoint_id);
            }
            drained
        };
        let reason = format!("peer daemon revoked: {daemon_id}");
        close_tracked(to_close, reason.as_bytes())
    }

    /// Immediately closes every active `sw-client/1` connection associated with `device_id`.
    pub fn revoke_client_device(&self, device_id: &str) -> usize {
        let to_close = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let endpoints = inner.by_device.remove(device_id).unwrap_or_default();
            let mut drained = Vec::new();
            for endpoint_id in endpoints {
                if let Some(entries) = inner.by_endpoint.get_mut(&endpoint_id) {
                    let mut keep = Vec::with_capacity(entries.len());
                    for entry in entries.drain(..) {
                        let matches = matches!(
                            &entry.subject,
                            ConnectionSubject::ClientDevice { device_id: id, .. } if id == device_id
                        );
                        if matches {
                            drained.push(entry);
                        } else {
                            keep.push(entry);
                        }
                    }
                    *entries = keep;
                }
                inner.prune_empty_indexes(endpoint_id);
            }
            drained
        };
        let reason = format!("client device revoked: {device_id}");
        close_tracked(to_close, reason.as_bytes())
    }

    /// Immediately closes active `sw-client/1` connections matching `device_id` or `device_key`.
    pub fn revoke_client_device_record(&self, device_id: &str, device_key: &str) -> usize {
        let mut closed = self.revoke_client_device(device_id);
        if let Some(endpoint_id) = iroh_endpoint_from_key(device_key) {
            let extra = {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let mut drained = Vec::new();
                if let Some(entries) = inner.by_endpoint.get_mut(&endpoint_id) {
                    let mut keep = Vec::with_capacity(entries.len());
                    for entry in entries.drain(..) {
                        if matches!(entry.subject, ConnectionSubject::ClientDevice { .. }) {
                            drained.push(entry);
                        } else {
                            keep.push(entry);
                        }
                    }
                    *entries = keep;
                }
                inner.prune_empty_indexes(endpoint_id);
                drained
            };
            let reason = format!("client device revoked: {device_id}");
            closed += close_tracked(extra, reason.as_bytes());
        }
        closed
    }

    /// Closes every tracked connection across all ALPNs (used on carrier shutdown).
    pub fn close_all(&self, reason: &[u8]) -> usize {
        let drained = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.by_daemon.clear();
            inner.by_device.clear();
            inner
                .by_endpoint
                .drain()
                .flat_map(|(_, entries)| entries)
                .collect::<Vec<_>>()
        };
        close_tracked(drained, reason)
    }

    /// Total number of currently tracked active connections.
    #[must_use]
    pub fn active_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.by_endpoint.values().map(Vec::len).sum()
    }

    /// Number of currently tracked active connections for `id`.
    #[must_use]
    pub fn active_for_endpoint(&self, id: EndpointId) -> usize {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.by_endpoint.get(&id).map_or(0, Vec::len)
    }

    /// Active ALPNs currently tracked for `id`.
    #[must_use]
    pub fn active_alpns(&self, id: EndpointId) -> Vec<Vec<u8>> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner
            .by_endpoint
            .get(&id)
            .map(|entries| entries.iter().map(|e| e.alpn.clone()).collect())
            .unwrap_or_default()
    }
}

fn close_tracked(entries: Vec<TrackedConnection>, reason: &[u8]) -> usize {
    let mut closed = 0;
    for entry in entries {
        let _ = entry.cancel_tx.send(true);
        if let Some(conn) = entry.weak.upgrade() {
            conn.close(APP_ERR_REVOKED, reason);
            closed += 1;
        }
    }
    closed
}
