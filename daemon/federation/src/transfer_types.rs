//! Wire types, session table, and backend trait for authenticated federated peer transfers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::{EffectError, EffectFuture};
use tokio::sync::watch;

use crate::peers::Peer;

/// Header carrying the short-lived, scope-bound session proof (never placed in URLs or logs).
pub const TRANSFER_PROOF_HEADER: &str = "x-sw-transfer-proof";

/// Header carrying the per-chunk lowercase 64-hex SHA-256 digest on range responses.
pub const TRANSFER_CHUNK_SHA_HEADER: &str = "x-sw-chunk-sha256";

/// Header carrying the total source byte length on range responses.
pub const TRANSFER_TOTAL_SIZE_HEADER: &str = "x-sw-total-size";

/// Header indicating whether a range response reached EOF (`"true"` or `"false"`).
pub const TRANSFER_EOF_HEADER: &str = "x-sw-eof";

/// Default per-range chunk ceiling for peer binary streaming (512 KiB).
pub const DEFAULT_PEER_TRANSFER_CHUNK_BYTES: u64 = 512 * 1024;

/// Maximum per-range body size accepted or served on a single peer HTTP call (4 MiB).
pub const MAX_PEER_TRANSFER_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Default session lifetime (5 minutes).
pub const DEFAULT_PEER_TRANSFER_TTL_SECS: i64 = 300;

/// Maximum session lifetime (15 minutes).
pub const MAX_PEER_TRANSFER_TTL_SECS: i64 = 900;

/// Maximum concurrent active peer transfer sessions held by one daemon.
pub const MAX_ACTIVE_PEER_TRANSFER_SESSIONS: usize = 128;

/// Reason codes emitted by the federated peer transfer data plane.
pub mod reason {
    use sw_kernel::Reason;

    pub const SW_TRANSFER_REVOKED: Reason = Reason::new("SW_TRANSFER_REVOKED");
    pub const SW_TRANSFER_NETWORK_FORBIDDEN: Reason = Reason::new("SW_TRANSFER_NETWORK_FORBIDDEN");
    pub const SW_TRANSFER_INTEGRITY: Reason = Reason::new("SW_TRANSFER_INTEGRITY");
    pub const SW_TRANSFER_UNSUPPORTED: Reason = Reason::new("SW_TRANSFER_UNSUPPORTED");
    pub const SW_TRANSFER_RESUME_EXPIRED: Reason = Reason::new("SW_TRANSFER_RESUME_EXPIRED");
    pub const SW_TRANSFER_GENERATION_CHANGED: Reason =
        Reason::new("SW_TRANSFER_GENERATION_CHANGED");
}

/// Direction of a federated peer transfer session relative to the remote calling peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerTransferDirection {
    /// Remote peer pulls bytes from this host's machine or artefact store.
    Pull,
    /// Remote peer pushes bytes into this host's machine staging area.
    Push,
}

/// Target resource served by a peer transfer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerTransferTarget {
    /// Regular file inside a running machine owned by this host.
    MachineFile {
        machine: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_generation: Option<u64>,
    },
    /// Context-owned durable offload artefact held in this host's private disk store.
    OffloadArtifact {
        artifact_id: String,
        context: String,
    },
}

/// Request body for `POST /v1/peers/transfers/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTransferOpenRequest {
    pub direction: PeerTransferDirection,
    pub target: PeerTransferTarget,
    /// Network scope policy (`"local_only"` is refused with `SW_TRANSFER_NETWORK_FORBIDDEN`).
    #[serde(default = "default_approved_scope")]
    pub network_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<i64>,
}

fn default_approved_scope() -> String {
    "approved_network".to_owned()
}

/// Response body for `POST /v1/peers/transfers/sessions`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PeerTransferOpenResponse {
    pub session_id: String,
    /// Short-lived proof presented only in `X-Sw-Transfer-Proof` (redacted in `Debug`).
    pub transfer_proof: String,
    pub direction: PeerTransferDirection,
    pub chunk_bytes: u64,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl fmt::Debug for PeerTransferOpenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerTransferOpenResponse")
            .field("session_id", &self.session_id)
            .field("transfer_proof", &"<redacted>")
            .field("direction", &self.direction)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("expires_at", &self.expires_at)
            .field("total_size", &self.total_size)
            .field("generation", &self.generation)
            .finish()
    }
}

/// Request body for `POST /v1/peers/transfers/{session_id}/commit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerTransferCommitRequest {
    pub expected_size: u64,
    pub expected_sha256: String,
    pub mode: u32,
}

/// Verified receipt returned by `POST /v1/peers/transfers/{session_id}/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTransferCommitReceipt {
    pub session_id: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

/// Metadata answered by [`PeerTransferBackend::open_session`].
#[derive(Debug, Clone)]
pub struct OpenedPeerTransfer {
    pub total_size: Option<u64>,
    pub sha256: Option<String>,
    pub generation: Option<u64>,
    pub mode: Option<u32>,
    pub max_chunk_bytes: u64,
}

/// Range bytes answered by [`PeerTransferBackend::read_range`].
#[derive(Debug, Clone)]
pub struct PeerTransferRangeData {
    pub bytes: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

/// Composition-root hook implemented in `swd` bridging `/v1/peers/transfers/...` to local
/// `FileTransfer` machine instances and `OffloadArtifactStore`.
pub trait PeerTransferBackend: std::any::Any + Send + Sync + fmt::Debug {
    fn open_session<'a>(
        &'a self,
        caller: &'a Peer,
        session_id: &'a str,
        req: &'a PeerTransferOpenRequest,
    ) -> EffectFuture<'a, Result<OpenedPeerTransfer, EffectError>>;

    fn read_range<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        offset: u64,
        length: u64,
    ) -> EffectFuture<'a, Result<PeerTransferRangeData, EffectError>>;

    fn stage_write_range<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        offset: u64,
        data: Vec<u8>,
    ) -> EffectFuture<'a, Result<(), EffectError>>;

    fn commit_session<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
        expected_generation: Option<u64>,
        commit: &'a PeerTransferCommitRequest,
    ) -> EffectFuture<'a, Result<PeerTransferCommitReceipt, EffectError>>;

    fn abort_session<'a>(
        &'a self,
        session_id: &'a str,
        target: &'a PeerTransferTarget,
    ) -> EffectFuture<'a, Result<(), EffectError>>;
}

#[derive(Clone)]
pub(crate) struct ActiveSession {
    pub(crate) peer_daemon: String,
    pub(crate) proof: String,
    pub(crate) direction: PeerTransferDirection,
    pub(crate) target: PeerTransferTarget,
    pub(crate) generation: Option<u64>,
    pub(crate) chunk_bytes: u64,
    pub(crate) expires_at: Timestamp,
    pub(crate) revoked_tx: watch::Sender<bool>,
}

/// In-memory session table bound to a [`crate::Federation`] instance; immediately cancels active
/// transfers when `Federation::notify_peer_revoked` fires.
#[derive(Default)]
pub(crate) struct PeerTransferSessions {
    pub(crate) sessions: Mutex<BTreeMap<String, ActiveSession>>,
    cleanup: Mutex<tokio::task::JoinSet<()>>,
    pending_aborts: Mutex<Vec<(String, PeerTransferTarget)>>,
}

impl PeerTransferSessions {
    pub(crate) fn schedule_abort(
        &self,
        backend: Arc<dyn PeerTransferBackend>,
        aborted: Vec<(String, PeerTransferTarget)>,
    ) {
        if aborted.is_empty() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            self.pending_aborts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(aborted);
            return;
        }
        let mut tasks = self.cleanup.lock().unwrap_or_else(PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            for (session_id, target) in aborted {
                let _ = backend.abort_session(&session_id, &target).await;
            }
        });
    }

    pub(crate) async fn drain_aborts(&self, backend: Option<Arc<dyn PeerTransferBackend>>) {
        let pending = std::mem::take(
            &mut *self
                .pending_aborts
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if let Some(backend) = backend {
            for (session_id, target) in pending {
                let _ = backend.abort_session(&session_id, &target).await;
            }
        }
        let mut tasks =
            std::mem::take(&mut *self.cleanup.lock().unwrap_or_else(PoisonError::into_inner));
        while tasks.join_next().await.is_some() {}
    }

    /// Cancels and removes all sessions owned by `daemon_id`, returning aborted `(session_id, target)`
    /// push sessions so their staging can be cleaned up asynchronously.
    pub(crate) fn revoke_peer(&self, daemon_id: &str) -> Vec<(String, PeerTransferTarget)> {
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let keys: Vec<String> = guard
            .iter()
            .filter(|(_, s)| s.peer_daemon == daemon_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut to_abort = Vec::new();
        for key in keys {
            if let Some(session) = guard.remove(&key) {
                session.revoked_tx.send_replace(true);
                if session.direction == PeerTransferDirection::Push {
                    to_abort.push((key, session.target));
                }
            }
        }
        to_abort
    }

    pub(crate) fn prune_expired(&self, now: Timestamp) -> Vec<(String, PeerTransferTarget)> {
        let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let expired: Vec<String> = guard
            .iter()
            .filter(|(_, s)| s.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let mut to_abort = Vec::new();
        for key in expired {
            if let Some(session) = guard.remove(&key) {
                session.revoked_tx.send_replace(true);
                if session.direction == PeerTransferDirection::Push {
                    to_abort.push((key, session.target));
                }
            }
        }
        to_abort
    }

    /// Number of currently active peer transfer sessions (diagnostics/tests).
    pub(crate) fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl fmt::Debug for PeerTransferSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("PeerTransferSessions")
            .field("active_count", &count)
            .finish()
    }
}
