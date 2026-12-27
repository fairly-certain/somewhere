//! Durable share records, persistence helpers, and pending-revocation retry queue for
//! [`super::ShareManager`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_bundle::ingress_role::{IngressExposeRequest, IngressRevokeRequest, IngressScope};
use sw_family_ingress::{ActiveShare, HostRewrite, IngressError, ServiceEndpoint, ShareScope};
use tokio::sync::oneshot;

const LISTENER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct LiveShare {
    pub(super) record: StoredShare,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
}

pub(super) struct ShareState {
    pub(super) shares: BTreeMap<String, LiveShare>,
    pub(super) pending_revocations: BTreeMap<String, PendingRevocation>,
    pub(super) in_flight_revocations: BTreeMap<String, u64>,
    pub(super) next_revoke_attempt: u64,
}

impl ShareState {
    pub(super) fn new(
        shares: BTreeMap<String, LiveShare>,
        pending_revocations: BTreeMap<String, PendingRevocation>,
    ) -> Self {
        Self {
            shares,
            pending_revocations,
            in_flight_revocations: BTreeMap::new(),
            next_revoke_attempt: 1,
        }
    }

    pub(super) fn claim_revoke(&mut self, share_id: &str) -> u64 {
        let token = self.next_revoke_attempt;
        self.next_revoke_attempt = self.next_revoke_attempt.wrapping_add(1).max(1);
        self.in_flight_revocations
            .insert(share_id.to_owned(), token);
        token
    }

    pub(super) fn release_revoke(&mut self, share_id: &str, token: u64) {
        if self.in_flight_revocations.get(share_id) == Some(&token) {
            self.in_flight_revocations.remove(share_id);
        }
    }

    pub(super) fn claim_pending_retries(&mut self) -> Vec<(PendingRevocation, u64)> {
        let candidates: Vec<PendingRevocation> = self
            .pending_revocations
            .values()
            .filter(|item| !self.in_flight_revocations.contains_key(&item.share_id))
            .cloned()
            .collect();
        candidates
            .into_iter()
            .map(|item| {
                let token = self.claim_revoke(&item.share_id);
                (item, token)
            })
            .collect()
    }

    pub(super) fn apply_revoke_outcomes(
        &mut self,
        outcomes: Vec<(String, u64, Result<(), String>)>,
    ) -> bool {
        let mut changed = false;
        for (id, token, res) in outcomes {
            self.release_revoke(&id, token);
            match res {
                Ok(()) => {
                    if self.pending_revocations.remove(&id).is_some() {
                        changed = true;
                    }
                }
                Err(msg) => {
                    // Never resurrect an entry already cleared from pending_revocations.
                    if let Some(entry) = self.pending_revocations.get_mut(&id) {
                        entry.record_failure(msg);
                        changed = true;
                    }
                }
            }
        }
        changed
    }
}

pub(super) async fn stop_listener(
    share_id: &str,
    shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
) -> Option<String> {
    let tx = shutdown?;
    let (done_tx, done_rx) = oneshot::channel();
    if tx.send(done_tx).is_err() {
        return None;
    }
    match tokio::time::timeout(LISTENER_SHUTDOWN_TIMEOUT, done_rx).await {
        Ok(Ok(())) => None,
        Ok(Err(_)) => {
            tracing::warn!(share_id, "web-proxy.share-listener-stopped-without-ack");
            Some("guarded share listener exited before confirming shutdown".into())
        }
        Err(_) => {
            tracing::warn!(share_id, "web-proxy.share-listener-shutdown-timeout");
            Some(format!(
                "guarded share listener did not confirm shutdown within {}s",
                LISTENER_SHUTDOWN_TIMEOUT.as_secs()
            ))
        }
    }
}

pub(super) fn build_expose_request(
    share_id: String,
    target: (String, Option<String>, String),
    local_target_port: u16,
    scope: ShareScope,
    ttl_seconds: u64,
    https_port: Option<u16>,
) -> IngressExposeRequest {
    let (machine, machine_generation, service) = target;
    IngressExposeRequest {
        share_id,
        machine,
        machine_generation,
        service,
        local_target_host: "127.0.0.1".into(),
        local_target_port,
        scope: match scope {
            ShareScope::Tailnet => IngressScope::Tailnet,
            ShareScope::Public => IngressScope::Public,
        },
        ttl_seconds,
        https_port,
    }
}

pub(super) fn project_active_share(
    authority: &str,
    s: &StoredShare,
    now: Timestamp,
    cold_cache: bool,
    endpoints: &[ServiceEndpoint],
) -> ActiveShare {
    let stale = now >= s.expires_at
        || (!cold_cache
            && endpoints
                .iter()
                .find(|ep| ep.machine == s.machine && ep.port == s.port)
                .is_none_or(|ep| {
                    ep.state != "running" || ep.machine_generation != s.machine_generation
                }));
    ActiveShare {
        key: format!("{authority}/{}", s.share_id),
        share_id: s.share_id.clone(),
        authority: authority.to_owned(),
        machine: s.machine.clone(),
        machine_generation: s.machine_generation.clone(),
        service: s.service.clone(),
        port: s.port,
        provider: s.provider.clone(),
        scope: s.scope,
        url: s.url.clone(),
        https_port: s.https_port,
        created_at: s.created_at,
        expires_at: s.expires_at,
        block_dev_paths: s.block_dev_paths,
        stale,
    }
}

/// Durable record for one active guarded share persisted in `ingress-shares.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredShare {
    pub(crate) share_id: String,
    pub(crate) owner_attempt: String,
    pub(crate) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) machine_generation: Option<String>,
    pub(crate) service: String,
    pub(crate) port: u16,
    pub(crate) provider: String,
    pub(crate) scope: ShareScope,
    pub(crate) url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) https_port: Option<u16>,
    /// Guarded loopback port bound by `swd` for this share (persisted so restart recovery can
    /// re-bind the same loopback target without leaving a zombie `502` on Tailscale Serve).
    #[serde(default)]
    pub(crate) local_port: u16,
    #[serde(default)]
    pub(crate) host_rewrite: HostRewrite,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) block_dev_paths: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredSharesFile {
    shares: Vec<StoredShare>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_revocations: Vec<PendingRevocation>,
}

/// Persisted external share revocation awaiting successful provider teardown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingRevocation {
    pub(crate) share_id: String,
    pub(crate) provider: String,
    pub(crate) owner_attempt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) https_port: Option<u16>,
    pub(crate) failed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_error: Option<String>,
    #[serde(default)]
    pub(crate) attempts: u32,
}

impl PendingRevocation {
    pub(super) fn write_ahead(
        share_id: String,
        provider: String,
        owner_attempt: String,
        now: Timestamp,
    ) -> Self {
        Self {
            share_id,
            provider,
            owner_attempt,
            https_port: None,
            failed_at: now,
            last_error: None,
            attempts: 0,
        }
    }

    pub(super) fn from_stored(record: &StoredShare, now: Timestamp) -> Self {
        Self {
            share_id: record.share_id.clone(),
            provider: record.provider.clone(),
            owner_attempt: record.owner_attempt.clone(),
            https_port: record.https_port,
            failed_at: now,
            last_error: None,
            attempts: 0,
        }
    }

    pub(super) fn revoke_request(&self) -> IngressRevokeRequest {
        IngressRevokeRequest {
            share_id: self.share_id.clone(),
            owner_attempt: self.owner_attempt.clone(),
            https_port: self.https_port,
        }
    }

    pub(super) fn record_failure(&mut self, error: String) {
        self.attempts = self.attempts.saturating_add(1);
        self.last_error = Some(error);
    }
}

/// Loads `ingress-shares.json`, distinguishing `NotFound` from read/parse errors so callers fail
/// closed instead of overwriting corrupt state.
pub(super) fn load_shares_file(
    path: &Path,
) -> (
    BTreeMap<String, StoredShare>,
    BTreeMap<String, PendingRevocation>,
    Option<String>,
) {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (BTreeMap::new(), BTreeMap::new(), None);
        }
        Err(error) => {
            let msg = format!("cannot read shares file {}: {error}", path.display());
            tracing::error!(path = %path.display(), %error, "web-proxy.shares-read-failed");
            return (BTreeMap::new(), BTreeMap::new(), Some(msg));
        }
    };
    match serde_json::from_slice::<StoredSharesFile>(&bytes) {
        Ok(file) => {
            let shares = file
                .shares
                .into_iter()
                .map(|r| (r.share_id.clone(), r))
                .collect();
            let pending = file
                .pending_revocations
                .into_iter()
                .map(|item| (item.share_id.clone(), item))
                .collect();
            (shares, pending, None)
        }
        Err(error) => {
            let msg = format!("shares file {} is corrupt: {error}", path.display());
            tracing::error!(path = %path.display(), %error, "web-proxy.shares-load-failed");
            (BTreeMap::new(), BTreeMap::new(), Some(msg))
        }
    }
}

/// Atomically persists active shares and pending revocations via `sw_store::durable::replace`.
pub(super) fn save_shares_file(
    path: &Path,
    shares: Vec<StoredShare>,
    pending_revocations: Vec<PendingRevocation>,
) -> Result<(), IngressError> {
    if let Some(parent) = path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(path = %path.display(), error = %err, "web-proxy.shares-dir-failed");
        return Err(IngressError::Failed(format!(
            "cannot create shares directory {}: {err}",
            parent.display()
        )));
    }
    let file = StoredSharesFile {
        shares,
        pending_revocations,
    };
    let mut bytes = serde_json::to_vec_pretty(&file)
        .map_err(|err| IngressError::Failed(format!("cannot encode shares state: {err}")))?;
    bytes.push(b'\n');
    sw_store::durable::replace(path, &bytes).map_err(|err| {
        tracing::warn!(path = %path.display(), error = %err, "web-proxy.shares-save-failed");
        IngressError::Failed(format!(
            "cannot save shares state to {}: {err}",
            path.display()
        ))
    })
}
