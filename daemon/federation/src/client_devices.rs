//! The enrolled client devices' store: the phones, tablets and remote laptops a person
//! enrolled to reach this daemon's contract routes (`sw_transport::remote_client_app`).
//!
//! It is its own SQLite file beside the daemon's store, `swd.client-devices.db` for `swd.db`,
//! apart from the log and from `swd.replicas.db`, written in `synchronous=FULL` transactions:
//! an enrolment and, above all, a revocation is on the disk before the person is answered.
//! Every lookup reads the table as it is now, so a revocation refuses the device's very next
//! request; nothing caches a record.
//!
//! A client device is never a daemon peer. The store writes no `peers` row and no link, so a
//! client device is never greeted, never scored for placement and never authenticates on the
//! peer routes (`/v1/peers/*`), whose evidence is checked against the `peers` View alone.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use sw_kernel::{Code, ContextId, EffectError, EffectFuture, Principal, Reason};
use sw_store::{Catalogue, RecordType, Store, StoreError};
use sw_transport::client_devices::{self as model, ClientDevices};
use sw_transport::{EnrollClientDeviceRequest, EnrolledClientDevice, RemoteClientEvidence};

use crate::Federation;
use crate::localapi::WhoIs;
use crate::peer_evidence::PeerEvidence;

const CLIENT_DEVICES: RecordType = RecordType {
    name: "client_devices",
    ddl: "CREATE TABLE client_devices (
    device_id TEXT PRIMARY KEY,
    device_key TEXT NOT NULL UNIQUE,
    principal TEXT NOT NULL,
    login_or_owner_grant TEXT NOT NULL,
    allowed_contexts TEXT NOT NULL,
    device_label TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    revoked_at TEXT
) STRICT;
CREATE INDEX client_devices_key ON client_devices (device_key);",
    body_schema: None,
};

/// The client devices' store catalogue.
pub const CATALOGUE: Catalogue = Catalogue::new(&[CLIENT_DEVICES]);

/// The reason a store failure carries.
pub const SW_CLIENT_DEVICE_STORE: Reason = Reason::new("SW_CLIENT_DEVICE_STORE");

/// The carrier name Tailscale-tier evidence carries.
pub const TAILSCALE_CARRIER: &str = "tailscale";

/// The client devices' store beside the daemon's, `swd.client-devices.db` for `swd.db`.
pub fn path_beside(store: &Path) -> PathBuf {
    store.with_extension("client-devices.db")
}

/// The clock the store stamps enrolments and revocations with.
pub type Now = Arc<dyn Fn() -> Timestamp + Send + Sync>;

const COLUMNS: &str = "device_id, device_key, principal, login_or_owner_grant, allowed_contexts, device_label, enrolled_at, revoked_at";

/// Callback invoked synchronously right after a client device revocation commits durably.
pub type ClientDeviceRevokeHook = Arc<dyn Fn(&EnrolledClientDevice) + Send + Sync>;

/// The enrolled client devices, durable in their own SQLite file.
pub struct ClientDeviceStore {
    store: Mutex<Store>,
    now: Now,
    revocation_hooks: Mutex<Vec<ClientDeviceRevokeHook>>,
}

impl std::fmt::Debug for ClientDeviceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientDeviceStore").finish_non_exhaustive()
    }
}

fn store_error(e: impl std::fmt::Display) -> EffectError {
    EffectError::new(
        Code::Failed,
        SW_CLIENT_DEVICE_STORE,
        format!("the client device store: {e}"),
    )
}

fn corrupt(column: &str, e: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        format!("{column}: {e}").into(),
    )
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EnrolledClientDevice> {
    let principal: String = row.get(2)?;
    let contexts: String = row.get(4)?;
    let enrolled_at: String = row.get(6)?;
    let revoked_at: Option<String> = row.get(7)?;
    Ok(EnrolledClientDevice {
        device_id: row.get(0)?,
        device_key: row.get(1)?,
        principal: principal
            .parse::<Principal>()
            .map_err(|e| corrupt("principal", e))?,
        login_or_owner_grant: row.get(3)?,
        allowed_contexts: serde_json::from_str::<BTreeSet<ContextId>>(&contexts)
            .map_err(|e| corrupt("allowed_contexts", e))?,
        device_label: row.get(5)?,
        enrolled_at: enrolled_at.parse().map_err(|e| corrupt("enrolled_at", e))?,
        revoked_at: revoked_at
            .map(|at| at.parse().map_err(|e| corrupt("revoked_at", e)))
            .transpose()?,
    })
}

fn select_one(
    tx: &rusqlite::Transaction<'_>,
    column: &str,
    value: &str,
) -> rusqlite::Result<Option<EnrolledClientDevice>> {
    tx.query_row(
        &format!("SELECT {COLUMNS} FROM client_devices WHERE {column} = ?1"),
        [value],
        read_row,
    )
    .optional()
}

/// Whether `existing` already records what `request` asks, so enrolling again is a no-op.
fn same_enrolment(existing: &EnrolledClientDevice, request: &EnrollClientDeviceRequest) -> bool {
    existing.is_active()
        && request
            .device_id
            .as_ref()
            .is_none_or(|id| *id == existing.device_id)
        && request.principal.as_ref() == Some(&existing.principal)
        && request.login_or_owner_grant == existing.login_or_owner_grant
        && request.allowed_contexts == existing.allowed_contexts
        && request.device_label == existing.device_label
}

/// A device ID derived from its key and enrolment time: `cdv_<16 hex>`.
fn device_id_for(key: &str, at: Timestamp) -> String {
    let digest = Sha256::digest(format!("{key}\n{at}").as_bytes());
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("cdv_{hex}")
}

impl ClientDeviceStore {
    /// Opens the store at `path`, creating it when missing, stamping with `now`. A file this
    /// build cannot read is renamed aside by `sw_store`, never silently rebuilt over.
    pub fn open(path: &Path, now: Now) -> Result<Self, StoreError> {
        let (store, _opening) = Store::open_with_cache(path, &CATALOGUE, 256, 256)?;
        Ok(Self {
            store: Mutex::new(store),
            now,
            revocation_hooks: Mutex::new(Vec::new()),
        })
    }

    /// Registers a hook called immediately after any client device revocation commits.
    pub fn on_device_revoked(&self, hook: ClientDeviceRevokeHook) {
        self.revocation_hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, EffectError>,
    ) -> Result<T, EffectError> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failure = None;
        let out = store.full(|tx| match f(tx) {
            Ok(out) => Ok(Some(out)),
            Err(e) => {
                failure = Some(e);
                // Roll the transaction back: nothing a refused call wrote may stay.
                Err(StoreError::Statement(rusqlite::Error::QueryReturnedNoRows))
            }
        });
        match (out, failure) {
            (_, Some(refusal)) => Err(refusal),
            (Ok(Some(out)), None) => Ok(out),
            (Ok(None), None) => Err(store_error("no answer")),
            (Err(e), None) => Err(store_error(e)),
        }
    }

    /// Every enrolled device, revoked ones included, oldest first.
    pub fn list(&self) -> Result<Vec<EnrolledClientDevice>, EffectError> {
        self.with(|tx| {
            let mut statement = tx
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM client_devices ORDER BY enrolled_at, device_id"
                ))
                .map_err(store_error)?;
            let rows = statement.query_map([], read_row).map_err(store_error)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
        })
    }

    /// The device holding `device_key`, revoked or not.
    pub fn lookup_by_key(
        &self,
        device_key: &str,
    ) -> Result<Option<EnrolledClientDevice>, EffectError> {
        self.with(|tx| select_one(tx, "device_key", device_key).map_err(store_error))
    }

    /// The device recorded as `device_id`, revoked or not.
    pub fn lookup_by_id(
        &self,
        device_id: &str,
    ) -> Result<Option<EnrolledClientDevice>, EffectError> {
        self.with(|tx| select_one(tx, "device_id", device_id).map_err(store_error))
    }

    /// Enrols the device `request` names. Enrolling an active device again with the same
    /// record answers it unchanged; a different record for an active key or ID is refused
    /// (revoke it first). A revoked key may be enrolled again: its new record replaces the
    /// revoked one, as the key is unique.
    pub fn enroll(
        &self,
        request: EnrollClientDeviceRequest,
    ) -> Result<EnrolledClientDevice, EffectError> {
        request.validate()?;
        let principal = request
            .principal
            .clone()
            .ok_or_else(|| model::invalid("a client device enrolment needs principal"))?;
        let now = (self.now)();
        self.with(|tx| {
            let held = select_one(tx, "device_key", &request.device_key).map_err(store_error)?;
            if let Some(existing) = &held {
                if same_enrolment(existing, &request) {
                    return Ok(existing.clone());
                }
                if existing.is_active() {
                    return Err(model::invalid(format!(
                        "{} is already enrolled as {}; revoke it first",
                        request.device_key, existing.device_id
                    )));
                }
            }
            let device_id = request
                .device_id
                .clone()
                .unwrap_or_else(|| device_id_for(&request.device_key, now));
            if let Some(other) = select_one(tx, "device_id", &device_id).map_err(store_error)?
                && other.device_key != request.device_key
            {
                return Err(model::invalid(format!(
                    "{device_id} already names the client device {}",
                    other.device_key
                )));
            }
            if held.is_some() {
                tx.execute(
                    "DELETE FROM client_devices WHERE device_key = ?1",
                    [&request.device_key],
                )
                .map_err(store_error)?;
            }
            let device = EnrolledClientDevice {
                device_id,
                device_key: request.device_key.clone(),
                principal,
                login_or_owner_grant: request.login_or_owner_grant.clone(),
                allowed_contexts: request.allowed_contexts.clone(),
                device_label: request.device_label.clone(),
                enrolled_at: now,
                revoked_at: None,
            };
            let contexts = serde_json::to_string(&device.allowed_contexts).map_err(store_error)?;
            tx.execute(
                &format!("INSERT INTO client_devices ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)"),
                params![
                    device.device_id,
                    device.device_key,
                    device.principal.to_string(),
                    device.login_or_owner_grant,
                    contexts,
                    device.device_label,
                    device.enrolled_at.to_string(),
                ],
            )
            .map_err(store_error)?;
            Ok(device)
        })
    }

    /// Revokes the device recorded as `device_id`, durably, before answering. Revoking a
    /// revoked device answers it unchanged.
    pub fn revoke(&self, device_id: &str) -> Result<EnrolledClientDevice, EffectError> {
        self.revoke_where("device_id", device_id)
    }

    /// Revokes the device holding `device_key`.
    pub fn revoke_by_key(&self, device_key: &str) -> Result<EnrolledClientDevice, EffectError> {
        self.revoke_where("device_key", device_key)
    }

    fn revoke_where(&self, column: &str, value: &str) -> Result<EnrolledClientDevice, EffectError> {
        let now = (self.now)();
        let device = self.with(|tx| {
            let Some(mut device) = select_one(tx, column, value).map_err(store_error)? else {
                return Err(model::unknown(format!(
                    "no client device has {column} {value}"
                )));
            };
            if device.revoked_at.is_none() {
                tx.execute(
                    "UPDATE client_devices SET revoked_at = ?1 WHERE device_id = ?2",
                    params![now.to_string(), device.device_id],
                )
                .map_err(store_error)?;
                device.revoked_at = Some(now);
            }
            Ok(device)
        })?;
        let hooks = self
            .revocation_hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hook in hooks {
            hook(&device);
        }
        Ok(device)
    }
}

impl ClientDevices for ClientDeviceStore {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        Box::pin(async move { ClientDeviceStore::list(self) })
    }

    fn lookup_by_key(
        &self,
        device_key: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let answer = ClientDeviceStore::lookup_by_key(self, device_key);
        Box::pin(async move { answer })
    }

    fn lookup_by_id(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let answer = ClientDeviceStore::lookup_by_id(self, device_id);
        Box::pin(async move { answer })
    }

    fn enroll(
        &self,
        request: EnrollClientDeviceRequest,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        Box::pin(async move { ClientDeviceStore::enroll(self, request) })
    }

    fn revoke(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let answer = ClientDeviceStore::revoke(self, device_id);
        Box::pin(async move { answer })
    }
}

/// The canonical device key of the Tailscale node `node`: `tailscale:<node>`.
pub fn tailscale_device_key(node: &str) -> String {
    if node.starts_with("tailscale:") {
        node.to_owned()
    } else {
        format!("tailscale:{node}")
    }
}

/// The evidence a Tailscale `whois` answer proves for a client connection from `remote`. A
/// presented device key must be the node's own key; any other is refused.
pub fn tailscale_client_evidence(
    whois: &WhoIs,
    remote: SocketAddr,
    presented_device_key: Option<&str>,
) -> Result<RemoteClientEvidence, EffectError> {
    let identity = whois.identity();
    let device_key = tailscale_device_key(&identity.node);
    if let Some(presented) = presented_device_key
        && tailscale_device_key(presented) != device_key
    {
        return Err(EffectError::new(
            Code::DecisionDenied,
            Reason::new("SW_REQUEST_PRINCIPAL"),
            format!("the device key {presented} is not the Tailscale node at {remote}"),
        ));
    }
    Ok(RemoteClientEvidence {
        device_key,
        carrier: TAILSCALE_CARRIER.into(),
        peer_login: identity.login,
        remote_addr: Some(remote),
    })
}

/// The client device evidence of the connection from `remote`, from the host's `tailscaled`:
/// the node `whois` names as `tailscale:<node>`, with its owner's login.
pub async fn resolve_tailscale_client_evidence(
    federation: &Federation,
    remote: SocketAddr,
    presented_device_key: Option<&str>,
) -> Result<RemoteClientEvidence, EffectError> {
    match PeerEvidence::resolve_tailscale(federation, remote).await? {
        PeerEvidence::Tailscale { whois, .. } => {
            tailscale_client_evidence(&whois, remote, presented_device_key)
        }
        other => Err(EffectError::new(
            Code::DecisionDenied,
            Reason::new("SW_REQUEST_PRINCIPAL"),
            format!("the {} carrier is not Tailscale", other.scheme()),
        )),
    }
}

#[cfg(test)]
mod tests;
