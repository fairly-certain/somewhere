//! Durable store for observed host listeners attached via `ingress.attach.v1`.
//!
//! Observed endpoints always bind to `127.0.0.1:<port>`, publish `observed = true` in the
//! `endpoints` View, and carry zero process or kill authority: detaching removes the route
//! without touching or signaling the running listener.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_family_ingress::{AttachRequest, Exposure, HostRewrite, IngressError, ServiceEndpoint};

use super::proxy::MuxTarget;
use super::routes;

/// One attached observed host listener persisted in `ingress-observed.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ObservedEndpoint {
    pub(super) machine: String,
    pub(super) service: String,
    pub(super) port: u16,
    #[serde(default)]
    pub(super) host_rewrite: HostRewrite,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) realm: Option<String>,
    pub(super) attached_at: Timestamp,
}

/// Reserved provider instance prefix for observed host listeners (cannot collide with valid
/// `[a-z0-9]` `InstanceId` values).
pub(crate) const OBSERVED_PROVIDER: &str = "_observed";

impl ObservedEndpoint {
    fn service_endpoint_with_incarnation(
        &self,
        authority: &str,
        incarnation: Option<String>,
    ) -> ServiceEndpoint {
        let base_key = format!(
            "{authority}/{OBSERVED_PROVIDER}/{}/{}",
            self.machine, self.service
        );
        let key = super::endpoints::fold_key_with_incarnation(&base_key, incarnation.as_deref());
        ServiceEndpoint {
            key,
            authority: authority.to_owned(),
            provider_instance: OBSERVED_PROVIDER.into(),
            machine: self.machine.clone(),
            machine_generation: None,
            realm: self.realm.clone(),
            service: self.service.clone(),
            port: self.port,
            protocol: "http".into(),
            host_rewrite: self.host_rewrite,
            state: "observed".into(),
            pinned_localhost: false,
            incarnation,
            exposure: Exposure::LocalOnly,
            observed: true,
            mux_port: None,
        }
    }

    /// Converts this observed endpoint to a `ServiceEndpoint`, resolving live incarnation when
    /// no explicit override was persisted. Safe to call outside `proxy.state()`.
    pub(super) fn to_service_endpoint(&self, authority: &str) -> ServiceEndpoint {
        let incarnation = self
            .incarnation
            .clone()
            .or_else(|| super::incarnation::resolve_port_incarnation(self.port));
        self.service_endpoint_with_incarnation(authority, incarnation)
    }

    /// Converts this observed endpoint using only its explicit persisted incarnation override
    /// (zero `/proc` I/O; safe to call while `proxy.state()` is locked).
    pub(super) fn to_service_endpoint_raw(&self, authority: &str) -> ServiceEndpoint {
        self.service_endpoint_with_incarnation(authority, self.incarnation.clone())
    }
}

/// Resolved loopback route for an attached observed host listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ObservedRoute {
    pub(super) addr: SocketAddr,
    pub(super) port: u16,
    pub(super) host_rewrite: HostRewrite,
    pub(super) service: String,
    pub(super) incarnation: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ObservedFile {
    endpoints: Vec<ObservedEndpoint>,
}

fn load_observed(path: &Path) -> (BTreeMap<(String, String), ObservedEndpoint>, Option<String>) {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (BTreeMap::new(), None);
        }
        Err(error) => {
            let msg = format!(
                "cannot read observed endpoints file {}: {error}",
                path.display()
            );
            tracing::error!(path = %path.display(), %error, "web-proxy.observed-read-failed");
            return (BTreeMap::new(), Some(msg));
        }
    };
    match serde_json::from_slice::<ObservedFile>(&bytes) {
        Ok(file) => (
            file.endpoints
                .into_iter()
                .map(|ep| ((ep.machine.clone(), ep.service.clone()), ep))
                .collect(),
            None,
        ),
        Err(error) => {
            let msg = format!(
                "observed endpoints file {} is corrupt: {error}",
                path.display()
            );
            tracing::error!(path = %path.display(), %error, "web-proxy.observed-load-failed");
            (BTreeMap::new(), Some(msg))
        }
    }
}

fn persist_observed(
    path: &Path,
    map: &BTreeMap<(String, String), ObservedEndpoint>,
) -> Result<(), IngressError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            IngressError::Failed(format!(
                "cannot create observed endpoints directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    let file = ObservedFile {
        endpoints: map.values().cloned().collect(),
    };
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(|error| {
        IngressError::Failed(format!("cannot encode observed endpoints: {error}"))
    })?;
    bytes.push(b'\n');
    sw_store::durable::replace(path, &bytes).map_err(|error| {
        IngressError::Failed(format!(
            "cannot save observed endpoints to {}: {error}",
            path.display()
        ))
    })
}

/// Manages attached observed host listeners with optional atomic persistence in
/// `ingress-observed.json`. Never kills or signals any process on detach.
pub(crate) struct ObservedStore {
    path: Option<PathBuf>,
    load_error: Option<String>,
    endpoints: Mutex<BTreeMap<(String, String), ObservedEndpoint>>,
}

impl ObservedStore {
    /// Creates an observed endpoint store backed by `path` (loaded on startup when present).
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        let (loaded, load_error) = path
            .as_deref()
            .map(load_observed)
            .unwrap_or_else(|| (BTreeMap::new(), None));
        Self {
            path,
            load_error,
            endpoints: Mutex::new(loaded),
        }
    }

    fn ensure_loaded(&self) -> Result<(), IngressError> {
        if let Some(err) = &self.load_error {
            return Err(IngressError::Failed(format!(
                "refusing to modify observed endpoints because existing state could not be loaded: {err}"
            )));
        }
        Ok(())
    }

    /// Attaches or updates an observed loopback listener for `(req.machine, req.service)`.
    pub(super) fn attach(
        &self,
        req: &AttachRequest,
        now: Timestamp,
    ) -> Result<ObservedEndpoint, IngressError> {
        self.ensure_loaded()?;
        let machine = req.machine.trim();
        if !routes::machine_name(machine) {
            return Err(IngressError::Failed(format!(
                "machine name {machine:?} must match [a-z0-9][a-z0-9-]{{0,62}}"
            )));
        }
        let service = req.service.trim();
        if !routes::service_name(service) {
            return Err(IngressError::Failed(format!(
                "service name {service:?} must match [a-z][a-z0-9-]{{0,30}} without \"--\""
            )));
        }
        if req.port < 1024 {
            return Err(IngressError::PortInvalid(req.port));
        }
        let realm = match req.realm.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if !routes::machine_name(trimmed) {
                    return Err(IngressError::Failed(format!(
                        "realm {trimmed:?} must match [a-z0-9][a-z0-9-]{{0,62}}"
                    )));
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        // Persist only an explicit caller-supplied incarnation; auto-discovered PID tokens must
        // refresh live on every snapshot, attach response, binding, and witness probe.
        let incarnation = match req.incarnation.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(IngressError::Failed("incarnation must not be empty".into()));
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        let ep = ObservedEndpoint {
            machine: machine.to_owned(),
            service: service.to_owned(),
            port: req.port,
            host_rewrite: req.host_rewrite,
            incarnation,
            realm,
            attached_at: now,
        };
        let mut guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (ep.machine.clone(), ep.service.clone());
        let mut candidate = guard.clone();
        candidate.insert(key, ep.clone());
        if let Some(path) = self.path.as_deref() {
            persist_observed(path, &candidate)?;
        }
        *guard = candidate;
        Ok(ep)
    }

    /// Removes the observed route for `(machine, service)` without touching or killing the
    /// underlying listener process. Returns `true` if an entry existed and was removed.
    pub(super) fn detach(&self, machine: &str, service: &str) -> Result<bool, IngressError> {
        self.ensure_loaded()?;
        let key = (machine.trim().to_owned(), service.trim().to_owned());
        let mut guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&key) {
            return Ok(false);
        }
        let mut candidate = guard.clone();
        candidate.remove(&key);
        if let Some(path) = self.path.as_deref() {
            persist_observed(path, &candidate)?;
        }
        *guard = candidate;
        Ok(true)
    }

    /// Returns a single attached observed endpoint, if present.
    pub(super) fn get_endpoint(&self, machine: &str, service: &str) -> Option<ObservedEndpoint> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(&(machine.to_owned(), service.to_owned()))
            .cloned()
    }

    /// Returns true when an attached observed listener matches `(machine, port)`.
    /// Accepts either a bare machine name or an `_observed/<machine>` qualified name.
    pub(super) fn has_port(&self, machine: &str, port: u16) -> bool {
        let bare = machine
            .split_once('/')
            .and_then(|(provider, name)| (provider == OBSERVED_PROVIDER).then_some(name))
            .unwrap_or(machine);
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .values()
            .any(|ep| ep.machine == bare && ep.port == port)
    }

    /// Returns all currently attached observed endpoints.
    #[cfg(test)]
    pub(super) fn list(&self) -> Vec<ObservedEndpoint> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.values().cloned().collect()
    }

    /// Returns abstract `ServiceEndpoint` rows with explicit incarnation overrides only (zero
    /// `/proc` I/O; safe while `proxy.state()` is locked).
    pub(super) fn service_endpoints_raw(&self, authority: &str) -> Vec<ServiceEndpoint> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .values()
            .map(|ep| ep.to_service_endpoint_raw(authority))
            .collect()
    }

    /// Returns abstract `ServiceEndpoint` rows for `ingress_snapshot` and pin checks.
    pub(super) fn service_endpoints(&self, authority: &str) -> Vec<ServiceEndpoint> {
        self.service_endpoints_raw(authority)
    }

    /// Resolves a mux request against attached observed endpoints (exact realm match required).
    pub(super) fn resolve_mux(
        &self,
        machine: &str,
        realm: Option<&str>,
        target: &MuxTarget,
    ) -> Option<ObservedRoute> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ep = match target {
            MuxTarget::Service(service) => guard
                .get(&(machine.to_owned(), service.clone()))
                .filter(|ep| ep.realm.as_deref() == realm)?,
            MuxTarget::Port(port) => guard.values().find(|ep| {
                ep.machine == machine && ep.port == *port && ep.realm.as_deref() == realm
            })?,
        };
        Some(ObservedRoute {
            addr: SocketAddr::from(([127, 0, 0, 1], ep.port)),
            port: ep.port,
            host_rewrite: ep.host_rewrite,
            service: ep.service.clone(),
            incarnation: ep.incarnation.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn auto_discovered_observed_incarnation_is_not_frozen_on_disk_and_refreshes_live() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-observed.json");
        let store = ObservedStore::new(Some(path.clone()));
        let now = "2026-12-01T12:00:00Z".parse().unwrap();

        let ep = store
            .attach(
                &AttachRequest {
                    machine: "live-app".into(),
                    service: "web".into(),
                    port,
                    host_rewrite: HostRewrite::Preserve,
                    incarnation: None,
                    realm: None,
                },
                now,
            )
            .unwrap();
        assert!(ep.incarnation.is_none());

        // Disk file must not store a frozen discovered incarnation.
        let disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(
            disk["endpoints"][0].get("incarnation").is_none(),
            "unexpected frozen incarnation in disk state: {disk}"
        );

        // Raw snapshot stays None; live conversion discovers the running listener and folds key.
        let raw = store.service_endpoints_raw("dmn_local");
        assert_eq!(raw.len(), 1);
        assert!(raw[0].incarnation.is_none());

        let live = ep.to_service_endpoint("dmn_local");
        let inc = live.incarnation.expect("live listener must resolve");
        assert_eq!(
            live.key,
            format!("dmn_local/{OBSERVED_PROVIDER}/live-app/web#{inc}")
        );

        // Dropping the listener without reattaching clears the live incarnation immediately.
        drop(listener);
        let after = ep.to_service_endpoint("dmn_local");
        assert!(after.incarnation.is_none());
        assert_eq!(
            after.key,
            format!("dmn_local/{OBSERVED_PROVIDER}/live-app/web")
        );
    }
}
