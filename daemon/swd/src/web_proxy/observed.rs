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
    pub(super) fn to_service_endpoint(&self, authority: &str) -> ServiceEndpoint {
        ServiceEndpoint {
            key: format!(
                "{authority}/{OBSERVED_PROVIDER}/{}/{}",
                self.machine, self.service
            ),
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
            incarnation: self.incarnation.clone(),
            exposure: Exposure::LocalOnly,
            observed: true,
        }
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

    /// Returns all currently attached observed endpoints.
    #[cfg(test)]
    pub(super) fn list(&self) -> Vec<ObservedEndpoint> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.values().cloned().collect()
    }

    /// Returns abstract `ServiceEndpoint` rows for `ingress_snapshot`.
    pub(super) fn service_endpoints(&self, authority: &str) -> Vec<ServiceEndpoint> {
        let guard = self
            .endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .values()
            .map(|ep| ep.to_service_endpoint(authority))
            .collect()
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
