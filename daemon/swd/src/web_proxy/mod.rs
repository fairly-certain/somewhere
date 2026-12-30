//! Thin wiring shim re-exporting `sw-web-proxy` and attaching `swd`-owned dependencies
//! (`SwdError`, `artifacts::PORT`, `mirror::serve::PORT`, `host_pressure::is_local_instance`,
//! `process::Runner`, and `sw_family_machines::PreviewUrlSlot`).

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;

use sw_compute::{Clock, ProcessRunner};
use sw_core::{Composer, DaemonSlot};
use sw_family_machines::PreviewUrlSlot;
use sw_kernel::{DaemonIdentity, EffectError, EffectFuture, Reason};

pub use sw_web_proxy::{
    ADAPTER, BoxStream, CloudResolver, CloudTarget, DaemonWakeController, FederationPeerDialer,
    HostShareBackend, INSTALL_CAPABILITY, InstancesRouteReader, OBSERVED_PROVIDER, ObservedStore,
    PERSONAS_CONFIG_FILE, POLL_CAPABILITY, STATUS_CAPABILITY, UNINSTALL_CAPABILITY,
};

use crate::SwdError;

/// Thin wrapper around [`sw_web_proxy::WebProxy`] exposing `resolve_peer_tcp_target` (which
/// depends on `sw_family_machines::PreviewUrlSlot`, kept out of `sw-web-proxy`'s normal deps).
#[derive(Debug)]
pub struct WebProxy(Arc<sw_web_proxy::WebProxy>);

impl Deref for WebProxy {
    type Target = sw_web_proxy::WebProxy;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl WebProxy {
    pub async fn serve_while<F: std::future::Future>(&self, until: F) -> F::Output {
        self.0.serve_while(until).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve_peer_tcp_target(
        &self,
        slot: &PreviewUrlSlot,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
        daemon: DaemonIdentity,
        now: jiff::Timestamp,
    ) -> Result<(String, u16), EffectError> {
        let trimmed_instance = instance.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_instance == Some(OBSERVED_PROVIDER) {
            if generation.is_some_and(|g| !g.trim().is_empty()) {
                return Err(crate::error::err_failed(
                    Reason::new("SW_INGRESS_PIN_STALE"),
                    format!(
                        "observed endpoint {machine} does not carry a machine generation; refusing pinned tunnel request"
                    ),
                ));
            }
            if port == 0 || !self.0.has_observed_port(machine, port) {
                return Err(crate::error::err_failed(
                    Reason::new("SW_INGRESS_ROUTE_UNDECLARED"),
                    format!("observed endpoint {machine} has no attached listener on port {port}"),
                ));
            }
            return Ok(("127.0.0.1".to_owned(), port));
        }
        let (host, resolved_port) = slot
            .resolve_tcp_target_checked(machine, port, trimmed_instance, generation, daemon, now)
            .await?;
        if slot.is_process_target(machine, trimmed_instance) {
            let bare = machine.rsplit_once('/').map_or(machine, |(_, name)| name);
            let lookup = match trimmed_instance {
                Some(inst) => format!("{inst}/{bare}"),
                None => machine.to_owned(),
            };
            self.0
                .verify_host_tunnel_port(&lookup, resolved_port)
                .await
                .map_err(|msg| {
                    crate::error::err_failed(Reason::new("SW_INGRESS_ROUTE_UNDECLARED"), msg)
                })?;
        }
        Ok((host, resolved_port))
    }
}

pub(crate) struct ShareManager;
#[allow(
    clippy::new_ret_no_self,
    reason = "thin swd compatibility shim unwrapping WebProxy newtype"
)]
impl ShareManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        backend: Arc<sw_web_proxy::HostShareBackend>,
        state_path: PathBuf,
        authority: String,
    ) -> sw_web_proxy::ShareManager {
        sw_web_proxy::ShareManager::new(proxy.0.clone(), clock, backend, state_path, authority)
    }
}

pub(crate) struct PersonaManager;
#[allow(
    clippy::new_ret_no_self,
    reason = "thin swd compatibility shim unwrapping WebProxy newtype"
)]
impl PersonaManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        config_path: PathBuf,
        state_path: PathBuf,
        authority: String,
    ) -> sw_web_proxy::PersonaManager {
        sw_web_proxy::PersonaManager::new(
            proxy.0.clone(),
            clock,
            config_path,
            state_path,
            authority,
        )
    }
}

pub(crate) struct GrantManager;
#[allow(
    clippy::new_ret_no_self,
    reason = "thin swd compatibility shim unwrapping WebProxy newtype"
)]
impl GrantManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        state_path: PathBuf,
        authority: String,
    ) -> sw_web_proxy::GrantManager {
        sw_web_proxy::GrantManager::new(proxy.0.clone(), clock, state_path, authority)
    }
}

pub(crate) struct BindingManager;
#[allow(
    clippy::new_ret_no_self,
    reason = "thin swd compatibility shim unwrapping WebProxy newtype"
)]
impl BindingManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        state_path: PathBuf,
        authority: String,
    ) -> sw_web_proxy::BindingManager {
        sw_web_proxy::BindingManager::new(proxy.0.clone(), clock, state_path, authority)
    }
}

pub(crate) struct WebProxyIngress;
#[allow(
    clippy::new_ret_no_self,
    reason = "thin swd compatibility shim unwrapping WebProxy newtype"
)]
impl WebProxyIngress {
    pub(crate) fn new(proxy: Arc<WebProxy>, authority: String) -> sw_web_proxy::WebProxyIngress {
        sw_web_proxy::WebProxyIngress::new(proxy.0.clone(), authority)
    }
}

/// Production [`CloudResolver`] backed by `PreviewUrlSlot` (e.g. Boat, Exe, Daytona, E2B).
pub(crate) struct PreviewCloudResolver {
    pub(crate) slot: Arc<PreviewUrlSlot>,
    pub(crate) daemon: DaemonSlot,
    pub(crate) clock: Arc<dyn Clock>,
}

impl CloudResolver for PreviewCloudResolver {
    fn resolve_cloud(
        &self,
        machine: &str,
        port: u16,
    ) -> EffectFuture<'_, Result<Option<CloudTarget>, String>> {
        let machine = machine.to_owned();
        Box::pin(async move {
            let Some(daemon) = self.daemon.get() else {
                return Ok(None);
            };
            let identity = DaemonIdentity::alone(daemon.info().id);
            let now = self.clock.now();
            let Ok(resolved) = self.slot.resolve(&machine, port, None, identity, now).await else {
                return Ok(None);
            };
            // Local machines with a host-routable TCP target are served via local TCP, not cloud HTTP.
            if resolved.tcp_target.is_some() {
                return Ok(None);
            }
            let raw_url = resolved
                .launch_url
                .as_deref()
                .unwrap_or(resolved.result.url.as_str());
            let headers: Vec<(String, String)> = resolved
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Ok(CloudTarget::from_resolved(raw_url, &headers))
        })
    }
}

/// Ports `swd` or its host services already own, never bound for a guest route or default mux.
fn reserved_ports() -> BTreeMap<u16, &'static str> {
    BTreeMap::from([
        (crate::artifacts::PORT, "forged's artifact cache"),
        (crate::mirror::serve::PORT, "the Git mirror daemon"),
        (sw_federation::DEFAULT_PORT, "forged's tailnet listener"),
    ])
}

/// Registers the web proxy capabilities on `composer` using `swd`'s reserved ports and local
/// instance predicate.
pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    home: PathBuf,
    state_dir: PathBuf,
    serving: bool,
    fallback_routes_path: Option<&str>,
) -> Result<(Arc<WebProxy>, Arc<InstancesRouteReader>), SwdError> {
    let (proxy, route_reader) = sw_web_proxy::register(
        composer,
        runner,
        clock,
        sw_web_proxy::RegisterConfig {
            home,
            state_dir,
            serving,
            fallback_routes_path,
            reserved_ports: reserved_ports(),
            is_local_instance: crate::host_pressure::is_local_instance,
        },
    )
    .map_err(|e| SwdError::Failed(e.to_string()))?;
    Ok((Arc::new(WebProxy(proxy)), route_reader))
}

/// The readiness step `web-proxy`.
pub(crate) fn readiness(proxy: &WebProxy) -> (bool, String) {
    sw_web_proxy::readiness(&proxy.0)
}

/// `swd --serve-apple-proxy`: retires the legacy LaunchAgent using `swd`'s process runner.
pub fn retire() {
    sw_web_proxy::retire(Arc::new(crate::process::Runner));
}

#[cfg(test)]
mod mod_tests {
    use super::*;

    #[test]
    fn default_mux_port_does_not_collide_with_reserved_ports() {
        let reserved = reserved_ports();
        assert!(
            !reserved.contains_key(&sw_web_proxy::DEFAULT_MUX_PORT),
            "DEFAULT_MUX_PORT {} collides with reserved port: {:?}",
            sw_web_proxy::DEFAULT_MUX_PORT,
            reserved.get(&sw_web_proxy::DEFAULT_MUX_PORT)
        );
    }
}
