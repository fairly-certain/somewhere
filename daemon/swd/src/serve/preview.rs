//! Bridges `forge-family-machines`'s [`PreviewUrlSlot`] with `forge-transport`'s [`PreviewUrls`]
//! and `forge-federation`'s [`PeerPreviewBackend`] + [`PeerTunnelHub`].
//!
//! Resolution order for local `POST /v1/preview/url`:
//! 1. Local provider instances on this daemon (`PreviewUrlSlot::resolve`).
//! 2. If another enrolled Tailnet peer owns the machine (e.g. a Linux host running Firecracker
//!    VMs or a remote cloud provider), query `POST /v1/peers/preview` over Tailscale:
//!    - For host-routable VMs on the peer (`has_tcp_target = true`), open or reuse a local
//!      loopback tunnel (`127.0.0.1:<ephemeral>`) via `PeerTunnelHub` streaming over
//!      `GET /v1/peers/tunnel` (`Upgrade: sw-tcp`) straight into the remote VM.
//!    - For public/tokenized cloud previews on the peer (e.g. Boat), return the peer's resolved
//!      URL + ephemeral `launch_url` directly to the local browser.

use std::sync::Arc;

use jiff::Timestamp;
use sw_family_machines::PreviewUrlSlot;
use sw_federation::{Federation, PeerPreviewAnswer, PeerPreviewBackend};
use sw_kernel::{CapabilityName, DaemonIdentity, EffectError, EffectFuture};
use sw_transport::{PreviewUrlAnswer, PreviewUrls};

use crate::web_proxy::WebProxy;

#[derive(Debug)]
struct Backend(Arc<PreviewUrlSlot>);

impl PeerPreviewBackend for Backend {
    fn resolve_preview(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<PeerPreviewAnswer, EffectError>> {
        Box::pin(async move {
            let resolved = self
                .0
                .resolve(&machine, port, instance.as_deref(), daemon, now)
                .await?;
            let r = resolved.result;
            Ok(PeerPreviewAnswer {
                machine: r.machine,
                provider: r.provider,
                provider_instance: r.provider_instance,
                external_id: r.external_id,
                port: r.port,
                url: r.url,
                launch_url: resolved.launch_url,
                token_protected: r.token_protected,
                requires_forward: r.requires_forward,
                access: r.access,
                has_tcp_target: resolved.tcp_target.is_some(),
            })
        })
    }

    fn resolve_tcp_target(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        generation: Option<String>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<(String, u16), EffectError>> {
        Box::pin(async move {
            self.0
                .resolve_tcp_target_checked(
                    &machine,
                    port,
                    instance.as_deref(),
                    generation.as_deref(),
                    daemon,
                    now,
                )
                .await
        })
    }
}

#[derive(Debug)]
struct Adapter {
    slot: Arc<PreviewUrlSlot>,
    federation: Arc<Federation>,
    web_proxy: Arc<WebProxy>,
}

impl PreviewUrls for Adapter {
    fn resolve(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<PreviewUrlAnswer, EffectError>> {
        Box::pin(async move {
            match self
                .slot
                .resolve(&machine, port, instance.as_deref(), daemon, now)
                .await
            {
                Ok(resolved) => {
                    let r = resolved.result;
                    // Header-authenticated cloud previews (e.g. Daytona, E2B) cannot carry
                    // custom auth headers from a browser URL; front them through local
                    // `WebProxy` so auth stays strictly in daemon memory and the browser uses
                    // a canonical `*.sw.localhost` origin.
                    if resolved.tcp_target.is_none()
                        && !resolved.headers.is_empty()
                        && self.web_proxy.serving()
                    {
                        let bare = r
                            .machine
                            .rsplit_once('/')
                            .map_or(r.machine.as_str(), |(_, name)| name)
                            .to_owned();
                        if self.web_proxy.ensure_port(port) {
                            return Ok(PreviewUrlAnswer {
                                machine: r.machine,
                                provider: r.provider,
                                provider_instance: r.provider_instance,
                                external_id: r.external_id,
                                port: r.port,
                                url: format!("http://{bare}.sw.localhost:{port}/"),
                                launch_url: None,
                                token_protected: false,
                                requires_forward: false,
                                access: "local_cloud_ingress".into(),
                            });
                        }
                        if let Some(mux_port) = self.web_proxy.bound_mux_port() {
                            return Ok(PreviewUrlAnswer {
                                machine: r.machine,
                                provider: r.provider,
                                provider_instance: r.provider_instance,
                                external_id: r.external_id,
                                port: r.port,
                                url: format!("http://{port}--{bare}.sw.localhost:{mux_port}/"),
                                launch_url: None,
                                token_protected: false,
                                requires_forward: false,
                                access: "local_cloud_ingress_mux".into(),
                            });
                        }
                    }
                    Ok(PreviewUrlAnswer {
                        machine: r.machine,
                        provider: r.provider,
                        provider_instance: r.provider_instance,
                        external_id: r.external_id,
                        port: r.port,
                        url: r.url,
                        launch_url: resolved.launch_url,
                        token_protected: r.token_protected,
                        requires_forward: r.requires_forward,
                        access: r.access,
                    })
                }
                Err(local_err) => {
                    let Ok(cap) = CapabilityName::new(sw_names::MACHINE_URL_V1) else {
                        return Err(local_err);
                    };
                    let Some(owner) = self
                        .federation
                        .owner_of_machine_url(cap, &machine, port, instance.as_deref())
                        .await
                    else {
                        return Err(local_err);
                    };
                    let peer = self
                        .federation
                        .peer_preview(&owner, &machine, port, instance.as_deref())
                        .await?;
                    if peer.has_tcp_target {
                        let bare = peer
                            .machine
                            .rsplit_once('/')
                            .map_or(peer.machine.as_str(), |(_, name)| name)
                            .to_owned();
                        if self.web_proxy.serving()
                            && let Some(peer_label) = self.federation.peer_short_name(&owner).await
                        {
                            if self.web_proxy.ensure_port(port) {
                                return Ok(PreviewUrlAnswer {
                                    machine: peer.machine,
                                    provider: peer.provider,
                                    provider_instance: peer.provider_instance,
                                    external_id: peer.external_id,
                                    port: peer.port,
                                    url: format!("http://{bare}.{peer_label}.sw.localhost:{port}/"),
                                    launch_url: None,
                                    token_protected: false,
                                    requires_forward: false,
                                    access: "tailnet_ingress".into(),
                                });
                            }
                            if let Some(mux_port) = self.web_proxy.bound_mux_port() {
                                return Ok(PreviewUrlAnswer {
                                    machine: peer.machine,
                                    provider: peer.provider,
                                    provider_instance: peer.provider_instance,
                                    external_id: peer.external_id,
                                    port: peer.port,
                                    url: format!(
                                        "http://{port}--{bare}.{peer_label}.sw.localhost:{mux_port}/"
                                    ),
                                    launch_url: None,
                                    token_protected: false,
                                    requires_forward: false,
                                    access: "tailnet_ingress_mux".into(),
                                });
                            }
                        }
                        let local_port = self
                            .federation
                            .tunnels
                            .ensure_tunnel(
                                self.federation.clone(),
                                owner,
                                peer.machine.clone(),
                                port,
                                Some(peer.provider_instance.clone()),
                            )
                            .await?;
                        return Ok(PreviewUrlAnswer {
                            machine: peer.machine,
                            provider: peer.provider,
                            provider_instance: peer.provider_instance,
                            external_id: peer.external_id,
                            port: peer.port,
                            url: format!("http://127.0.0.1:{local_port}/"),
                            launch_url: None,
                            token_protected: false,
                            requires_forward: false,
                            access: "tailnet_tunnel".into(),
                        });
                    }
                    Ok(PreviewUrlAnswer {
                        machine: peer.machine,
                        provider: peer.provider,
                        provider_instance: peer.provider_instance,
                        external_id: peer.external_id,
                        port: peer.port,
                        url: peer.url,
                        launch_url: peer.launch_url,
                        token_protected: peer.token_protected,
                        requires_forward: peer.requires_forward,
                        access: peer.access,
                    })
                }
            }
        })
    }
}

pub(super) fn adapter(
    slot: Arc<PreviewUrlSlot>,
    federation: Arc<Federation>,
    web_proxy: Arc<WebProxy>,
) -> Arc<dyn PreviewUrls> {
    federation.set_preview_backend(Arc::new(Backend(slot.clone())));
    Arc::new(Adapter {
        slot,
        federation,
        web_proxy,
    })
}
