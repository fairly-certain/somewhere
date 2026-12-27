//! Enrolled Tailnet peer resolution and named/numeric mux forwarding.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use sw_federation::Federation;
use sw_kernel::EffectFuture;

use super::host::ParsedHost;
use super::proxy::{MuxTarget, WebProxy};
use super::routes::HostRewrite;
use super::serve::{Pool, answer, forward_stream};
use super::upstream::{BoxStream, PeerDialer};

/// Resolved replicated endpoint target on an enrolled Tailnet peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerEndpointTarget {
    pub(crate) port: u16,
    pub(crate) machine_generation: Option<String>,
    pub(crate) host_rewrite: HostRewrite,
}

/// Production [`PeerDialer`] backed by [`Federation`].
pub(crate) struct FederationPeerDialer(pub(crate) Arc<Federation>);

impl PeerDialer for FederationPeerDialer {
    fn resolve_peer(&self, label: &str) -> EffectFuture<'_, Option<(String, String)>> {
        let label = label.to_owned();
        Box::pin(async move { self.0.resolve_enrolled_peer_label(&label).await })
    }

    fn endpoint_generation(&self, owner: &str, machine: &str, port: u16) -> Option<String> {
        self.0.peer_endpoint_generation(owner, machine, port)
    }

    fn resolve_endpoint(
        &self,
        owner: &str,
        machine: &str,
        service: Option<&str>,
        port: Option<u16>,
        realm: Option<&str>,
    ) -> Option<PeerEndpointTarget> {
        let res = self
            .0
            .resolve_peer_endpoint(owner, machine, service, port, realm)?;
        let host_rewrite = if res
            .host_rewrite
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("localhost"))
        {
            HostRewrite::Localhost
        } else {
            HostRewrite::Preserve
        };
        Some(PeerEndpointTarget {
            port: res.port,
            machine_generation: res.machine_generation,
            host_rewrite,
        })
    }

    fn peer_endpoint_ports(&self) -> Vec<u16> {
        self.0.peer_endpoint_ports()
    }

    fn dial_peer(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
    ) -> EffectFuture<'_, Result<BoxStream, String>> {
        let owner = owner.to_owned();
        let machine = machine.to_owned();
        let instance = instance.map(str::to_owned);
        let generation = generation.map(str::to_owned);
        Box::pin(async move {
            let upgraded = self
                .0
                .open_peer_tunnel_checked(
                    &owner,
                    &machine,
                    port,
                    instance.as_deref(),
                    generation.as_deref(),
                )
                .await
                .map_err(|e| e.message)?;
            Ok(Box::pin(upgraded) as BoxStream)
        })
    }
}

/// Resolves a peer label when the parsed host names an enrolled Tailnet peer (either explicit
/// 3-label `<machine>.<peer>.<realm>.sw.localhost` or 2-label `<machine>.<peer>.sw.localhost`).
pub(super) async fn resolve_peer_target(
    proxy: &WebProxy,
    parsed: &ParsedHost,
) -> Option<(String, String)> {
    let dialer = proxy.peer_dialer.get()?;
    if let Some(peer) = parsed.peer.as_deref() {
        return dialer.resolve_peer(peer).await;
    }
    if let Some(candidate) = parsed.realm.as_deref() {
        return dialer.resolve_peer(candidate).await;
    }
    None
}

/// Forwards an HTTP request targeting an enrolled Tailnet peer, resolving named mux service
/// selectors (`<service>--<machine>.<peer>[.<realm>].sw.localhost`) and numeric ports via the
/// replicated `endpoints` View.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_peer_request(
    proxy: &WebProxy,
    owner_id: &str,
    parsed: &ParsedHost,
    requested_port: Option<u16>,
    mux_target: Option<&MuxTarget>,
    request: Request<Incoming>,
    host: &str,
    peer: SocketAddr,
    pool: &Pool,
) -> Response<Body> {
    let Some(dialer) = proxy.peer_dialer.get() else {
        return answer(StatusCode::BAD_GATEWAY, "peer tunnel dialer unavailable");
    };
    // For 3-label `<machine>.<peer>.<realm>.sw.localhost`, `parsed.realm` is the realm filter.
    // For 2-label `<machine>.<peer>.sw.localhost`, `parsed.realm` held the peer label itself.
    let realm_filter = parsed.peer.as_ref().and(parsed.realm.as_deref());
    let (guest_port, expected_gen, host_rewrite) = match mux_target {
        Some(MuxTarget::Service(svc)) => {
            let Some(resolved) =
                dialer.resolve_endpoint(owner_id, &parsed.machine, Some(svc), None, realm_filter)
            else {
                let peer_label = parsed
                    .peer
                    .as_deref()
                    .or(parsed.realm.as_deref())
                    .unwrap_or("peer");
                return answer(
                    StatusCode::NOT_FOUND,
                    format!(
                        "unknown service {svc:?} on peer {peer_label} machine {}",
                        parsed.machine
                    ),
                );
            };
            (
                resolved.port,
                resolved.machine_generation,
                resolved.host_rewrite,
            )
        }
        other => {
            let p = match other {
                Some(MuxTarget::Port(p)) => *p,
                None => match requested_port {
                    Some(p) => p,
                    None => return answer(StatusCode::BAD_REQUEST, "missing peer target port"),
                },
                Some(MuxTarget::Service(_)) => unreachable!(),
            };
            match dialer.resolve_endpoint(owner_id, &parsed.machine, None, Some(p), realm_filter) {
                Some(resolved) => (
                    resolved.port,
                    resolved.machine_generation,
                    resolved.host_rewrite,
                ),
                None => (
                    p,
                    dialer.endpoint_generation(owner_id, &parsed.machine, p),
                    HostRewrite::Preserve,
                ),
            }
        }
    };
    let stream = match dialer
        .dial_peer(
            owner_id,
            &parsed.machine,
            guest_port,
            None,
            expected_gen.as_deref(),
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => {
            return answer(
                StatusCode::BAD_GATEWAY,
                format!(
                    "peer tunnel to {}:{guest_port} failed: {err}",
                    parsed.machine
                ),
            );
        }
    };
    match forward_stream(
        request,
        host,
        parsed,
        guest_port,
        host_rewrite,
        peer,
        stream,
        pool,
    )
    .await
    {
        Ok(response) => response,
        Err(failure) => answer(
            StatusCode::BAD_GATEWAY,
            format!(
                "{} over peer tunnel on port {guest_port} failed: {}",
                parsed.machine, failure.message
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::PeerEndpointTarget;
    use crate::web_proxy::routes::HostRewrite;
    use crate::web_proxy::tests::{through_mux, world};
    use crate::web_proxy::tests_phase2::{FakePeerDialer, raw_http, spawn_echo};

    #[tokio::test]
    async fn peer_mux_named_selector_rewrites_host_passes_generation_and_returns_404_when_unknown()
    {
        let remote_port = spawn_echo(false).await;
        let mut inner = FakePeerDialer::new("peer-a", "dmn_peer_a", remote_port, None);
        inner.named.push((
            "fe-a".into(),
            "web".into(),
            PeerEndpointTarget {
                port: remote_port,
                machine_generation: Some("res_fe_a:7".into()),
                host_rewrite: HostRewrite::Localhost,
            },
        ));
        let dialer = Arc::new(inner);
        let (base, _, _) = world(Vec::new(), false);
        let proxy = Arc::new(base.with_loopback_guests());
        proxy.attach_peer_dialer(dialer.clone());

        let (ok, missing) = through_mux(proxy, |at| async move {
            let mux = at.port();
            let ok = raw_http(
                at,
                &format!("GET / HTTP/1.1\r\nHost: web--fe-a.peer-a.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            let missing = raw_http(
                at,
                &format!("GET / HTTP/1.1\r\nHost: nope--fe-a.peer-a.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            (ok, missing)
        })
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(
            ok.contains(&format!("host: localhost:{remote_port}")),
            "{ok}"
        );
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
        assert_eq!(
            *dialer.calls.lock().unwrap(),
            vec![(
                "dmn_peer_a".into(),
                "fe-a".into(),
                remote_port,
                Some("res_fe_a:7".into())
            )]
        );
    }
}
