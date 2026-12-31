//! Enrolled Tailnet peer resolution and named/numeric mux forwarding.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use sw_federation::Federation;
use sw_kernel_types::EffectFuture;

use super::host::ParsedHost;
use super::proxy::{MuxTarget, WebProxy};
use super::routes::HostRewrite;
use super::serve::{Pool, answer, forward_stream};
use super::upstream::{BoxStream, PeerDialer};

/// Resolved replicated endpoint target on an enrolled Tailnet peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpointTarget {
    pub(crate) port: u16,
    pub(crate) provider_instance: Option<String>,
    pub(crate) machine_generation: Option<String>,
    pub(crate) host_rewrite: HostRewrite,
}

/// Production [`PeerDialer`] backed by [`Federation`].
pub struct FederationPeerDialer(pub Arc<Federation>);

impl std::fmt::Debug for FederationPeerDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationPeerDialer")
            .finish_non_exhaustive()
    }
}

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
            provider_instance: res.provider_instance,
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
    let (guest_port, provider_instance, expected_gen, host_rewrite) = match mux_target {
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
                resolved.provider_instance,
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
                    resolved.provider_instance,
                    resolved.machine_generation,
                    resolved.host_rewrite,
                ),
                None => (
                    p,
                    None,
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
            provider_instance.as_deref(),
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
    use crate::routes::HostRewrite;
    use crate::tests::{through_mux, world};
    use crate::tests_phase2::{FakePeerDialer, raw_http, spawn_echo};

    #[allow(clippy::too_many_arguments)]
    async fn resolve_peer_tcp_target(
        proxy: &crate::WebProxy,
        slot: &sw_family_machines::PreviewUrlSlot,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
        daemon: sw_kernel_types::DaemonIdentity,
        now: jiff::Timestamp,
    ) -> Result<(String, u16), sw_kernel_types::EffectError> {
        let trimmed_instance = instance.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_instance == Some(crate::observed::OBSERVED_PROVIDER) {
            if generation.is_some_and(|g| !g.trim().is_empty()) {
                return Err(sw_kernel_types::EffectError::failed(
                    sw_kernel_types::Reason::new("SW_INGRESS_PIN_STALE"),
                    format!(
                        "observed endpoint {machine} does not carry a machine generation; refusing pinned tunnel request"
                    ),
                    false,
                ));
            }
            if port == 0 || !proxy.has_observed_port(machine, port) {
                return Err(sw_kernel_types::EffectError::failed(
                    sw_kernel_types::Reason::new("SW_INGRESS_ROUTE_UNDECLARED"),
                    format!("observed endpoint {machine} has no attached listener on port {port}"),
                    false,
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
            proxy
                .verify_host_tunnel_port(&lookup, resolved_port)
                .await
                .map_err(|msg| {
                    sw_kernel_types::EffectError::failed(
                        sw_kernel_types::Reason::new("SW_INGRESS_ROUTE_UNDECLARED"),
                        msg,
                        false,
                    )
                })?;
        }
        Ok((host, resolved_port))
    }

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
                provider_instance: Some("hostdir".into()),
                machine_generation: Some("res_fe_a:7".into()),
                host_rewrite: HostRewrite::Localhost,
            },
        ));
        inner.numeric.push((
            "fe-a".into(),
            remote_port,
            PeerEndpointTarget {
                port: remote_port,
                provider_instance: Some("hostdir".into()),
                machine_generation: Some("res_fe_a:7".into()),
                host_rewrite: HostRewrite::Localhost,
            },
        ));
        let dialer = Arc::new(inner);
        let (base, _, _) = world(Vec::new(), false);
        let proxy = Arc::new(base.with_loopback_guests());
        proxy.attach_peer_dialer(dialer.clone());

        let (ok, numeric_ok, missing) = through_mux(proxy, |at| async move {
            let mux = at.port();
            let ok = raw_http(
                at,
                &format!("GET / HTTP/1.1\r\nHost: web--fe-a.peer-a.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            let numeric_ok = raw_http(
                at,
                &format!("GET / HTTP/1.1\r\nHost: {remote_port}--fe-a.peer-a.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            let missing = raw_http(
                at,
                &format!("GET / HTTP/1.1\r\nHost: nope--fe-a.peer-a.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            (ok, numeric_ok, missing)
        })
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(
            ok.contains(&format!("host: localhost:{remote_port}")),
            "{ok}"
        );
        assert!(numeric_ok.starts_with("HTTP/1.1 200 OK"), "{numeric_ok}");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
        let expected = (
            "dmn_peer_a".into(),
            "fe-a".into(),
            remote_port,
            Some("hostdir".into()),
            Some("res_fe_a:7".into()),
        );
        assert_eq!(
            *dialer.calls.lock().unwrap(),
            vec![expected.clone(), expected]
        );
    }

    struct StaticHostdirInv(Vec<sw_compute::Resource>);
    impl sw_compute::Inventory for StaticHostdirInv {
        fn observe(
            &self,
            _query: sw_compute::InventoryQuery,
        ) -> sw_kernel_types::EffectFuture<
            '_,
            Result<sw_compute::InventoryPage, sw_compute::ProviderError>,
        > {
            let resources = self.0.clone();
            Box::pin(async move {
                Ok(sw_compute::InventoryPage {
                    resources,
                    coverage: Vec::new(),
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    struct SingleHostdirListing(crate::machines::Listed);
    impl crate::machines::Machines for SingleHostdirListing {
        fn list(&self) -> sw_kernel_types::EffectFuture<'_, crate::machines::Listing> {
            let m = self.0.clone();
            Box::pin(async move {
                crate::machines::Listing {
                    machines: vec![m],
                    failed: Vec::new(),
                }
            })
        }
    }

    fn make_hostdir_backend(
        machine_name: &str,
        gen_num: u64,
        routes_file: std::path::PathBuf,
    ) -> (
        Arc<sw_family_machines::PreviewUrlSlot>,
        Arc<crate::WebProxy>,
        jiff::Timestamp,
        sw_kernel_types::DaemonIdentity,
    ) {
        use std::collections::{BTreeMap, BTreeSet};
        use sw_compute::{
            Allocation, Constraints, Factory, Instance, InstanceId, Isolation, MachineState,
            Persistence, Platform, ProviderKind, Resource, ResourceGeneration, ResourceId,
        };
        use sw_family_machines::{ContextOptions, DurabilityOptions, PreviewUrlSlot, Settings};
        use sw_kernel_types::{DaemonId, DaemonIdentity, ProviderClass, SchemaDoc};

        let mut metadata = BTreeMap::new();
        metadata.insert("routes_file".into(), routes_file.display().to_string());
        let resource = Resource {
            id: ResourceId(format!("res_{machine_name}")),
            name: machine_name.into(),
            external_id: None,
            generation: ResourceGeneration(gen_num),
            state: MachineState::Running,
            platform: Platform::default(),
            memory_mib: None,
            actions: BTreeSet::new(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: Some("127.0.0.1".into()),
            metadata,
        };
        let factory = Factory {
            kind: ProviderKind::new("hostdir").unwrap(),
            schema: SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            verbs: BTreeSet::new(),
            constraints: Constraints {
                architectures: vec!["x86_64".into()],
                isolation: Isolation::Process,
                persistence: Persistence::Persistent,
                max_memory_mib: None,
                allocation: Allocation::Enroll,
                hosts: vec!["linux/amd64".into()],
                channel: false,
            },
            class: ProviderClass::EvidenceOnly,
            build: Arc::new(|_, _, _| unreachable!()),
        };
        let mut inst = Instance::new(InstanceId::new("hostdir").unwrap(), &factory);
        inst.inventory = Some(Arc::new(StaticHostdirInv(vec![resource])));

        let mut composer = sw_core::Composer::new();
        composer.instance(inst);
        let slot = Arc::new(PreviewUrlSlot::new());
        let settings = Settings {
            host: "linux".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        };
        let durability = DurabilityOptions {
            preview_urls: Some(slot.clone()),
            ..DurabilityOptions::default()
        };
        sw_family_machines::register_with_durability(
            &mut composer,
            &settings,
            &ContextOptions::default(),
            &durability,
        )
        .unwrap();

        let listed = crate::machines::Listed {
            name: machine_name.into(),
            instance: 0,
            provider_instance: "hostdir".into(),
            generation: Some(format!("res_{machine_name}:{gen_num}")),
            realm: None,
            running: true,
            state: "running".into(),
            allow_loopback: true,
            routes_file: Some(routes_file),
            address: Some("127.0.0.1".parse().unwrap()),
        };
        let clock = Arc::new(sw_compute::SystemClock);
        let proxy = Arc::new(crate::WebProxy::new(
            Arc::new(SingleHostdirListing(listed)),
            clock,
            false,
            BTreeMap::new(),
        ));
        let now: jiff::Timestamp = "2026-12-28T23:00:00Z".parse().unwrap();
        let daemon = DaemonIdentity::alone(DaemonId::from_parts(now, 1));
        (slot, proxy, now, daemon)
    }

    #[tokio::test]
    async fn hostdir_and_observed_peer_tunnels_enforce_declared_ports_and_generations() {
        use crate::observed::{OBSERVED_PROVIDER, ObservedStore};
        use crate::tests::files;
        use sw_ingress_types::AttachRequest;

        let dir = tempfile::tempdir().unwrap();
        let routes_path = dir.path().join("routes");
        let app_port = spawn_echo(false).await;
        std::fs::write(&routes_path, format!("web {app_port}\n")).unwrap();

        let (slot, proxy, now, daemon) = make_hostdir_backend("reh-fe-master", 3, routes_path);
        let observed = Arc::new(ObservedStore::new(None));
        observed
            .attach(
                &AttachRequest {
                    machine: "obs-app".into(),
                    service: "web".into(),
                    port: app_port,
                    host_rewrite: HostRewrite::Preserve,
                    incarnation: None,
                    realm: None,
                },
                now,
            )
            .unwrap();
        proxy.set_observed(observed);

        let cold = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "reh-fe-master",
            app_port,
            Some("hostdir"),
            Some("res_reh-fe-master:3"),
            daemon.clone(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(cold, ("127.0.0.1".into(), app_port));

        proxy
            .refresh(
                &files(&[("reh-fe-master", Ok(format!("web {app_port}\n")))]),
                true,
            )
            .await;
        let cached = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "reh-fe-master",
            app_port,
            Some("hostdir"),
            Some("res_reh-fe-master:3"),
            daemon.clone(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(cached, ("127.0.0.1".into(), app_port));

        let undeclared = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "reh-fe-master",
            22,
            Some("hostdir"),
            Some("res_reh-fe-master:3"),
            daemon.clone(),
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(undeclared.reason.as_str(), "SW_INGRESS_ROUTE_UNDECLARED");

        let stale = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "reh-fe-master",
            app_port,
            Some("hostdir"),
            Some("res_reh-fe-master:999"),
            daemon.clone(),
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(stale.reason.as_str(), "SW_INGRESS_PIN_STALE");

        let obs_ok = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "obs-app",
            app_port,
            Some(OBSERVED_PROVIDER),
            None,
            daemon.clone(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(obs_ok, ("127.0.0.1".into(), app_port));

        let obs_undeclared = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "obs-app",
            22,
            Some(OBSERVED_PROVIDER),
            None,
            daemon.clone(),
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(
            obs_undeclared.reason.as_str(),
            "SW_INGRESS_ROUTE_UNDECLARED"
        );

        let obs_pinned = resolve_peer_tcp_target(
            &proxy,
            &slot,
            "obs-app",
            app_port,
            Some(OBSERVED_PROVIDER),
            Some("res_any:1"),
            daemon,
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(obs_pinned.reason.as_str(), "SW_INGRESS_PIN_STALE");
    }

    struct BackendPeerDialer {
        slot: Arc<sw_family_machines::PreviewUrlSlot>,
        remote_proxy: Arc<crate::WebProxy>,
        now: jiff::Timestamp,
        daemon: sw_kernel_types::DaemonIdentity,
        target: PeerEndpointTarget,
    }

    impl crate::upstream::PeerDialer for BackendPeerDialer {
        fn resolve_peer(
            &self,
            label: &str,
        ) -> sw_kernel_types::EffectFuture<'_, Option<(String, String)>> {
            let hit = label.eq_ignore_ascii_case("actuallymaybe-linux");
            Box::pin(async move { hit.then(|| ("dmn_linux".into(), "actuallymaybe-linux".into())) })
        }

        fn resolve_endpoint(
            &self,
            owner: &str,
            machine: &str,
            service: Option<&str>,
            port: Option<u16>,
            _realm: Option<&str>,
        ) -> Option<PeerEndpointTarget> {
            if owner != "dmn_linux" || machine != "reh-fe-master" {
                return None;
            }
            if service.is_some_and(|s| s.eq_ignore_ascii_case("web"))
                || port.is_some_and(|p| p == self.target.port)
            {
                return Some(self.target.clone());
            }
            port.map(|p| PeerEndpointTarget {
                port: p,
                provider_instance: Some("hostdir".into()),
                machine_generation: self.target.machine_generation.clone(),
                host_rewrite: HostRewrite::Localhost,
            })
        }

        fn dial_peer(
            &self,
            _owner: &str,
            machine: &str,
            port: u16,
            instance: Option<&str>,
            generation: Option<&str>,
        ) -> sw_kernel_types::EffectFuture<'_, Result<crate::upstream::BoxStream, String>> {
            let slot = self.slot.clone();
            let remote_proxy = self.remote_proxy.clone();
            let machine = machine.to_owned();
            let instance = instance.map(str::to_owned);
            let generation = generation.map(str::to_owned);
            let now = self.now;
            let daemon = self.daemon.clone();
            Box::pin(async move {
                let (host, target_port) = resolve_peer_tcp_target(
                    &remote_proxy,
                    &slot,
                    &machine,
                    port,
                    instance.as_deref(),
                    generation.as_deref(),
                    daemon,
                    now,
                )
                .await
                .map_err(|e| format!("{}: {}", e.reason, e.message))?;
                let stream = tokio::net::TcpStream::connect((host.as_str(), target_port))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Box::pin(stream) as crate::upstream::BoxStream)
            })
        }
    }

    #[tokio::test]
    async fn peer_mux_to_hostdir_backend_serves_declared_route_and_blocks_undeclared_port() {
        let dir = tempfile::tempdir().unwrap();
        let routes_path = dir.path().join("routes");
        let app_port = spawn_echo(false).await;
        std::fs::write(&routes_path, format!("web {app_port}\n")).unwrap();

        let (slot, remote_proxy, now, daemon) =
            make_hostdir_backend("reh-fe-master", 5, routes_path);
        let (client_base, _, _) = world(Vec::new(), false);
        let client_proxy = Arc::new(client_base.with_loopback_guests());
        client_proxy.attach_peer_dialer(Arc::new(BackendPeerDialer {
            slot,
            remote_proxy,
            now,
            daemon,
            target: PeerEndpointTarget {
                port: app_port,
                provider_instance: Some("hostdir".into()),
                machine_generation: Some("res_reh-fe-master:5".into()),
                host_rewrite: HostRewrite::Localhost,
            },
        }));

        let (ok, blocked_low, blocked) = through_mux(client_proxy, |at| async move {
            let mux = at.port();
            let ok = raw_http(
                at,
                &format!(
                    "GET /hello HTTP/1.1\r\nHost: web--reh-fe-master.actuallymaybe-linux.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            let blocked_low = raw_http(
                at,
                &format!(
                    "GET /secret HTTP/1.1\r\nHost: 22--reh-fe-master.actuallymaybe-linux.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            let blocked = raw_http(
                at,
                &format!(
                    "GET /secret HTTP/1.1\r\nHost: 5432--reh-fe-master.actuallymaybe-linux.sw.localhost:{mux}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            (ok, blocked_low, blocked)
        })
        .await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("get /hello"), "{ok}");
        assert!(
            blocked_low.starts_with("HTTP/1.1 421 Misdirected Request"),
            "{blocked_low}"
        );
        assert!(blocked.starts_with("HTTP/1.1 502 Bad Gateway"), "{blocked}");
        assert!(blocked.contains("SW_INGRESS_ROUTE_UNDECLARED"), "{blocked}");
    }
}
