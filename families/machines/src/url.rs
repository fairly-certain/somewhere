//! `machine.url.v1`: resolves a running machine's HTTP(S) URL for one guest port across both
//! local hypervisors and remote compute providers (`sw_compute::Preview`).
//!
//! Secret preview tokens (`launch_url` query tokens and provider auth headers) NEVER enter
//! [`UrlResult`], receipts, or the Operation journal. Direct desktop/CLI browser launches obtain
//! the ephemeral `launch_url` in daemon memory through [`PreviewUrlSlot`] (`POST /v1/preview/url`),
//! while header-authenticated providers (`requires_forward = true`, such as Daytona and E2B)
//! open cleanly through `machine.forward.v1`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{InventoryQuery, MachineState, OperationContext};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    CapabilityName, DaemonIdentity, EffectCall, EffectError, OperationId, Reason,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::row::strip_url_token;
use crate::verb::{Failure, ran};

/// The capability name.
pub const URL: &str = <Url as sw_verb::Verb>::NAME;

/// `machine.url.v1`'s input arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct UrlArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    /// Guest TCP port to resolve (1..=65535).
    pub port: u16,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
}

/// `machine.url.v1`'s journal-safe output (never carries secret query tokens or auth headers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct UrlResult {
    pub machine: String,
    pub provider: String,
    pub provider_instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub port: u16,
    /// Clean non-secret HTTP(S) URL (stripped of any `?_token=...` query parameter).
    pub url: String,
    /// Whether the upstream preview requires token or header authentication.
    pub token_protected: bool,
    /// True when authentication requires custom HTTP headers rather than a browser URL;
    /// clients should open via `machine.forward.v1` loopback proxying.
    pub requires_forward: bool,
    /// Recommended browser access strategy: `"direct"`, `"token_url"`, or `"forward"`.
    pub access: String,
}

/// In-memory preview resolution returned by [`PreviewUrlSlot::resolve`] for non-journaled
/// local-socket requests (`POST /v1/preview/url`).
///
/// `launch_url` and `headers` are kept strictly in memory and never persisted to Views,
/// receipts, or logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPreviewUrl {
    pub result: UrlResult,
    pub launch_url: Option<String>,
    /// Server-side authentication headers returned by a cloud compute provider's `Preview`
    /// implementation (e.g., Daytona/E2B preview headers). Kept strictly in daemon memory for
    /// `WebProxy`'s cloud upstream proxy and NEVER serialized into receipts or Views.
    pub headers: BTreeMap<String, String>,
    /// Current machine resource Generation (`<resource_id>:<generation>`), matching the
    /// `machine_generation` field published in `endpoints` View for fencing peer tunnels.
    pub generation: Option<String>,
    /// Direct host-routable guest TCP target `(ip, port)` when this machine runs on a local
    /// hypervisor/container (Firecracker, Apple, Docker) rather than a public HTTPS edge.
    /// Used strictly in-memory for federated Tailnet port tunneling (`GET /v1/peers/tunnel`).
    pub tcp_target: Option<(String, u16)>,
}

/// Handle filled when `forge-family-machines` registers, allowing the composition root's
/// transport layer to resolve ephemeral preview launch URLs outside the Operation journal.
#[derive(Default)]
pub struct PreviewUrlSlot {
    instances: OnceLock<Arc<Instances>>,
}

impl std::fmt::Debug for PreviewUrlSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviewUrlSlot")
            .field("bound", &self.instances.get().is_some())
            .finish()
    }
}

impl PreviewUrlSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn bind(&self, instances: Arc<Instances>) {
        let _ = self.instances.set(instances);
    }

    /// Resolves `port` on `machine` using the bound provider instances, returning the clean
    /// [`UrlResult`] plus any in-memory one-shot `launch_url` for direct browser opens.
    pub async fn resolve(
        &self,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> Result<ResolvedPreviewUrl, EffectError> {
        let Some(instances) = self.instances.get() else {
            return Err(refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                "this daemon has no compute provider instances to resolve machine URLs".into(),
            ));
        };
        let cap = CapabilityName::new(URL).unwrap_or_else(|_| {
            // Static constant is always a valid capability name.
            unreachable!("machine.url.v1 is a valid capability name")
        });
        let op = OperationContext::unleased(OperationId::from_parts(now, 0), daemon, cap, None);
        resolve_with_instances(instances, machine, port, instance, &op).await
    }

    /// True when `(machine, instance)` targets an `Isolation::Process` provider (e.g. `hostdir`),
    /// whose loopback TCP targets must be checked against the machine's declared routes.
    pub fn is_process_target(&self, machine: &str, instance: Option<&str>) -> bool {
        self.instances
            .get()
            .and_then(|instances| instances.target(machine, instance).ok())
            .is_some_and(|(_, served, _)| served.isolation == sw_compute::Isolation::Process)
    }

    /// Resolves a running local/host-routable machine's raw TCP target `(ip, port)` for
    /// federated Tailnet tunneling (`GET /v1/peers/tunnel`), without Generation fencing.
    pub async fn resolve_tcp_target(
        &self,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> Result<(String, u16), EffectError> {
        self.resolve_tcp_target_checked(machine, port, instance, None, daemon, now)
            .await
    }

    /// Resolves a running local/host-routable machine's raw TCP target `(ip, port)` for
    /// federated Tailnet tunneling (`GET /v1/peers/tunnel`), refusing with
    /// `SW_INGRESS_PIN_STALE` when `expected_generation` is supplied and does not match the
    /// machine's current resource Generation.
    pub async fn resolve_tcp_target_checked(
        &self,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        expected_generation: Option<&str>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> Result<(String, u16), EffectError> {
        if let Some(instances) = self.instances.get() {
            let (_, served, name) = instances.target(machine, instance)?;
            if served.simulator_stream(&name.name, port)?.is_some() {
                let resource = crate::emulators::simulator_id(served.kind.as_str());
                check_generation(machine, expected_generation, Some(&format!("{resource}:1")))?;
                return Ok((crate::emulators::LOOPBACK.into(), port));
            }
        }
        let resolved = self.resolve(machine, port, instance, daemon, now).await?;
        check_generation(
            &resolved.result.machine,
            expected_generation,
            resolved.generation.as_deref(),
        )?;
        resolved.tcp_target.ok_or_else(|| {
            refused(
                reason::SW_MACHINE_GUEST_UNREACHABLE,
                format!(
                    "{} has no direct host-routable guest IP for TCP tunneling",
                    resolved.result.machine
                ),
            )
        })
    }
}

fn check_generation(
    machine: &str,
    expected: Option<&str>,
    current: Option<&str>,
) -> Result<(), EffectError> {
    if let Some(expected) = expected.map(str::trim).filter(|g| !g.is_empty())
        && current != Some(expected)
    {
        return Err(refused(
            Reason::new("SW_INGRESS_PIN_STALE"),
            format!(
                "{machine} generation mismatch: expected {expected}, current is {}",
                current.unwrap_or("none")
            ),
        ));
    }
    Ok(())
}

/// Returns whether `served` runs machines on this host (and therefore behind `swd`'s local
/// `*.sw.localhost` web proxy), decided from data locality and host/channel bindings rather than
/// provider kind names.
fn is_local_served(
    id: &sw_compute::InstanceId,
    host: &sw_compute::InstanceId,
    served: &crate::Served,
) -> bool {
    if let Some(locality) = served.data_locality.as_ref() {
        if locality.residency == Some(sw_compute::DataResidency::Local)
            || locality.jurisdiction == Some(sw_compute::DataJurisdiction::Local)
        {
            return true;
        }
        if locality.region.is_some()
            || locality.residency.is_some()
            || locality.jurisdiction.is_some()
        {
            return false;
        }
    }
    id == host || served.channel
}

async fn resolve_with_instances(
    instances: &Instances,
    machine: &str,
    port: u16,
    instance: Option<&str>,
    op: &OperationContext,
) -> Result<ResolvedPreviewUrl, EffectError> {
    if port == 0 {
        return Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            "port must be between 1 and 65535".into(),
        ));
    }
    let (id, served, name) = instances.target(machine, instance)?;
    let inventory = served.inventory.clone().ok_or_else(|| {
        refused(
            reason::SW_MACHINE_GUEST_UNREACHABLE,
            format!("the {id} instance keeps no inventory to resolve {machine}"),
        )
    })?;
    let page = served
        .observe(
            op,
            &inventory,
            InventoryQuery {
                names: vec![name.name.clone()],
                ..InventoryQuery::default()
            },
        )
        .await?;
    let qualified = format!("{}/{}", served.kind, name.name);
    let Some(resource) = page.find(&name.name) else {
        return Err(refused(
            reason::SW_MACHINE_NOT_FOUND,
            format!("{id} lists no machine {}", name.name),
        ));
    };
    if resource.state != MachineState::Running {
        return Err(refused(
            reason::SW_MACHINE_NOT_RUNNING,
            format!(
                "{qualified} is {}, not running; start it with machine.start.v1 first",
                resource.state
            ),
        ));
    }

    let generation = Some(format!("{}:{}", resource.id, resource.generation));

    if let Some(preview) = &served.preview {
        let preview_access = preview.resolve(&name.name, port).await?;
        let (clean_url, stripped_token) = strip_url_token(&preview_access.url);
        let requires_forward = !preview_access.headers.is_empty();
        let token_protected = preview_access.token_protected
            || stripped_token
            || requires_forward
            || preview_access.launch_url.is_some();
        let launch_url = if requires_forward {
            None
        } else {
            preview_access
                .launch_url
                .or_else(|| stripped_token.then(|| preview_access.url.trim().to_owned()))
        };
        let access = if requires_forward {
            "forward"
        } else if launch_url.is_some() {
            "token_url"
        } else {
            "direct"
        };
        return Ok(ResolvedPreviewUrl {
            result: UrlResult {
                machine: qualified,
                provider: served.kind.as_str().to_owned(),
                provider_instance: id.as_str().to_owned(),
                external_id: resource.external_id.clone(),
                port,
                url: clean_url,
                token_protected,
                requires_forward,
                access: access.into(),
            },
            launch_url,
            headers: preview_access.headers,
            generation,
            tcp_target: None,
        });
    }

    // Local hypervisors, Docker, or providers without a Preview trait.
    let addr = resource
        .address
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty());
    let (url, token_protected, launch_url, access, tcp_target) = match addr {
        Some(a) if a.starts_with("http://") || a.starts_with("https://") => {
            let (clean, stripped) = strip_url_token(a);
            (
                clean,
                stripped,
                stripped.then(|| a.to_owned()),
                if stripped { "token_url" } else { "direct" },
                None,
            )
        }
        Some(raw) => {
            let bare = raw.split_once('/').map_or(raw, |(ip, _)| ip);
            let parsed_ip = bare.parse::<std::net::IpAddr>().ok();
            let host_url = if is_local_served(&id, &instances.host, served) {
                format!("http://{}.sw.localhost:{port}/", name.name)
            } else {
                match parsed_ip {
                    Some(std::net::IpAddr::V6(v6)) => format!("http://[{v6}]:{port}/"),
                    Some(std::net::IpAddr::V4(v4)) => format!("http://{v4}:{port}/"),
                    None => format!("http://{bare}:{port}/"),
                }
            };
            let tcp_target = parsed_ip
                .filter(|ip| {
                    served.isolation == sw_compute::Isolation::Process
                        || !ip.to_canonical().is_loopback()
                })
                .map(|ip| (ip.to_string(), port));
            (host_url, false, None, "direct", tcp_target)
        }
        None => (
            format!("http://{}.sw.localhost:{port}/", name.name),
            false,
            None,
            "direct",
            None,
        ),
    };

    Ok(ResolvedPreviewUrl {
        result: UrlResult {
            machine: qualified,
            provider: served.kind.as_str().to_owned(),
            provider_instance: id.as_str().to_owned(),
            external_id: resource.external_id.clone(),
            port,
            url,
            token_protected,
            requires_forward: false,
            access: access.into(),
        },
        launch_url,
        headers: BTreeMap::new(),
        generation,
        tcp_target,
    })
}

pub(crate) struct Url {
    instances: Arc<Instances>,
}

impl Verb for Url {
    const NAME: &'static str = "machine.url.v1";
    type Input = UrlArguments;
    type Output = UrlResult;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Resolve a running machine's preview URL for a guest port.",
            "Get a machine's browser URL or check if machine.forward.v1 is needed.",
        )
        .avoid_when("Machine is stopped; start it first.")
        .prerequisite("machine running", Some("Check sw://views/machines."))
        .example(json!({
            "machine": "apple/int-9313",
            "port": 3000,
        }))
        .arguments(&[
            ("machine", "Machine provider/name."),
            ("port", "Guest TCP port (1..=65535)."),
            ("instance", "Provider instance ID (optional)."),
        ])
        .cli(CliHint {
            path: Some(vec!["machine".into(), "url".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: UrlArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<UrlResult>, Failure> {
        let op = OperationContext::of(&call, None);
        let resolved = resolve_with_instances(
            &self.instances,
            &input.machine,
            input.port,
            input.instance.as_deref(),
            &op,
        )
        .await?;
        let res = resolved.result;
        let summary = format!(
            "Resolved {} port {} -> {} (access: {}).",
            res.machine, res.port, res.url, res.access
        );
        let native = json!({
            "machine": res.machine,
            "port": res.port,
            "url": res.url,
            "access": res.access,
            "token_protected": res.token_protected,
            "requires_forward": res.requires_forward,
        });
        let provider = res.provider_instance.clone();
        ran(res, native, summary, None, &provider)
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    slot: Option<&Arc<PreviewUrlSlot>>,
) -> Result<(), RegisterError> {
    if let Some(slot) = slot {
        slot.bind(instances.clone());
    }
    let verb = Url {
        instances: instances.clone(),
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.publishes = vec!["operation".into()];
            o.timeout = crate::READ_TIMEOUT;
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sw_compute::{
        InstanceId, Inventory, InventoryPage, LifecycleAction, Platform, Preview, PreviewAccess,
        ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    };
    use sw_kernel_types::{EffectFuture, ProviderClass};

    use super::*;
    use crate::freshness::{FreshnessHandles, InventoryFreshness};
    use crate::handlers::{Idleness, Served};
    use crate::provisioning::Provisioning;

    #[derive(Debug)]
    struct StaticInventory(Vec<Resource>);

    impl Inventory for StaticInventory {
        fn observe<'a>(
            &'a self,
            _query: InventoryQuery,
        ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
            let resources = self.0.clone();
            Box::pin(async move {
                Ok(InventoryPage {
                    resources,
                    coverage: Vec::new(),
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    #[derive(Debug)]
    struct StaticPreview(PreviewAccess);

    impl Preview for StaticPreview {
        fn resolve<'a>(
            &'a self,
            _machine: &'a str,
            _port: u16,
        ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
            let access = self.0.clone();
            Box::pin(async move { Ok(access) })
        }
    }

    fn running_resource(name: &str, address: Option<&str>) -> Resource {
        Resource {
            id: ResourceId(format!("res_test_{name}")),
            name: name.into(),
            external_id: Some(format!("ext_{name}")),
            generation: ResourceGeneration(1),
            state: MachineState::Running,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: address.map(str::to_owned),
            metadata: BTreeMap::new(),
        }
    }

    fn make_slot(
        kind: &str,
        instance_id: &str,
        resources: Vec<Resource>,
        preview: Option<PreviewAccess>,
    ) -> PreviewUrlSlot {
        let id = InstanceId::new(instance_id).unwrap();
        let mut by_id = BTreeMap::new();
        by_id.insert(
            id.clone(),
            Served {
                emulator_path: None,
                kind: ProviderKind::new(kind).unwrap(),
                class: ProviderClass::EvidenceOnly,
                isolation: sw_compute::Isolation::Container,
                inventory: Some(Arc::new(StaticInventory(resources))),
                lifecycle: None,
                provisioning: Provisioning::None,
                ready: None,
                guest: None,
                idleness: Idleness::Reported,
                captures: None,
                executor: None,
                file_transfer: None,
                preview: preview.map(|p| Arc::new(StaticPreview(p)) as Arc<dyn Preview>),
                channel: false,
                restores: None,
                data_locality: None,
                cost: None,
                economics: None,
            },
        );
        let instances = Arc::new(Instances::new(
            id,
            "mac".into(),
            by_id,
            sw_compose::FamilyDaemonSlot::default(),
            Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            &crate::GuestUpgradeOptions::default(),
            None,
        ));
        let slot = PreviewUrlSlot::new();
        slot.bind(instances);
        slot
    }

    fn test_ts() -> Timestamp {
        "2026-11-27T12:00:00Z".parse().expect("ts")
    }

    #[tokio::test]
    async fn resolves_boat_tokenized_preview_without_leaking_token_into_result() {
        let slot = make_slot(
            "boat",
            "boat-dev",
            vec![running_resource(
                "sbx-1",
                Some("https://sbx-1-3000.boat.dev"),
            )],
            Some(PreviewAccess {
                url: "https://sbx-1-3000.boat.dev/?_token=secret_abc".into(),
                token_protected: true,
                launch_url: Some("https://sbx-1-3000.boat.dev/?_token=secret_abc".into()),
                headers: BTreeMap::new(),
            }),
        );
        let now = test_ts();
        let resolved = slot
            .resolve(
                "boat/sbx-1",
                3000,
                None,
                DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1)),
                now,
            )
            .await
            .unwrap();
        assert_eq!(resolved.result.url, "https://sbx-1-3000.boat.dev");
        assert!(resolved.result.token_protected);
        assert!(!resolved.result.requires_forward);
        assert_eq!(resolved.result.access, "token_url");
        assert_eq!(
            resolved.launch_url.as_deref(),
            Some("https://sbx-1-3000.boat.dev/?_token=secret_abc")
        );
        let journal_json = serde_json::to_string(&resolved.result).unwrap();
        assert!(
            !journal_json.contains("secret_abc"),
            "journal-safe UrlResult must never carry tokens"
        );
    }

    #[tokio::test]
    async fn resolves_header_auth_preview_as_requires_forward_with_no_launch_url() {
        let mut headers = BTreeMap::new();
        headers.insert("X-Daytona-Preview-Token".into(), "tok_xyz".into());
        let slot = make_slot(
            "daytona",
            "daytona-eu",
            vec![running_resource(
                "dev-1",
                Some("https://3000-ext.daytona.works"),
            )],
            Some(PreviewAccess {
                url: "https://3000-ext.daytona.works".into(),
                token_protected: true,
                launch_url: None,
                headers,
            }),
        );
        let now = test_ts();
        let resolved = slot
            .resolve(
                "daytona/dev-1",
                3000,
                None,
                DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1)),
                now,
            )
            .await
            .unwrap();
        assert_eq!(resolved.result.url, "https://3000-ext.daytona.works");
        assert!(resolved.result.token_protected);
        assert!(resolved.result.requires_forward);
        assert_eq!(resolved.result.access, "forward");
        assert!(resolved.launch_url.is_none());
        // Auth headers stay strictly in daemon memory and never enter UrlResult JSON.
        assert_eq!(
            resolved
                .headers
                .get("X-Daytona-Preview-Token")
                .map(String::as_str),
            Some("tok_xyz")
        );
        let wire = serde_json::to_string(&resolved.result).unwrap();
        assert!(
            !wire.contains("tok_xyz"),
            "auth header leaked into UrlResult: {wire}"
        );
    }

    #[tokio::test]
    async fn resolves_local_machine_without_preview_trait_to_direct_url() {
        let slot = make_slot(
            "apple",
            "local",
            vec![running_resource("int-9313", None)],
            None,
        );
        let now = test_ts();
        let resolved = slot
            .resolve(
                "apple/int-9313",
                3000,
                None,
                DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1)),
                now,
            )
            .await
            .unwrap();
        assert_eq!(resolved.result.url, "http://int-9313.sw.localhost:3000/");
        assert!(!resolved.result.token_protected);
        assert!(!resolved.result.requires_forward);
        assert_eq!(resolved.result.access, "direct");
        assert!(resolved.launch_url.is_none());
        assert!(resolved.tcp_target.is_none());
    }

    #[tokio::test]
    async fn resolves_firecracker_cidr_ip_to_sw_localhost_url_and_preserves_tcp_target() {
        let slot = make_slot(
            "firecracker",
            "local",
            vec![running_resource("int-9327", Some("172.16.0.14/24"))],
            None,
        );
        let now = test_ts();
        let daemon = DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1));
        let resolved = slot
            .resolve("firecracker/int-9327", 30000, None, daemon.clone(), now)
            .await
            .unwrap();
        assert_eq!(resolved.result.url, "http://int-9327.sw.localhost:30000/");
        assert_eq!(resolved.tcp_target, Some(("172.16.0.14".to_owned(), 30000)));
        let target = slot
            .resolve_tcp_target("firecracker/int-9327", 30000, None, daemon.clone(), now)
            .await
            .unwrap();
        assert_eq!(target, ("172.16.0.14".to_owned(), 30000));
        // Matching generation passes; stale generation fails with SW_INGRESS_PIN_STALE.
        let expected_gen = resolved
            .generation
            .as_deref()
            .expect("generation populated");
        let checked = slot
            .resolve_tcp_target_checked(
                "firecracker/int-9327",
                30000,
                None,
                Some(expected_gen),
                daemon.clone(),
                now,
            )
            .await
            .unwrap();
        assert_eq!(checked, ("172.16.0.14".to_owned(), 30000));
        let stale = slot
            .resolve_tcp_target_checked(
                "firecracker/int-9327",
                30000,
                None,
                Some("wrong-gen:999"),
                daemon,
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(stale.reason.as_str(), "SW_INGRESS_PIN_STALE");
    }

    #[tokio::test]
    async fn resolves_remote_residency_ip_to_direct_ip_url() {
        let id = InstanceId::new("remote-eu").unwrap();
        let mut by_id = BTreeMap::new();
        by_id.insert(
            id.clone(),
            Served {
                emulator_path: None,
                kind: ProviderKind::new("vps").unwrap(),
                class: ProviderClass::EvidenceOnly,
                isolation: sw_compute::Isolation::Container,
                inventory: Some(Arc::new(StaticInventory(vec![running_resource(
                    "box-1",
                    Some("203.0.113.10/24"),
                )]))),
                lifecycle: None,
                provisioning: Provisioning::None,
                ready: None,
                guest: None,
                idleness: Idleness::Reported,
                captures: None,
                executor: None,
                file_transfer: None,
                preview: None,
                channel: false,
                restores: None,
                data_locality: Some(sw_compute::DataLocality {
                    region: Some("eu-west".into()),
                    residency: Some(sw_compute::DataResidency::Eu),
                    jurisdiction: None,
                }),
                cost: None,
                economics: None,
            },
        );
        let instances = Arc::new(Instances::new(
            InstanceId::new("local").unwrap(),
            "mac".into(),
            by_id,
            sw_compose::FamilyDaemonSlot::default(),
            Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            &crate::GuestUpgradeOptions::default(),
            None,
        ));
        let slot = PreviewUrlSlot::new();
        slot.bind(instances);
        let now = test_ts();
        let daemon = DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1));
        let resolved = slot
            .resolve("vps/box-1", 5173, Some("remote-eu"), daemon, now)
            .await
            .unwrap();
        assert_eq!(resolved.result.url, "http://203.0.113.10:5173/");
        assert_eq!(resolved.tcp_target, Some(("203.0.113.10".to_owned(), 5173)));
    }

    #[tokio::test]
    async fn non_process_provider_never_exposes_loopback_tcp_target_but_process_does() {
        let now = test_ts();
        let daemon = DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(now, 1));
        for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let slot = make_slot(
                "docker",
                "docker-local",
                vec![running_resource("box-lb", Some(addr))],
                None,
            );
            assert!(!slot.is_process_target("docker/box-lb", Some("docker-local")));
            let resolved = slot
                .resolve(
                    "docker/box-lb",
                    8080,
                    Some("docker-local"),
                    daemon.clone(),
                    now,
                )
                .await
                .unwrap();
            assert_eq!(
                resolved.tcp_target, None,
                "non-Process provider must not expose loopback target for {addr}"
            );
        }

        let id = InstanceId::new("hostdir").unwrap();
        let mut by_id = BTreeMap::new();
        by_id.insert(
            id.clone(),
            Served {
                emulator_path: None,
                kind: ProviderKind::new("hostdir").unwrap(),
                class: ProviderClass::EvidenceOnly,
                isolation: sw_compute::Isolation::Process,
                inventory: Some(Arc::new(StaticInventory(vec![running_resource(
                    "fe-1",
                    Some("127.0.0.1"),
                )]))),
                lifecycle: None,
                provisioning: Provisioning::None,
                ready: None,
                guest: None,
                idleness: Idleness::Reported,
                captures: None,
                executor: None,
                file_transfer: None,
                preview: None,
                channel: false,
                restores: None,
                data_locality: None,
                cost: None,
                economics: None,
            },
        );
        let instances = Arc::new(Instances::new(
            id,
            "linux".into(),
            by_id,
            sw_compose::FamilyDaemonSlot::default(),
            Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
            &crate::GuestUpgradeOptions::default(),
            None,
        ));
        let slot = PreviewUrlSlot::new();
        slot.bind(instances);
        assert!(slot.is_process_target("hostdir/fe-1", Some("hostdir")));
        let resolved = slot
            .resolve("fe-1", 47247, Some("hostdir"), daemon, now)
            .await
            .unwrap();
        assert_eq!(resolved.tcp_target, Some(("127.0.0.1".to_owned(), 47247)));
    }
}
