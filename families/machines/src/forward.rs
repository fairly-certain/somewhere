//! `machine.forward.v1` (Phase P4 of `provisioning-on-verbs.md` and `cli.md`): holds a
//! loopback TCP port forward on the host to a running machine's guest port for the lifetime
//! of its Operation, ending cleanly when cancelled or when its optional duration elapses.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{InventoryQuery, MachineState, OperationContext};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{EffectCall, EffectError, EffectFuture, OperationId};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NonReplayable, Plain, Ran, Verb};

use crate::RegisterError;
pub use crate::emulators::SimulatorStream;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::row::MachineName;
use crate::verb::{Failure, ran};

/// The capability name.
pub const FORWARD: &str = <Forward as sw_verb::Verb>::NAME;

const MAX_TIMEOUT: SignedDuration = SignedDuration::from_hours(24);

/// In-memory authenticated HTTP(S) upstream target for remote sandbox port forwards.
///
/// Never serialized into [`ForwardResult`], journal entries, or logs so preview tokens
/// remain strictly in daemon memory for the duration of the forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamHttp {
    /// Clean upstream HTTP(S) base URL (never carrying secret query tokens).
    pub url: String,
    /// Optional auth headers injected on forwarded HTTP requests.
    pub headers: BTreeMap<String, String>,
    /// Optional tokenized URL visited once to capture session cookies (e.g. Boat `?_token=...`).
    pub cookie_exchange_url: Option<String>,
}

/// Destination resolved by the owning daemon for each authenticated peer tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerForwardTarget {
    pub owner: String,
    pub machine: String,
    pub instance: Option<String>,
    pub port: u16,
}

/// Parameters for one host-to-guest TCP or remote HTTP(S) forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    pub listen_host: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub duration: Option<SignedDuration>,
    /// When present, proxy HTTP traffic over HTTPS to this upstream instead of raw TCP.
    pub upstream_http: Option<UpstreamHttp>,
    /// Revalidate a host simulator stream before each new connection.
    pub simulator: Option<SimulatorStream>,
    pub peer: Option<PeerForwardTarget>,
}

/// Summary reported when a port forward finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardReport {
    pub listen_host: String,
    pub listen_port: u16,
    pub target_host: String,
    pub target_port: u16,
    pub connections: u64,
}

/// Composition-root TCP port forwarder backing `machine.forward.v1`.
pub trait PortForwarder: Send + Sync + std::fmt::Debug {
    /// Binds `(spec.listen_host, spec.listen_port)`, forwards accepted TCP connections to
    /// `(spec.target_host, spec.target_port)`, and runs until `spec.duration` elapses or the
    /// future is cancelled.
    fn forward<'a>(
        &'a self,
        operation: OperationId,
        spec: ForwardSpec,
    ) -> EffectFuture<'a, Result<ForwardReport, EffectError>>;
}

/// `machine.forward.v1`'s input arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ForwardArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    /// Owning daemon ID from the machines View for a federated machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub owner: Option<String>,
    /// Guest TCP port to forward to (1..=65535).
    pub guest_port: u16,
    /// Loopback host address to bind (`127.0.0.1`, `::1`, or `localhost`; default `127.0.0.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub listen_host: Option<String>,
    /// Local port to bind (0 selects an ephemeral port; defaults to 0 for peers and host simulators, otherwise `guest_port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u16")]
    pub listen_port: Option<u16>,
    /// Optional lifetime in seconds (omitted holds until cancelled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u64")]
    pub duration_seconds: Option<u64>,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
}

/// `machine.forward.v1`'s settled output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ForwardResult {
    pub machine: String,
    pub listen_host: String,
    pub listen_port: u16,
    pub target_host: String,
    pub guest_port: u16,
    pub connections: u64,
}

pub(crate) struct Forward {
    instances: Arc<Instances>,
    forwarder: Option<Arc<dyn PortForwarder>>,
}

impl Forward {
    pub(crate) fn new(
        instances: Arc<Instances>,
        forwarder: Option<Arc<dyn PortForwarder>>,
    ) -> Self {
        Self {
            instances,
            forwarder,
        }
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

async fn provider_target(
    served: &crate::Served,
    id: &sw_compute::InstanceId,
    name: &str,
    port: u16,
    op: &OperationContext,
) -> Result<(String, Option<UpstreamHttp>), Failure> {
    let qualified = crate::row::canonical_ref(id.as_str(), name);
    let inventory = served.inventory.clone().ok_or_else(|| {
        refused(
            reason::SW_MACHINE_GUEST_UNREACHABLE,
            format!("the {id} instance keeps no inventory to resolve {qualified}"),
        )
    })?;

    let page = served
        .observe(
            op,
            &inventory,
            InventoryQuery {
                names: vec![name.to_owned()],
                ..InventoryQuery::default()
            },
        )
        .await?;

    let Some(resource) = page.find(name) else {
        return Err(refused(
            reason::SW_MACHINE_NOT_FOUND,
            format!("{id} lists no machine {name}"),
        )
        .into());
    };
    if resource.state != MachineState::Running {
        return Err(refused(
            reason::SW_MACHINE_NOT_RUNNING,
            format!(
                "{qualified} is {}, not running; start it with machine.start.v1 first",
                resource.state
            ),
        )
        .into());
    }
    let mut target_host = resource
        .address
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_owned);
    let mut upstream_http = None;
    if let Some(preview) = &served.preview
        && let Ok(access) = preview.resolve(name, port).await
    {
        let clean = access.url.trim().trim_end_matches('/').to_owned();
        if clean.starts_with("http://") || clean.starts_with("https://") {
            target_host = Some(clean.clone());
            upstream_http = Some(UpstreamHttp {
                url: clean,
                headers: access.headers,
                cookie_exchange_url: access.launch_url,
            });
        }
    }
    let target_host = target_host.ok_or_else(|| {
        refused(
            reason::SW_MACHINE_GUEST_UNREACHABLE,
            format!("{qualified} has no observed address or preview URL to forward to"),
        )
    })?;
    if upstream_http.is_none()
        && (target_host.starts_with("http://") || target_host.starts_with("https://"))
    {
        upstream_http = Some(UpstreamHttp {
            url: target_host.trim_end_matches('/').to_owned(),
            headers: BTreeMap::new(),
            cookie_exchange_url: None,
        });
    }

    Ok((target_host, upstream_http))
}

impl Verb for Forward {
    const NAME: &'static str = "machine.forward.v1";
    type Input = ForwardArguments;
    type Output = ForwardResult;
    type Class = NonReplayable;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Forward a local loopback TCP port to a port inside a running machine until the Operation is cancelled.",
            "Never directly: invoked by sw machine forward for temporary loopback TCP access.",
        )
        .avoid_when("The machine is stopped; start it with machine.start.v1 first.")
        .example(json!({
            "machine": "firecracker/int-9313",
            "guest_port": 8080,
            "listen_port": 18080,
        }))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("owner", "Owning daemon ID from the machines View for a federated machine."),
            ("guest_port", "Guest TCP port to forward to (1..=65535)."),
            ("listen_host", "Loopback host address to bind (127.0.0.1, ::1, or localhost; defaults to 127.0.0.1)."),
            ("listen_port", "Local port to bind (0 selects an ephemeral port; defaults to 0 for peers and host simulators, otherwise guest_port)."),
            ("duration_seconds", "Optional lifetime in seconds; when absent, holds until the Operation is cancelled."),
            ("instance", "The provider instance ID; the host's own when absent."),
        ])
        .cli(CliHint {
            path: Some(vec!["machine".into(), "forward".into()]),
            positional: vec!["machine".into(), "guest_port".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: ForwardArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ForwardResult>, Failure> {
        if input.guest_port == 0 {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                "guest_port must be between 1 and 65535".into(),
            )
            .into());
        }
        let listen_host = input
            .listen_host
            .as_deref()
            .unwrap_or("127.0.0.1")
            .trim()
            .to_owned();
        if !is_loopback(&listen_host) {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                format!(
                    "listen_host {listen_host:?} is refused: port forwards bind loopback (127.0.0.1, ::1, or localhost) only"
                ),
            )
            .into());
        }
        let Some(forwarder) = &self.forwarder else {
            return Err(refused(
                reason::SW_MACHINE_GUEST_UNREACHABLE,
                "this daemon was started without a TCP port forwarder".into(),
            )
            .into());
        };
        let duration = input
            .duration_seconds
            .map(|s| SignedDuration::from_secs(i64::try_from(s.clamp(1, 86_400)).unwrap_or(60)));
        if let Some(owner) = input
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty() && *id != call.daemon.id.to_string())
        {
            MachineName::parse(&input.machine)
                .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;
            let spec = ForwardSpec {
                listen_host,
                listen_port: input.listen_port.unwrap_or(0),
                target_host: owner.to_owned(),
                target_port: input.guest_port,
                duration,
                upstream_http: None,
                simulator: None,
                peer: Some(PeerForwardTarget {
                    owner: owner.to_owned(),
                    machine: input.machine.to_string(),
                    instance: input.instance.map(Into::into),
                    port: input.guest_port,
                }),
            };
            let report = forwarder.forward(call.attempt.operation, spec).await?;
            return settled(input.machine.to_string(), owner, report);
        }
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let qualified = crate::row::canonical_ref(id.as_str(), &name.name);
        let simulator = served.simulator_stream(&name.name, input.guest_port)?;
        let (target_host, upstream_http) = if simulator.is_some() {
            (crate::emulators::LOOPBACK.to_owned(), None)
        } else {
            provider_target(
                served,
                &id,
                &name.name,
                input.guest_port,
                &OperationContext::of(&call, None),
            )
            .await?
        };

        let spec = ForwardSpec {
            listen_host,
            // A host simulator already occupies the guest port on loopback.
            listen_port: input.listen_port.unwrap_or(if simulator.is_some() {
                0
            } else {
                input.guest_port
            }),
            simulator,
            target_host,
            target_port: input.guest_port,
            duration,
            upstream_http,
            peer: None,
        };
        let report = forwarder.forward(call.attempt.operation, spec).await?;
        settled(qualified, id.as_str(), report)
    }
}

fn settled(
    qualified: String,
    provider: &str,
    report: ForwardReport,
) -> Result<Ran<ForwardResult>, Failure> {
    let result = ForwardResult {
        machine: qualified.clone(),
        listen_host: report.listen_host.clone(),
        listen_port: report.listen_port,
        target_host: report.target_host.clone(),
        guest_port: report.target_port,
        connections: report.connections,
    };
    let summary = format!(
        "Forwarded {}:{} to {qualified} ({}:{}) across {} connection(s).",
        report.listen_host,
        report.listen_port,
        report.target_host,
        report.target_port,
        report.connections
    );
    let native = json!({
        "machine": qualified,
        "listen": format!("{}:{}", report.listen_host, report.listen_port),
        "target": format!("{}:{}", report.target_host, report.target_port),
        "connections": report.connections,
    });
    ran(result, native, summary, None, provider)
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    forwarder: Option<Arc<dyn PortForwarder>>,
) -> Result<(), RegisterError> {
    let verb = Forward::new(instances.clone(), forwarder);
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            crate::handlers::machine_resource(o, instances);
            o.publishes = vec!["operation".into()];
            o.timeout = MAX_TIMEOUT;
            o.interruptible = true;
        },
    ))?);
    Ok(())
}
