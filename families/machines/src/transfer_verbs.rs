//! First-class kernel file transfer verbs and the `transfers` View:
//! - `machine.transfer.plan.v1`: deterministic route negotiation against provider capabilities.
//! - `machine.transfer.v1`: verified streaming file upload/download with zero payload bytes in SQLite.
//! - `machine.transfer.resume.v1`: generation-checked continuation and verification of a transfer.

use std::path::{Component, Path};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    FileTransferReply, InventoryQuery, MachineState, NetworkScope, OperationContext, PublishMode,
    TransferCapabilities, TransferDirection, TransferEntryKind, TransferNegotiationRequest,
    TransferRouteCandidate, TransferRouteKind, TransferStatRequest, TransferState,
    negotiate_transfer_route, normalize_sha256_hex, transfer as compute_transfer,
    validate_transfer_path,
};
use sw_kernel_types::{CapabilityName, EffectCall, FoldSpec, ViewDecl, ViewUpdate};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::transfer_exec::{TransferRun, describe_transfer_plan, describe_transfer_resume};
use crate::verb::{Failure, ran};

pub const TRANSFER_PLAN: &str = <TransferPlan as Verb>::NAME;
pub const TRANSFER: &str = <TransferRun as Verb>::NAME;
pub const TRANSFER_RESUME: &str = <TransferResume as Verb>::NAME;
pub const TRANSFERS_VIEW: &str = "transfers";

const PLAN_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const TRANSFER_TIMEOUT: SignedDuration = SignedDuration::from_mins(20);

pub(crate) fn parse_direction(raw: &str) -> Result<TransferDirection, Failure> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "upload" => Ok(TransferDirection::Upload),
        "download" => Ok(TransferDirection::Download),
        other => Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!("direction {other:?} must be `upload` or `download`"),
        )
        .into()),
    }
}

pub(crate) fn parse_network_scope(raw: Option<&str>) -> Result<NetworkScope, Failure> {
    match raw.map(str::trim).unwrap_or("existing_control_only") {
        "local_only" => Ok(NetworkScope::LocalOnly),
        "existing_control_only" => Ok(NetworkScope::ExistingControlOnly),
        "approved_network" => Ok(NetworkScope::ApprovedNetwork),
        other => Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!("network_scope {other:?} must be `local_only`, `existing_control_only`, or `approved_network`"),
        )
        .into()),
    }
}

pub(crate) fn parse_publish_mode(raw: Option<&str>) -> Result<PublishMode, Failure> {
    match raw.map(str::trim).unwrap_or("replace_file") {
        "replace_file" => Ok(PublishMode::ReplaceFile),
        "replace_tree" => Ok(PublishMode::ReplaceTree),
        "overlay_tree" => Ok(PublishMode::OverlayTree),
        "stage_only" => Ok(PublishMode::StageOnly),
        other => Err(refused(
            reason::SW_MACHINE_NAME_INVALID,
            format!("publish_mode {other:?} must be `replace_file`, `replace_tree`, `overlay_tree`, or `stage_only`"),
        )
        .into()),
    }
}

pub(crate) fn direction_str(d: TransferDirection) -> String {
    match d {
        TransferDirection::Upload => "upload".into(),
        TransferDirection::Download => "download".into(),
    }
}

fn scope_str(s: NetworkScope) -> String {
    match s {
        NetworkScope::LocalOnly => "local_only".into(),
        NetworkScope::ExistingControlOnly => "existing_control_only".into(),
        NetworkScope::ApprovedNetwork => "approved_network".into(),
    }
}

pub(crate) fn route_kind_str(k: TransferRouteKind) -> String {
    match k {
        TransferRouteKind::LocalBinary => "local_binary".into(),
        TransferRouteKind::BrokerStream => "broker_stream".into(),
        TransferRouteKind::Rendezvous => "rendezvous".into(),
        TransferRouteKind::BoundedExec => "bounded_exec".into(),
    }
}

pub(crate) fn state_str(s: TransferState) -> String {
    match s {
        TransferState::Planned => "planned".into(),
        TransferState::Authorised => "authorised".into(),
        TransferState::Staging => "staging".into(),
        TransferState::Verifying => "verifying".into(),
        TransferState::Publishing => "publishing".into(),
        TransferState::Committed => "committed".into(),
        TransferState::Paused => "paused".into(),
        TransferState::Rejected => "rejected".into(),
        TransferState::Reconciling => "reconciling".into(),
    }
}

/// The transport tier a capability set can actually carry.
///
/// A bundle reached over BP2 stdio advertises `binary_stream: false`: its bytes ride base64
/// exec chunks, so it is a [`TransferRouteKind::BoundedExec`] route and never a local or
/// broker binary stream, whatever its network scope says.
pub(crate) fn route_kind_for_caps(caps: &TransferCapabilities) -> TransferRouteKind {
    match (caps.binary_stream, caps.network_scope) {
        (false, _) => TransferRouteKind::BoundedExec,
        (true, NetworkScope::LocalOnly) => TransferRouteKind::LocalBinary,
        (true, _) => TransferRouteKind::BrokerStream,
    }
}

pub(crate) fn validate_local_file_path(raw: &str) -> Result<&Path, Failure> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "local_path must be a clean absolute path".to_owned(),
        )
        .into());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("local_path {raw:?} must be absolute without `..`"),
        )
        .into());
    }
    Ok(path)
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct TransferPlanArguments {
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
    pub direction: String,
    pub remote_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub expected_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub network_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub publish_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct RejectedRouteView {
    pub kind: String,
    pub reason: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct TransferPlanOutput {
    pub machine: String,
    pub instance: String,
    pub direction: String,
    pub remote_path: String,
    pub route_kind: String,
    pub chunk_bytes: u64,
    pub max_parallel: u16,
    pub network_scope: String,
    pub rejected_routes: Vec<RejectedRouteView>,
}

pub use sw_intent_types::machines::MachineTransfer as TransferArguments;

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct TransferResumeArguments {
    pub transfer_id: String,
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
    pub expected_generation: u64,
    pub remote_path: String,
    pub expected_size_bytes: u64,
    pub expected_sha256: String,
}

/// Bounded metadata row folded into the `transfers` View (never holds payload bytes or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct TransferRow {
    pub transfer_id: String,
    pub machine: String,
    pub instance: String,
    pub direction: String,
    pub remote_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub mode: u32,
    pub state: String,
    pub route_kind: String,
    pub resource_generation: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct TransferOutput {
    pub transfer: TransferRow,
}

pub(crate) fn negotiate_for_caps(
    caps: &TransferCapabilities,
    direction: TransferDirection,
    publish: PublishMode,
    scope: NetworkScope,
) -> Result<(TransferRouteKind, Vec<RejectedRouteView>), Failure> {
    if matches!(publish, PublishMode::ReplaceTree | PublishMode::OverlayTree) {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
            "machine.transfer.v1 supports only `replace_file` and `stage_only`; use workspace.sync.v1 for trees".to_owned(),
        )
        .into());
    }
    if caps.max_request_bytes == 0 || caps.max_response_bytes == 0 || caps.max_parallel == 0 {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
            "the transfer adapter advertised a zero byte or parallelism limit".into(),
        )
        .into());
    }
    let candidate = TransferRouteCandidate {
        kind: route_kind_for_caps(caps),
        capabilities: caps.clone(),
        immediate_revocation: true,
    };
    let decision = negotiate_transfer_route(
        &TransferNegotiationRequest {
            direction,
            publish,
            allowed_network: scope,
            require_durable_resume: false,
            require_immediate_revocation: false,
        },
        &[candidate],
    );
    let Some(selected) = decision.selected else {
        let reason_code = if decision.refusal_reason.as_deref()
            == Some(compute_transfer::reason::SW_TRANSFER_NETWORK_FORBIDDEN.as_str())
        {
            compute_transfer::reason::SW_TRANSFER_NETWORK_FORBIDDEN
        } else {
            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED
        };
        let msg = decision
            .rejected
            .first()
            .map(|r| r.detail.clone())
            .unwrap_or_else(|| "no eligible transfer route".into());
        return Err(refused(reason_code, msg).into());
    };
    let rejected = decision
        .rejected
        .into_iter()
        .map(|r| RejectedRouteView {
            kind: route_kind_str(r.kind),
            reason: r.reason,
            detail: r.detail,
        })
        .collect();
    Ok((selected, rejected))
}

pub(crate) struct TransferPlan {
    instances: Arc<Instances>,
}

impl Verb for TransferPlan {
    const NAME: &'static str = "machine.transfer.plan.v1";
    type Input = TransferPlanArguments;
    type Output = TransferPlanOutput;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        describe_transfer_plan()
    }

    async fn run(
        &self,
        input: TransferPlanArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<TransferPlanOutput>, Failure> {
        let direction = parse_direction(&input.direction)?;
        let scope = parse_network_scope(input.network_scope.as_deref())?;
        let publish = parse_publish_mode(input.publish_mode.as_deref())?;
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let clean_remote = validate_transfer_path(&input.remote_path, &name.name)?;
        let ft = served.file_transfer.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                format!("instance {id} does not support file transfer"),
            )
        })?;
        let caps = ft.configured_capabilities().await?;
        let (selected, rejected_routes) = negotiate_for_caps(&caps, direction, publish, scope)?;
        let qualified = format!("{id}/{}", name.name);
        let chunk_bytes = caps
            .max_request_bytes
            .min(caps.max_response_bytes)
            .min(sw_compute::MAX_TRANSFER_CHUNK_BYTES);
        let out = TransferPlanOutput {
            machine: qualified,
            instance: id.to_string(),
            direction: direction_str(direction),
            remote_path: clean_remote,
            route_kind: route_kind_str(selected),
            chunk_bytes,
            max_parallel: caps.max_parallel,
            network_scope: scope_str(caps.network_scope),
            rejected_routes,
        };
        ran(
            out,
            json!({"instance": id.as_str(), "route": route_kind_str(selected)}),
            format!("planned transfer route on {id}"),
            None,
            id.as_str(),
        )
    }
}

pub(crate) struct TransferResume {
    instances: Arc<Instances>,
}

impl Verb for TransferResume {
    const NAME: &'static str = "machine.transfer.resume.v1";
    type Input = TransferResumeArguments;
    type Output = TransferOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        describe_transfer_resume()
    }

    async fn run(
        &self,
        input: TransferResumeArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<TransferOutput>, Failure> {
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let clean_remote = validate_transfer_path(&input.remote_path, &name.name)?;
        let expected_sha = normalize_sha256_hex(&input.expected_sha256, &name.name)?;
        let ft = served.file_transfer.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                format!("instance {id} does not support file transfer"),
            )
        })?;
        let op = OperationContext::of(&call, None);
        let live_gen = observe_running_generation(served, &id, &name.name, &op).await?;
        let qualified = format!("{id}/{}", name.name);
        if live_gen != input.expected_generation {
            return Err(refused(
                compute_transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                format!(
                    "machine {qualified} moved from generation {} to {live_gen}; start a fresh transfer",
                    input.expected_generation
                ),
            )
            .into());
        }
        let st = match ft
            .stat_file(
                &op,
                TransferStatRequest {
                    machine: name.name.clone(),
                    path: clean_remote.clone(),
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(state) => {
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!("{qualified} is {}", state.word()),
                )
                .into());
            }
            FileTransferReply::Ok(s) => s,
        };
        let committed = st.exists
            && st.kind == Some(TransferEntryKind::Regular)
            && st.size == input.expected_size_bytes
            && st.sha256.as_deref() == Some(expected_sha.as_str());
        let caps = ft.configured_capabilities().await?;
        let row = TransferRow {
            transfer_id: input.transfer_id,
            machine: qualified.clone(),
            instance: id.to_string(),
            direction: direction_str(TransferDirection::Upload),
            remote_path: clean_remote,
            size_bytes: if committed { st.size } else { 0 },
            sha256: if committed {
                expected_sha
            } else {
                String::new()
            },
            mode: st.mode.unwrap_or(0o644),
            state: state_str(if committed {
                TransferState::Committed
            } else {
                TransferState::Paused
            }),
            route_kind: route_kind_str(route_kind_for_caps(&caps)),
            resource_generation: live_gen,
        };
        ran(
            TransferOutput {
                transfer: row.clone(),
            },
            json!({"transfer_id": row.transfer_id, "state": row.state}),
            format!("checked transfer {} on {qualified}", row.transfer_id),
            Some(live_gen),
            id.as_str(),
        )
    }
}

pub(crate) async fn observe_running_generation(
    served: &crate::handlers::Served,
    id: &sw_compute::InstanceId,
    machine_name: &str,
    op: &OperationContext,
) -> Result<u64, Failure> {
    let Some(inventory) = served.inventory.as_ref() else {
        return Ok(0);
    };
    let page = served
        .observe(
            op,
            inventory,
            InventoryQuery {
                names: vec![machine_name.to_owned()],
                ..InventoryQuery::default()
            },
        )
        .await?;
    let Some(resource) = page.find(machine_name) else {
        return Err(refused(
            reason::SW_MACHINE_NOT_FOUND,
            format!("{id} lists no machine {machine_name}"),
        )
        .into());
    };
    if resource.state != MachineState::Running {
        return Err(refused(
            reason::SW_MACHINE_NOT_RUNNING,
            format!("{id}/{machine_name} is {}", resource.state.word()),
        )
        .into());
    }
    Ok(resource.generation.0)
}

pub fn transfers_view() -> Result<ViewDecl, RegisterError> {
    let mut decl = ViewDecl::new(
        FoldSpec {
            view: TRANSFERS_VIEW.into(),
            key: "/transfer_id".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(TRANSFER)?,
        "/transfer",
    )
    .context_partitioned();
    decl.updates.push(ViewUpdate {
        capability: CapabilityName::new(TRANSFER_RESUME)?,
        rows: "/transfer".into(),
        whole: false,
    });
    Ok(decl)
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.as_str();
    let resource =
        sw_kernel_types::ResourceAt::Machine(crate::handlers::derive_canonical_machine(instances));
    composer.capability(complete(
        declare(
            TransferPlan {
                instances: instances.clone(),
            },
            host,
        )
        .options(|o| {
            o.timeout = PLAN_TIMEOUT;
            o.bind_machine = Some(crate::resolve::machine_binding(instances));
            o.resource = Some(resource.clone());
        }),
    )?);
    composer.capability(complete(
        declare(
            TransferRun {
                instances: instances.clone(),
            },
            host,
        )
        .options(|o| {
            o.timeout = TRANSFER_TIMEOUT;
            o.bind_machine = Some(crate::resolve::machine_binding(instances));
            o.resource = Some(resource.clone());
            o.publishes = vec![TRANSFERS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(
            TransferResume {
                instances: instances.clone(),
            },
            host,
        )
        .options(|o| {
            o.timeout = PLAN_TIMEOUT;
            o.bind_machine = Some(crate::resolve::machine_binding(instances));
            o.resource = Some(resource);
            o.publishes = vec![TRANSFERS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.fold(transfers_view()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::ProptestConfig;
    use proptest::prelude::*;
    use sw_kernel_types::{EffectError, Reason};

    use super::*;

    fn scopes() -> [NetworkScope; 3] {
        [
            NetworkScope::LocalOnly,
            NetworkScope::ExistingControlOnly,
            NetworkScope::ApprovedNetwork,
        ]
    }

    fn arb_scope() -> impl Strategy<Value = NetworkScope> {
        prop::sample::select(scopes().to_vec())
    }

    fn arb_direction() -> impl Strategy<Value = TransferDirection> {
        prop::sample::select(vec![TransferDirection::Upload, TransferDirection::Download])
    }

    fn arb_publish() -> impl Strategy<Value = PublishMode> {
        prop::sample::select(vec![
            PublishMode::ReplaceFile,
            PublishMode::ReplaceTree,
            PublishMode::OverlayTree,
            PublishMode::StageOnly,
        ])
    }

    /// Capability sets spanning every combination the route decision reads.
    fn arb_caps() -> impl Strategy<Value = TransferCapabilities> {
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            arb_scope(),
            0u8..16,
        )
            .prop_map(
                |(read, write, atomic, staging, binary, durable, scope, limit)| {
                    let mut caps = TransferCapabilities::bounded_exec_baseline(2);
                    caps.read_range = read;
                    caps.write_range = write;
                    caps.atomic_file_replace = atomic;
                    caps.staging = staging;
                    caps.binary_stream = binary;
                    caps.durable_resume = durable;
                    caps.network_scope = scope;
                    match limit {
                        0 => caps.max_request_bytes = 0,
                        1 => caps.max_response_bytes = 0,
                        2 => caps.max_parallel = 0,
                        3 => caps.max_request_bytes = 1,
                        4 => caps.max_response_bytes = 1,
                        _ => {}
                    }
                    caps
                },
            )
    }

    /// The answer `machine.transfer.plan.v1` owes, written from its contract alone: no trees,
    /// a route inside the requested network scope, a direction the route moves bytes in, the
    /// publication guarantee the mode needs, and the tier the capability set can carry.
    fn oracle(
        caps: &TransferCapabilities,
        direction: TransferDirection,
        publish: PublishMode,
        requested: NetworkScope,
    ) -> Result<TransferRouteKind, Reason> {
        let unsupported = || compute_transfer::reason::SW_TRANSFER_UNSUPPORTED;
        if matches!(publish, PublishMode::ReplaceTree | PublishMode::OverlayTree)
            || caps.max_request_bytes.min(caps.max_response_bytes) == 0
            || caps.max_parallel == 0
        {
            return Err(unsupported());
        }
        let allowed = match requested {
            NetworkScope::LocalOnly => caps.network_scope == NetworkScope::LocalOnly,
            NetworkScope::ExistingControlOnly => {
                caps.network_scope != NetworkScope::ApprovedNetwork
            }
            NetworkScope::ApprovedNetwork => true,
        };
        if !allowed {
            return Err(compute_transfer::reason::SW_TRANSFER_NETWORK_FORBIDDEN);
        }
        let moves = match direction {
            TransferDirection::Upload => caps.write_range,
            TransferDirection::Download => caps.read_range,
        };
        if !moves {
            return Err(unsupported());
        }
        let publishes = match publish {
            // A download publishes on this host by atomic rename, so only an upload needs the
            // remote machine to promise an atomic file replace.
            PublishMode::ReplaceFile => match direction {
                TransferDirection::Upload => caps.atomic_file_replace,
                TransferDirection::Download => caps.read_range,
            },
            PublishMode::StageOnly => caps.staging,
            PublishMode::ReplaceTree | PublishMode::OverlayTree => false,
        };
        if !publishes {
            return Err(unsupported());
        }
        Ok(oracle_kind(caps))
    }

    /// The tier a capability set can carry, as the transport contract states it: a stream is
    /// a binary stream only where the caps advertise one, and a host-local one only within
    /// `LocalOnly`; everything else is the bounded exec fallback.
    fn oracle_kind(caps: &TransferCapabilities) -> TransferRouteKind {
        if !caps.binary_stream {
            TransferRouteKind::BoundedExec
        } else if caps.network_scope == NetworkScope::LocalOnly {
            TransferRouteKind::LocalBinary
        } else {
            TransferRouteKind::BrokerStream
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        /// The tier and the negotiation must agree with the contract oracle over every
        /// capability set and every request, so a stdio bundle is never labelled a binary
        /// stream and a non-atomic route is never accepted for `replace_file`.
        #[test]
        fn route_kind_and_negotiation_match_the_contract_oracle(
            caps in arb_caps(),
            direction in arb_direction(),
            publish in arb_publish(),
            requested in arb_scope(),
        ) {
            prop_assert_eq!(route_kind_for_caps(&caps), oracle_kind(&caps));
            let got: Result<TransferRouteKind, Reason> =
                negotiate_for_caps(&caps, direction, publish, requested)
                    .map(|(kind, _rejected)| kind)
                    .map_err(|failure| EffectError::from(failure).reason);
            prop_assert_eq!(
                got,
                oracle(&caps, direction, publish, requested),
                "caps = {:?}, direction = {:?}, publish = {:?}, requested = {:?}",
                caps,
                direction,
                publish,
                requested
            );
        }
    }

    #[test]
    fn stdio_uses_bounded_exec_and_refuses_non_atomic_replace() {
        let mut caps = TransferCapabilities::bounded_exec_baseline(1);
        caps.binary_stream = false;
        caps.network_scope = NetworkScope::ExistingControlOnly;
        assert_eq!(route_kind_for_caps(&caps), TransferRouteKind::BoundedExec);

        let (kind, rejected) = negotiate_for_caps(
            &caps,
            TransferDirection::Upload,
            PublishMode::ReplaceFile,
            NetworkScope::ExistingControlOnly,
        )
        .expect("an atomic stdio bundle negotiates a replace_file upload");
        assert_eq!(kind, TransferRouteKind::BoundedExec);
        assert!(rejected.is_empty());

        // The same upload on a bundle that cannot replace atomically must be refused, never
        // routed to a tier that would publish in place.
        caps.atomic_file_replace = false;
        let failure = negotiate_for_caps(
            &caps,
            TransferDirection::Upload,
            PublishMode::ReplaceFile,
            NetworkScope::ExistingControlOnly,
        )
        .expect_err("a non-atomic bundle must refuse a replace_file upload");
        let error: EffectError = failure.into();
        assert_eq!(
            error.reason,
            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED
        );
    }
}
