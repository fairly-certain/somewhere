//! `machine.resize.v1`: change a machine's memory cap (Apple container machines), stopping
//! and restarting it when currently running.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    InstanceId, InventoryQuery, LifecycleAction, MachineState, OperationContext, TransitionRequest,
};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{EffectCall, EffectError, EffectFuture};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::verb::{Failure, ran};

/// The capability name.
pub const RESIZE: &str = <Resize as sw_verb::Verb>::NAME;

const TIMEOUT: SignedDuration = SignedDuration::from_mins(10);
const MIN_MEMORY_MIB: u32 = 512;
const MAX_MEMORY_MIB: u32 = 1_048_576;

/// Composition-root hook applying a memory cap to a stopped machine.
pub trait MemoryResizer: Send + Sync + std::fmt::Debug {
    /// Reports whether this instance/kind supports resizing a machine's memory cap.
    fn supports(&self, instance: &InstanceId, kind: &str) -> bool;

    /// Applies `memory_mib` to the stopped machine `name` on `instance`.
    fn set_memory_mib<'a>(
        &'a self,
        instance: &'a InstanceId,
        name: &'a str,
        memory_mib: u32,
    ) -> EffectFuture<'a, Result<(), EffectError>>;
}

/// Input arguments for `machine.resize.v1`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ResizeArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    #[schemars(with = "String")]
    pub machine: crate::row::MachineRef,
    /// New memory cap in MiB (512 to 1048576).
    pub memory_mib: u32,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<crate::row::WireInstanceId>,
}

/// Settled output of `machine.resize.v1`, matching Go's `machine.ResizeResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ResizeResult {
    pub machine: String,
    pub qualified: String,
    pub memory_mib: u32,
    pub restarted: bool,
}

pub(crate) struct Resize {
    instances: Arc<Instances>,
    resizer: Option<Arc<dyn MemoryResizer>>,
}

impl Verb for Resize {
    const NAME: &'static str = "machine.resize.v1";
    type Input = ResizeArguments;
    type Output = ResizeResult;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Change a machine's memory cap, stopping and restarting it when running.",
            "Never directly: invoked by sw machine resize to adjust an Apple container machine's memory limit.",
        )
        .example(json!({"machine": "apple/int-9315", "memory_mib": 8192}))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("memory_mib", "New memory cap in MiB (512 to 1048576)."),
            ("instance", "The provider instance ID; the host's own when absent."),
        ])
        .cli(CliHint {
            path: Some(vec!["machine".into(), "resize".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: ResizeArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ResizeResult>, Failure> {
        if input.memory_mib < MIN_MEMORY_MIB || input.memory_mib > MAX_MEMORY_MIB {
            return Err(refused(
                reason::SW_MACHINE_MEMORY_INVALID,
                format!("--memory-mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}"),
            )
            .into());
        }
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let Some(resizer) = self
            .resizer
            .as_ref()
            .filter(|r| r.supports(&id, served.kind.as_str()))
        else {
            return Err(refused(
                reason::SW_MACHINE_RESIZE_UNSUPPORTED,
                format!(
                    "resizing memory is not supported on {} instance {id}",
                    served.kind
                ),
            )
            .into());
        };
        let inventory = served.inventory.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {id} instance keeps no inventory"),
            )
        })?;
        let op = OperationContext::of(&call, None);
        let page = served
            .observe(
                &op,
                &inventory,
                InventoryQuery {
                    names: vec![name.name.clone()],
                    ..InventoryQuery::default()
                },
            )
            .await?;
        let Some(resource) = page.find(&name.name) else {
            return Err(refused(
                reason::SW_MACHINE_NOT_FOUND,
                format!("{id} lists no machine {}", name.name),
            )
            .into());
        };
        let was_running = resource.state == MachineState::Running;
        if was_running {
            let lifecycle = served.lifecycle.clone().ok_or_else(|| {
                refused(
                    reason::SW_MACHINE_RESIZE_UNSUPPORTED,
                    format!("the {id} instance does not support stopping machines"),
                )
            })?;
            lifecycle
                .transition(
                    &op,
                    TransitionRequest {
                        resource: name.name.clone(),
                        action: LifecycleAction::Stop,
                        generation: None,
                        force: false,
                    },
                )
                .await?;
        }
        resizer
            .set_memory_mib(&id, &name.name, input.memory_mib)
            .await?;
        let mut restarted = false;
        if was_running {
            let lifecycle = served.lifecycle.clone().ok_or_else(|| {
                refused(
                    reason::SW_MACHINE_RESIZE_UNSUPPORTED,
                    format!("the {id} instance does not support starting machines"),
                )
            })?;
            lifecycle
                .transition(
                    &op,
                    TransitionRequest {
                        resource: name.name.clone(),
                        action: LifecycleAction::Start,
                        generation: None,
                        force: false,
                    },
                )
                .await?;
            restarted = true;
        }
        let qualified = format!("{}/{}", served.kind, name.name);
        let result = ResizeResult {
            machine: name.name.clone(),
            qualified: qualified.clone(),
            memory_mib: input.memory_mib,
            restarted,
        };
        let summary = if restarted {
            format!(
                "Capped {qualified} at {} MiB and restarted it.",
                input.memory_mib
            )
        } else {
            format!("Capped {qualified} at {} MiB.", input.memory_mib)
        };
        let native = json!({
            "machine": qualified,
            "memory_mib": input.memory_mib,
            "restarted": restarted,
        });
        ran(result, native, summary, None, id.as_str())
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    resizer: Option<Arc<dyn MemoryResizer>>,
) -> Result<(), RegisterError> {
    let verb = Resize {
        instances: instances.clone(),
        resizer,
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.leases = vec![crate::handlers::machine_lease(instances, TIMEOUT)];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.publishes = vec!["operation".into()];
            o.timeout = TIMEOUT;
        },
    ))?);
    Ok(())
}
