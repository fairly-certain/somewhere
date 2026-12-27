//! The harness's lifecycle program over a fake (K1 phase 5; moved from the fake kind): the
//! Apple flow's plan as stages, every stage run counted in the fake's truth ledger as
//! `stage.<name>`, a stage held or made to fail through the control socket, the effects a
//! lookup finds by content, and deletion over the fake's machines. The machines family runs
//! it as the program the composition root gives a fake instance, as it runs the host's
//! `sw host runtime lifecycle` for a Firecracker one.
//!
//! A held stage's run waits until the hold is released, and registers its waker, so a
//! runtime that polls only when woken runs it once it is released; a run dropped while
//! held, as a cancel drops it, did nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use serde_json::{Map, Value, json};
use sw_compute::{
    Action, CaptureId, LookupContext, OperationContext, ProviderError, ProviderRefusal, reason,
};
use sw_family_machines::stages::{
    Deleted, LifecycleKind, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{META_LEASE_UNTIL, META_REAP_ACTION};
use sw_kernel::EffectFuture;
use sw_provider_fake::{Fake, World};

/// The Apple flow's provisioning stages, which the fake's program runs.
const PROVISION: [Stage; 5] = [
    Stage::Credentials,
    Stage::Companion,
    Stage::Repositories,
    Stage::Build,
    Stage::Stack,
];

/// What the program keeps beside the fake's world: what each stage's run left in place, and
/// the stages the control socket holds or fails.
#[derive(Debug, Default)]
struct Stages {
    /// What each stage's run left in place, by machine.
    placed: BTreeSet<(String, Stage)>,
    /// Stages whose runs wait until the hold is released.
    held: BTreeSet<Stage>,
    /// Stages whose runs fail with this message.
    failing: BTreeMap<Stage, String>,
    /// The runs waiting on a held stage.
    wakers: Vec<Waker>,
}

/// The fake's lifecycle program. Clones share it.
#[derive(Debug, Clone)]
pub(crate) struct Lifecycle {
    fake: Fake,
    stages: Arc<Mutex<Stages>>,
}

fn failed(message: &str) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: message.to_owned(),
    }
}

impl Lifecycle {
    pub(crate) fn new(fake: Fake) -> Self {
        Self {
            fake,
            stages: Arc::default(),
        }
    }

    fn stages(&self) -> MutexGuard<'_, Stages> {
        // A panic inside a run poisons nothing the program relies on.
        self.stages.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every run of `stage` waits until the hold is released: a slow stage a steer or a
    /// cancel reaches while it runs.
    pub(crate) fn hold(&self, stage: Stage) {
        self.stages().held.insert(stage);
    }

    /// Every run of `stage` fails with `error` until the hold is released.
    pub(crate) fn fail(&self, stage: Stage, error: String) {
        self.stages().failing.insert(stage, error);
    }

    /// Lets every held run go, and fails no stage any more.
    pub(crate) fn release(&self) {
        let mut stages = self.stages();
        stages.held.clear();
        stages.failing.clear();
        for waker in stages.wakers.drain(..) {
            waker.wake();
        }
    }
}

/// The result members a stage's run reports, as the Go fake lifecycle reports them.
fn report(world: &mut World<'_>, request: &LifecycleRequest, stage: Stage) -> Map<String, Value> {
    let branch = request.branch.clone().unwrap_or_default();
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("branch".into(), json!(branch));
    result.insert("action".into(), json!(request.operation.done()));
    result.insert("database".into(), json!("inherited"));
    match stage {
        Stage::Machine => {
            let mut metadata = request.metadata.clone();
            if let Some(lease) = request.lease_until {
                metadata
                    .entry(META_LEASE_UNTIL.to_owned())
                    .or_insert_with(|| lease.to_string());
            }
            if let Some(reap_action) = request.reap_action {
                metadata
                    .entry(META_REAP_ACTION.to_owned())
                    .or_insert_with(|| reap_action.as_str().to_owned());
            }
            world.make_running_with_metadata(&request.machine, metadata);
            result.insert("action".into(), json!("copied-stored-disk"));
        }
        Stage::Credentials => {
            result.insert(
                "credentials_pushed".into(),
                json!([".config/somewhere/secrets.env"]),
            );
        }
        Stage::Companion => {
            result.insert("companion".into(), json!("synced v0.32.0"));
        }
        Stage::Repositories => {
            let checkouts = world.repositories().unwrap_or_else(|| {
                vec![json!({"path": "frontends/frontend", "requested": branch, "selected": branch,
                            "commit": "abc123", "source": if request.offline { "seed" } else { "remote" }})]
            });
            let name = request
                .machine
                .rsplit('/')
                .next()
                .unwrap_or(&request.machine);
            world.check_out(name, checkouts.clone());
            result.insert("repositories".into(), Value::Array(checkouts));
            if request.offline {
                result.insert("offline".into(), json!(true));
            }
        }
        Stage::Stack | Stage::Services => {
            result.insert("provisioned".into(), json!(true));
            result.insert("provenance".into(), json!("recorded"));
        }
        Stage::Database | Stage::Build | Stage::Base => {}
    }
    result
}

/// One stage's run, which waits while its stage is held.
struct StageRun {
    lifecycle: Lifecycle,
    op: OperationContext,
    request: LifecycleRequest,
    stage: Stage,
}

impl Future for StageRun {
    type Output = Result<StageReport, ProviderError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut stages = this.lifecycle.stages();
        let mut world = this.lifecycle.fake.world();
        world.sync();
        let action = Action::named(format!("stage.{}", this.stage));
        if let Err(error) = world.credentials(action) {
            return Poll::Ready(Err(error));
        }
        if stages.held.contains(&this.stage) {
            stages.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        // A create whose `from` names a capture makes its machine through the provider's
        // restore, which refuses a capture it neither took nor loaded before any effect.
        if this.stage == Stage::Machine
            && let Some(from) = &this.request.from
            && let Err(refused) = world.restorable(&CaptureId(from.clone()))
        {
            return Poll::Ready(Err(refused));
        }
        world.record(
            &this.op,
            format!("stage.{}", this.stage),
            &this.request.machine,
        );
        if let Some(message) = stages.failing.get(&this.stage).cloned() {
            return Poll::Ready(Err(failed(&message)));
        }
        stages
            .placed
            .insert((this.request.machine.clone(), this.stage));
        let result = report(&mut world, &this.request, this.stage);
        Poll::Ready(Ok(StageReport {
            stage: this.stage,
            ran: true,
            result,
        }))
    }
}

impl Provisioner for Lifecycle {
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        match request.operation {
            LifecycleKind::Create => Ok(std::iter::once(Stage::Machine).chain(PROVISION).collect()),
            LifecycleKind::Provision => {
                if !self.fake.world().holds(&request.machine) {
                    return Err(ProviderError::from(ProviderRefusal::new(
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        format!("no machine {}", request.machine),
                    )));
                }
                Ok(PROVISION.to_vec())
            }
            LifecycleKind::Refresh => Ok(vec![Stage::Repositories]),
        }
    }

    fn run_stage<'a>(
        &'a self,
        op: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        Box::pin(StageRun {
            lifecycle: self.clone(),
            op: op.clone(),
            request: request.clone(),
            stage,
        })
    }

    fn lookup_stage<'a>(
        &'a self,
        _at: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        Box::pin(async move {
            let stages = self.stages();
            let mut world = self.fake.world();
            if !stages.placed.contains(&(request.machine.clone(), stage)) {
                return Ok(StageLookup::Absent {
                    read: format!("no {stage} stage in place on {}", request.machine),
                });
            }
            let mut result = report(&mut world, request, stage);
            if stage == Stage::Repositories {
                // Read back from the checkout, which does not say why it holds its branch.
                result.insert("observed".into(), json!(true));
            }
            Ok(StageLookup::InPlace {
                report: StageReport {
                    stage,
                    ran: true,
                    result,
                },
            })
        })
    }

    fn delete<'a>(
        &'a self,
        op: &'a OperationContext,
        machine: &'a str,
        _force: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        Box::pin(async move {
            let mut stages = self.stages();
            let mut world = self.fake.world();
            world.sync();
            if !world.remove(machine) {
                return Err(ProviderError::from(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("no machine {machine}"),
                )));
            }
            stages.placed.retain(|(m, _)| m != machine);
            world.record(op, "delete".into(), machine);
            Ok(Deleted {
                machine: machine.to_owned(),
                deleted: true,
                credentials_removed: false,
                observed: false,
            })
        })
    }

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        Box::pin(async move { Ok(!self.fake.world().holds(machine)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::{Deps, InstanceConfig, InstanceId, ProviderKind, ReapAction, SystemClock};

    #[test]
    fn stage_machine_forwards_metadata_lease_until_and_reap_action_to_fake_world() {
        let holder: Arc<Mutex<Option<Fake>>> = Arc::default();
        let captured = holder.clone();
        let factory = sw_provider_fake::factory_with(Arc::new(move |_id, fake| {
            *captured.lock().unwrap() = Some(fake.clone());
        }))
        .expect("fake factory");
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: None,
            http: None,
            secrets: None,
        };
        let cfg = InstanceConfig {
            id: InstanceId::new("fake").expect("id"),
            kind: ProviderKind::new("fake").expect("kind"),
            configuration: json!({"resources": [{"name": "seed"}]}),
        };
        let _instance = (factory.build)(&factory, &cfg, &deps).expect("build fake");
        let fake = holder.lock().unwrap().clone().expect("fake");

        let lease: jiff::Timestamp = "2026-11-07T10:00:00Z".parse().expect("ts");
        let mut metadata = BTreeMap::new();
        metadata.insert("sw.managed".into(), "true".into());
        metadata.insert(
            "sw.owner_daemon".into(),
            "dmn_01M6TKTQ70000000000000000DEAD".into(),
        );
        let request = LifecycleRequest {
            machine: "created-1".into(),
            operation: LifecycleKind::Create,
            branch: None,
            from: None,
            seed: None,
            resource_profile: None,
            memory_mib: None,
            offline: false,
            no_credentials: false,
            no_agent_credentials: false,
            refresh_db: false,
            resume: false,
            repair: false,
            metadata,
            lease_until: Some(lease),
            ttl_seconds: None,
            ttl_mode: None,
            reap_action: Some(ReapAction::Delete),
        };

        let mut world = fake.world();
        let _ = report(&mut world, &request, Stage::Machine);
        drop(world);

        let resources = fake.resources();
        let created = resources
            .iter()
            .find(|r| r.name == "created-1")
            .expect("created-1 in fake world");
        assert_eq!(
            created.metadata.get("sw.managed").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            created.metadata.get("sw.owner_daemon").map(String::as_str),
            Some("dmn_01M6TKTQ70000000000000000DEAD")
        );
        assert_eq!(
            created.metadata.get(META_LEASE_UNTIL).map(String::as_str),
            Some("2026-11-07T10:00:00Z")
        );
        assert_eq!(
            created.metadata.get(META_REAP_ACTION).map(String::as_str),
            Some("delete")
        );
    }
}
