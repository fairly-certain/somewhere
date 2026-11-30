//! Readiness checklists per instance (capabilities.md, "Readiness checklists"; rust-r2.md,
//! commit 9): every instance with a checklist answers one subject, `machine:<instance>`,
//! read by `readiness.check.machine.v1`, a repeatable read of the instance's steps in the
//! order the instance lists them. The `readiness` View is the keyed-latest fold of those
//! reads, keyed by subject and step, so a client shows the steps rather than inventing its
//! own. Each checklist is a recurring read the daemon follows as itself (commit 11): every
//! 300 s with up to 30 s of jitter, every 60 s while a step does not hold, on the
//! checklist's own source budget, and at once when a create or a provision settles, since
//! either may have fixed a step.
//!
//! An instance's checklist is its kind's steps, then the steps of the lifecycle program the
//! composition root gave it ([`Checklist`]).

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::{FamilyRegistrar as Composer, ReadinessStep, StartRead};
use sw_compute::{ProviderError, ReadinessReading, Ready};
use sw_kernel_types::{
    EffectCall, EffectFuture, FoldSpec, Rate, Recurrence, SourceBudget, SourceRefused, ViewDecl,
    WhileFailing,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::handlers::{Instances, refused};
use crate::verb::{Failure, Out, described, ran};
use crate::{RegisterError, name, reason};

/// The check capability and the View.
pub const CHECK: &str = <Check as sw_verb::Verb>::NAME;
pub const VIEW: &str = "readiness";

/// The subject of an instance's checklist.
pub fn subject(instance: &str) -> String {
    format!("machine:{instance}")
}

/// How long one checklist read may run.
const TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

/// A checklist's schedule, the Go daemon's hypotheses: a read every 300 s with up to 30 s
/// of jitter, every 60 s while a step does not hold, on a budget of 4 reads refilled at 120
/// an hour, twice the fastest rate.
pub fn schedule(
    source: impl Fn(&serde_json::Value) -> Result<String, SourceRefused> + Send + Sync + 'static,
) -> Recurrence {
    Recurrence {
        interval: SignedDuration::from_secs(300),
        jitter: SignedDuration::from_secs(30),
        while_failing: Some(WhileFailing {
            interval: SignedDuration::from_secs(60),
            holds: Some(Arc::new(every_step_holds)),
        }),
        source: Arc::new(source),
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: 120.0,
            },
        },
    }
}

/// An instance's checklist made of several, in order: its kind's, then its lifecycle
/// program's. A step is read by the part that lists it.
pub(crate) struct Checklist(Vec<Arc<dyn Ready>>);

impl Checklist {
    /// The checklist of the parts there are, none when there are none.
    pub(crate) fn of(
        parts: impl IntoIterator<Item = Option<Arc<dyn Ready>>>,
    ) -> Option<Arc<dyn Ready>> {
        let mut parts: Vec<Arc<dyn Ready>> = parts.into_iter().flatten().collect();
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Arc::new(Checklist(parts))),
        }
    }
}

impl Ready for Checklist {
    fn steps(&self) -> Vec<String> {
        self.0.iter().flat_map(|part| part.steps()).collect()
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        // A step no part lists is the first part's to refuse, as a checklist of one would.
        let part = self
            .0
            .iter()
            .find(|part| part.steps().iter().any(|s| s == step))
            .unwrap_or(&self.0[0]);
        part.check(step)
    }
}

/// Whether every step a checklist's read returned holds.
pub fn every_step_holds(output: &Map<String, serde_json::Value>) -> bool {
    output
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|steps| {
            steps
                .iter()
                .all(|s| s.get("holds") == Some(&serde_json::Value::Bool(true)))
        })
}

/// The input: a provider instance ID, as `sw_compute::InstanceId` reads one. A machine
/// name such as `apple/int-9440` is refused at admission by its pattern, and a well-formed
/// ID this daemon has no checklist for by the schedule's source, so neither is admitted as
/// a recurring read that would fail every read alike.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckArguments {
    #[schemars(regex(pattern = r"^[a-z0-9._-]{1,64}$"))]
    instance: String,
}

/// The check's output: the subject and its steps.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Checked {
    #[schemars(schema_with = "sw_verb::schema::string")]
    subject: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    steps: Value,
}

/// `readiness.check.machine.v1`.
struct Check {
    instances: Arc<Instances>,
}

impl Verb for Check {
    const NAME: &'static str = "readiness.check.machine.v1";
    type Input = CheckArguments;
    type Output = Out<Checked>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        read: CheckArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Out<Checked>>, Failure> {
        let (id, served) = self.instances.named(Some(&read.instance))?;
        let ready = served.ready.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!("the {id} instance has no readiness checklist"),
            )
        })?;
        let subject = subject(id.as_str());
        let mut steps = Vec::new();
        let mut holding = 0;
        for (order, step) in ready.steps().into_iter().enumerate() {
            // A step whose check fails to run does not hold, and says why.
            let reading = match ready.check(&step).await {
                Ok(reading) => reading,
                Err(error) => ReadinessReading {
                    holds: false,
                    detail: format!("the check could not run: {error}"),
                    fix: None,
                },
            };
            holding += usize::from(reading.holds);
            steps.push(json!({
                "key": format!("{subject}#{step}"),
                "subject": subject,
                "step": step,
                "order": order,
                "holds": reading.holds,
                "detail": reading.detail,
                "fix": reading.fix,
            }));
        }
        let total = steps.len();
        let mut output = Map::new();
        output.insert("subject".into(), json!(subject));
        output.insert("steps".into(), json!(steps));
        ran(
            Out::new(output),
            json!({"holding": holding, "steps": total}),
            format!("{holding} of {total} readiness steps of {id} hold."),
            None,
            id.to_string(),
        )
    }
}

/// Registers the check, the View and a read of every checklist at each start, when any
/// instance has a checklist.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let checked: Vec<String> = instances
        .by_id
        .iter()
        .filter(|(_, s)| s.ready.is_some())
        .map(|(id, _)| id.to_string())
        .collect();
    if checked.is_empty() {
        return Ok(());
    }
    let known = checked.clone();
    let schedule = schedule(move |arguments| {
        let instance = arguments
            .get("instance")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SourceRefused::arguments("a checklist read names its instance"))?;
        if !known.iter().any(|k| k == instance) {
            return Err(SourceRefused::new(
                reason::SW_MACHINE_INSTANCE_UNKNOWN,
                format!(
                    "this daemon has no readiness checklist for an instance {instance}; the instances with one are {}",
                    known.join(", ")
                ),
            ));
        }
        Ok(format!("readiness:{}", subject(instance)))
    });
    let triggered_by = vec![
        name(crate::lifecycle::CREATE)?,
        name(crate::lifecycle::PROVISION)?,
    ];
    let check = Check {
        instances: instances.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(check, instances.host.as_str()).options(|o| {
            o.recurring(schedule);
            o.publishes = vec![VIEW.into(), "operation".into()];
            o.timeout = TIMEOUT;
            o.triggered_by = triggered_by;
        }),
    )?);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        name(CHECK)?,
        "/steps",
    ));
    for instance in checked {
        composer.readiness(ReadinessStep {
            name: subject(&instance),
            capability: name(CHECK)?,
        });
        composer.follow(StartRead {
            name: format!("readiness-{instance}"),
            capability: name(CHECK)?,
            arguments: json!({"instance": instance}),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    /// A checklist part whose steps each hold, saying which part read them.
    struct Part(&'static str, &'static [&'static str]);

    impl Ready for Part {
        fn steps(&self) -> Vec<String> {
            self.1.iter().map(|s| (*s).to_owned()).collect()
        }

        fn check<'a>(
            &'a self,
            step: &'a str,
        ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
            Box::pin(async move {
                Ok(ReadinessReading {
                    holds: true,
                    detail: format!("{} read {step}", self.0),
                    fix: None,
                })
            })
        }
    }

    fn read(ready: &Arc<dyn Ready>, step: &str) -> String {
        let mut future = ready.check(step);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(reading)) => reading.detail,
            other => panic!("{step}: {other:?}"),
        }
    }

    /// An instance's checklist lists its kind's steps, then its program's, as the Firecracker
    /// kind listed `firecracker-runtime` then `firecracker-lifecycle` when it ran the program
    /// itself, and each step is read by the part that lists it.
    #[test]
    fn a_checklist_lists_the_kinds_steps_then_the_programs() {
        let kind: Arc<dyn Ready> = Arc::new(Part("kind", &["firecracker-runtime"]));
        let program: Arc<dyn Ready> = Arc::new(Part("program", &["firecracker-lifecycle"]));
        let both = Checklist::of([Some(kind.clone()), Some(program.clone())]).expect("a checklist");
        assert_eq!(
            both.steps(),
            ["firecracker-runtime", "firecracker-lifecycle"]
        );
        assert_eq!(
            read(&both, "firecracker-runtime"),
            "kind read firecracker-runtime"
        );
        assert_eq!(
            read(&both, "firecracker-lifecycle"),
            "program read firecracker-lifecycle"
        );
        assert_eq!(read(&both, "elsewhere"), "kind read elsewhere");
        let alone = Checklist::of([Some(kind), None]).expect("a checklist");
        assert_eq!(alone.steps(), ["firecracker-runtime"]);
        assert!(Checklist::of([None, None]).is_none());
    }
}
