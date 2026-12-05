//! First-time setup of the work VPN and its readiness checklist.
//!
//! The steps a placement needs are the closed [`Step`], in the order a person works through
//! them: its own preparation, then what makes it the gateway this computer and the tailnet
//! use. Each step says who checks it ([`Checker`]): the family itself, through the gateway's
//! adapter and the configuration, or the CLI, whose checks read this computer's files, its
//! LaunchAgents, the root helper and the tailnet's split DNS. And it says what fixes it
//! ([`Fix`]): the CLI as the person, root through the person in a terminal, or only the
//! person, with the command to run.
//!
//! - **`readiness.check.vpn.v1`** reads the subject `vpn` whole: every step of the
//!   configured placement and then the switch, which holds only when on, into the
//!   `readiness` View. It records the first setup step that does not hold, which the
//!   gateway's state reads as `NeedsSetup`. It reads again at once when setup, the switch
//!   or a connect settles, not after each of setup's steps.
//! - **`vpn.setup.v1`** is a composite of one child per step, `vpn.setup.<step>.v1`, keyed by
//!   the step, dispatched in order once the one before succeeded ([`Progression`]). A child
//!   checks its step and settles at once when it holds. Otherwise its move is [`StepMove`]:
//!   the CLI's fix and a check that must then hold; for a step that needs root, an
//!   interaction request of kind `local_admin_password` at the terminal, where `sw vpn
//!   setup --privileged` runs the step's sudo path and answers the attempt, the password
//!   staying with sudo; or, for a step only the person can fix, a stop with the command.
//!   A root step's progress is [`RootAt`]: unasked, waiting on its attempt, or answered.

use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{
    AttemptNo, CapabilityDecl, CapabilityName, Checked, ChildSpec, Composite, Dispatched,
    EffectCall, IntentKey, InteractionKind, InteractionReply, InteractionRequest, Place, Planned,
    SecretPath, TerminalKind, WaitPolicy,
};
use sw_verb::{
    Answer, Asks, Described, IdempotentWrite, Interactive, NoArguments, Plain, Ran, Variant, Verb,
    complete, declare,
};

use crate::failure::VpnFailure;
use crate::gateway::Gateway;
use crate::host::StepError;
use crate::observe;
use crate::output::Machine;
use crate::placement::Placement;
use crate::{ADAPTER, Family, RegisterError, workflow};

pub use crate::checklist::every_step_holds;

/// One step of first-time setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    Profile,
    Rename,
    RootHelper,
    GatewayAgent,
    CloudMachine,
    Gateway,
    Placement,
    SplitDns,
    ResolverGuards,
}

/// Who checks a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checker {
    /// The family, through the gateway's adapter or the configuration.
    Family,
    /// The family's native host step checks.
    Host,
}

/// What makes a step hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fix {
    /// The family's native host fix, as the person.
    Host,
    /// Root, through the person in a terminal.
    Root,
    /// Only the person: the command to run, and what it does.
    Person {
        command: &'static str,
        hint: &'static str,
    },
}

impl Step {
    pub const ALL: [Step; 9] = [
        Step::Profile,
        Step::Rename,
        Step::RootHelper,
        Step::GatewayAgent,
        Step::CloudMachine,
        Step::Gateway,
        Step::Placement,
        Step::SplitDns,
        Step::ResolverGuards,
    ];

    /// The step's name, as the checklist and the CLI name it.
    pub fn name(self) -> &'static str {
        match self {
            Step::Profile => "profile",
            Step::Rename => "rename",
            Step::RootHelper => "root helper",
            Step::GatewayAgent => "gateway agent",
            Step::CloudMachine => "cloud machine",
            Step::Gateway => "gateway",
            Step::Placement => "placement",
            Step::SplitDns => "split DNS",
            Step::ResolverGuards => "resolver guards",
        }
    }

    /// The name in a capability ID, an interaction subject and the CLI's arguments.
    pub fn slug(self) -> &'static str {
        match self {
            Step::Profile => "profile",
            Step::Rename => "rename",
            Step::RootHelper => "root-helper",
            Step::GatewayAgent => "gateway-agent",
            Step::CloudMachine => "cloud-machine",
            Step::Gateway => "gateway",
            Step::Placement => "placement",
            Step::SplitDns => "split-dns",
            Step::ResolverGuards => "resolver-guards",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Step> {
        Step::ALL.into_iter().find(|s| s.slug() == slug)
    }

    /// The child capability that makes the step hold.
    pub fn capability(self) -> String {
        format!("vpn.setup.{}.v1", self.slug())
    }

    /// The subject of the step's administrator password request, as `sw vpn setup
    /// --privileged` finds the step whose sudo path it runs.
    pub fn subject(self) -> String {
        format!("vpn-setup:{}", self.slug())
    }

    /// The steps `placement` needs, in order. A computer with resolver guards adds them
    /// last. A placement Forge cannot run yet has none.
    pub fn plan(placement: Placement, guards: bool) -> Vec<Step> {
        let mut steps = match placement {
            Placement::Native => vec![
                Step::Profile,
                Step::Rename,
                Step::RootHelper,
                Step::GatewayAgent,
                Step::Gateway,
            ],
            Placement::Remote => vec![Step::CloudMachine, Step::Gateway],
            Placement::Userspace => vec![Step::Gateway],
            Placement::Local => return Vec::new(),
        };
        steps.extend([Step::Placement, Step::SplitDns]);
        if guards {
            steps.push(Step::ResolverGuards);
        }
        steps
    }

    pub fn checker(self) -> Checker {
        match self {
            Step::Gateway | Step::Placement => Checker::Family,
            _ => Checker::Host,
        }
    }

    /// What fixes the step under `placement`. Starting a cloud machine costs money, so
    /// setup never does.
    pub fn fix(self, placement: Placement) -> Fix {
        match (self, placement) {
            (Step::Rename | Step::RootHelper | Step::ResolverGuards, _) => Fix::Root,
            (Step::CloudMachine, _) => Fix::Person {
                command: "sw vpn up",
                hint: "sw vpn up starts it from its retained disk",
            },
            (Step::Gateway, Placement::Remote | Placement::Local) => Fix::Person {
                command: "sw vpn status",
                hint: "sw vpn status shows the machine and its health",
            },
            (
                Step::Profile
                | Step::GatewayAgent
                | Step::Gateway
                | Step::Placement
                | Step::SplitDns,
                _,
            ) => Fix::Host,
        }
    }
}

/// One check of a step: whether it holds, a phrase, and the fix this reading names in
/// place of the step's own.
#[derive(Debug, Clone, PartialEq)]
pub struct StepReading {
    pub holds: bool,
    pub detail: String,
    pub fix: Option<Value>,
}

impl StepReading {
    pub(crate) fn holds(detail: impl Into<String>) -> Self {
        Self {
            holds: true,
            detail: detail.into(),
            fix: None,
        }
    }

    pub(crate) fn lacks(detail: impl Into<String>) -> Self {
        Self {
            holds: false,
            detail: detail.into(),
            fix: None,
        }
    }
}

/// The gateway step: the gateway answers, and a native one has joined the tailnet, which
/// its rules show by carrying its DNS address.
async fn gateway_step(family: &Family, gateway: &Gateway) -> StepReading {
    let status = match observe::status(family, gateway).await {
        Ok(status) => status,
        Err(error) => {
            return match family.reach.placement {
                Placement::Native | Placement::Userspace => StepReading::lacks("not running"),
                Placement::Remote | Placement::Local => StepReading::lacks(error.to_string()),
            };
        }
    };
    match family.reach.placement {
        Placement::Native => match gateway.rules(None).await {
            Ok(rules) if !rules.dns_address.is_empty() => StepReading::holds(format!(
                "running on this computer at {}; VPN {}",
                rules.dns_address, status.state
            )),
            _ => StepReading::lacks(
                "running, but not on the tailnet yet; accept any macOS permission prompt for forge",
            ),
        },
        Placement::Remote | Placement::Local | Placement::Userspace => {
            StepReading::holds(format!("answers; VPN {}", status.state))
        }
    }
}

/// One check of `step`, which changes nothing.
pub(crate) async fn check(family: &Family, step: Step) -> StepReading {
    let reach = &family.reach;
    match (step.checker(), step) {
        (Checker::Family, Step::Placement) => match reach.host.placement() {
            Err(why) => StepReading::lacks(why),
            Ok(current) if current != reach.placement => StepReading::lacks(format!(
                "vpn.placement is {current}; forged checks {} until it restarts",
                reach.placement
            )),
            Ok(current) => StepReading::holds(current.as_str()),
        },
        (Checker::Family, _) => match &reach.gateway {
            Some(gateway) => gateway_step(family, gateway).await,
            None => StepReading::lacks(format!(
                "the {} placement has no gateway Forge can run yet",
                reach.placement
            )),
        },
        (Checker::Host, _) => match &reach.steps {
            None => StepReading::lacks(format!(
                "not checked: {}",
                StepError::Absent(format!("{} check", step.name()))
            )),
            Some(steps) => match steps.check(step, reach.gateway.as_ref()).await {
                Ok(reading) => reading,
                Err(error) => StepReading::lacks(format!("the check could not run: {error}")),
            },
        },
    }
}

/// Where setup stands against its plan, decided from the children it dispatched, which
/// the parent's plan makes each time the kernel wakes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progression {
    /// The step at `index` is the next to dispatch, or is in flight.
    At { index: usize },
    /// The step at `index` ended other than succeeded: nothing after it is dispatched.
    Stopped { index: usize },
    /// Every step succeeded.
    Done,
}

impl Progression {
    pub fn of(plan: &[Step], dispatched: &[Dispatched]) -> Progression {
        for (index, step) in plan.iter().enumerate() {
            let ended = dispatched
                .iter()
                .find(|d| d.key.as_str() == step.slug())
                .and_then(|d| d.settled);
            match ended {
                Some(TerminalKind::Succeeded) => {}
                Some(_) => return Progression::Stopped { index },
                None => return Progression::At { index },
            }
        }
        Progression::Done
    }

    /// How many steps of the plan the parent has dispatched or may dispatch now.
    pub fn reached(self, plan: &[Step]) -> usize {
        match self {
            Progression::At { index } | Progression::Stopped { index } => index + 1,
            Progression::Done => plan.len(),
        }
    }
}

/// Where a step that needs root stands at one run of its child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAt {
    Unasked,
    Waiting(AttemptNo),
    Answered(AttemptNo),
}

impl RootAt {
    pub fn of(latest: Option<&InteractionReply>) -> Self {
        match latest {
            None => RootAt::Unasked,
            Some(reply) if reply.answered => RootAt::Answered(reply.attempt),
            Some(reply) => RootAt::Waiting(reply.attempt),
        }
    }
}

/// What one run of a step's child does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepMove {
    /// The step holds: the child settles with what the check read.
    Settle,
    /// Run the CLI's fix, then check again.
    Fix,
    /// Only the person can fix it: setup stops here with the command.
    Stop,
    /// Ask the person to run its root work; `again` after an answer the check did not
    /// bear out, which the kernel makes the next attempt.
    Ask { again: bool },
}

impl StepMove {
    pub fn decide(fix: Fix, holds: bool, at: RootAt) -> Self {
        match (holds, fix, at) {
            (true, _, _) => StepMove::Settle,
            (false, Fix::Host, _) => StepMove::Fix,
            (false, Fix::Person { .. }, _) => StepMove::Stop,
            (false, Fix::Root, RootAt::Answered(_)) => StepMove::Ask { again: true },
            (false, Fix::Root, RootAt::Unasked | RootAt::Waiting(_)) => {
                StepMove::Ask { again: false }
            }
        }
    }
}

/// How long a root step's attempt stays open and how often it is checked while it waits.
const ROOT_EXPIRY: SignedDuration = SignedDuration::from_hours(24);
const ROOT_CHECK: SignedDuration = SignedDuration::from_secs(30);

/// A setup step's descriptor: what it makes hold, in a phrase.
fn step_described(summary: &str) -> Described {
    Described::new(
        summary,
        "Never directly: vpn.setup.v1 dispatches it in order.",
    )
    .example(json!({}))
}

sw_verb::variants! {
    /// `vpn.setup.profile.v1`.
    Profile = "vpn.setup.profile.v1", IdempotentWrite,
        step_described("Copy the native gateway's VPN profile onto this Mac from the cloud gateway.");
    /// `vpn.setup.rename.v1`.
    Rename = "vpn.setup.rename.v1", IdempotentWrite,
        step_described("Move the native gateway to its final names, as root through the person.");
    /// `vpn.setup.root-helper.v1`.
    RootHelper = "vpn.setup.root-helper.v1", IdempotentWrite,
        step_described("Install the root helper that opens the native gateway's tunnel, as root through the person.");
    /// `vpn.setup.gateway-agent.v1`.
    GatewayAgent = "vpn.setup.gateway-agent.v1", IdempotentWrite,
        step_described("Install the LaunchAgent that runs the native gateway on this Mac.");
    /// `vpn.setup.cloud-machine.v1`.
    CloudMachine = "vpn.setup.cloud-machine.v1", IdempotentWrite,
        step_described("Check that the cloud gateway's machine runs; only the person starts it.");
    /// `vpn.setup.gateway.v1`.
    GatewayStep = "vpn.setup.gateway.v1", IdempotentWrite,
        step_described("Check that the configured gateway answers, fixing what Somewhere can.");
    /// `vpn.setup.placement.v1`.
    PlacementStep = "vpn.setup.placement.v1", IdempotentWrite,
        step_described("Make vpn.placement name the gateway this computer uses.");
    /// `vpn.setup.split-dns.v1`.
    SplitDns = "vpn.setup.split-dns.v1", IdempotentWrite,
        step_described("Make the tailnet's split DNS send work names to the gateway.");
    /// `vpn.setup.resolver-guards.v1`.
    ResolverGuards = "vpn.setup.resolver-guards.v1", IdempotentWrite,
        step_described("Write this Mac's resolver guards so work names fail rather than leak, as root.");
}

/// `vpn.setup.<step>.v1`, as its variant `S` names it, making `step` hold.
struct SetupStep<S> {
    family: Arc<Family>,
    step: Step,
    variant: PhantomData<fn() -> S>,
}

impl<S> SetupStep<S> {
    fn settled(&self, reading: &StepReading) -> (Machine, String) {
        (
            Machine {
                machine: json!({"step": self.step.name(), "holds": true, "detail": reading.detail}),
            },
            format!("The {} step holds: {}", self.step.name(), reading.detail),
        )
    }

    async fn ask(&self, again: bool) -> Result<Answer<Machine>, VpnFailure> {
        let reach = &self.family.reach;
        let step = self.step;
        let steps = reach.steps.as_ref().ok_or_else(|| {
            VpnFailure::SetupUnavailable(StepError::Absent(format!("{} step", step.name())))
        })?;
        let work = steps
            .root(step, reach.gateway.as_ref())
            .await
            .map_err(|error| VpnFailure::RootUnplanned {
                step: step.name(),
                error,
            })?;
        let lead = if again {
            "The step did not hold after your answer, so it is asked again. "
        } else {
            ""
        };
        Ok(Answer::Ask(InteractionRequest {
            kind: InteractionKind::LocalAdminPassword,
            subject: step.subject(),
            account: Some(work.account.clone()),
            purpose: format!(
                "{lead}{} Run sw vpn setup --privileged in a terminal: sudo asks for the password of {} there, and Forge never sees it.",
                work.purpose, work.account
            ),
            place: Place::Terminal,
            consumer: None,
            secret_path: SecretPath::StaysWithTool,
            request: Some("terminal".into()),
            expiry: ROOT_EXPIRY,
            check: Some(ROOT_CHECK),
        }))
    }
}

impl<S: Variant<Class = IdempotentWrite>> Verb for SetupStep<S> {
    const NAME: &'static str = S::NAME;
    type Input = NoArguments;
    type Output = Machine;
    type Class = S::Class;
    type Failure = VpnFailure;
    type Mode = Asks;

    fn describe() -> Described {
        S::describe()
    }

    /// A caller outside the kernel's driver: one step, which must end at once.
    async fn run(
        &self,
        input: NoArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        self.step(input, call, None)
            .await?
            .done()
            .ok_or(VpnFailure::StepOnlyAsked)
    }
}

impl<S: Variant<Class = IdempotentWrite>> Interactive for SetupStep<S> {
    async fn step(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<Machine>, VpnFailure> {
        let family = &self.family;
        let reach = &family.reach;
        let step = self.step;
        let fix = step.fix(reach.placement);
        let reading = check(family, step).await;
        match StepMove::decide(fix, reading.holds, RootAt::of(latest)) {
            StepMove::Settle => {
                let (output, summary) = self.settled(&reading);
                Ok(Answer::Checked(Checked {
                    output: Map::from(output),
                    summary,
                }))
            }
            StepMove::Stop => {
                let hint = match fix {
                    Fix::Person { command, hint } => format!(" Run {command}: {hint}."),
                    Fix::Host | Fix::Root => String::new(),
                };
                Err(VpnFailure::SetupStopped {
                    step: step.name(),
                    detail: reading.detail,
                    hint,
                })
            }
            StepMove::Ask { again } => self.ask(again).await,
            StepMove::Fix => {
                let steps = reach.steps.as_ref().ok_or_else(|| {
                    VpnFailure::SetupUnavailable(StepError::Absent(format!("{} fix", step.name())))
                })?;
                let fixed = steps.fix(step, reach.gateway.as_ref()).await;
                let after = check(family, step).await;
                if !after.holds {
                    let why = match &fixed {
                        Err(error) => {
                            format!("its fix failed: {error}; its check reads {}", after.detail)
                        }
                        Ok(()) => format!("it does not hold after its fix: {}", after.detail),
                    };
                    return Err(VpnFailure::StepFailed {
                        step: step.name(),
                        why,
                    });
                }
                let (output, summary) = self.settled(&after);
                Ok(Answer::Done(Ran::new(
                    output,
                    json!({"step": step.name(), "fixed": true}),
                    summary,
                )))
            }
        }
    }
}

/// `vpn.setup.v1`'s own effect, once every child settled: the steps as they held.
pub(crate) struct Compose {
    family: Arc<Family>,
}

impl Verb for Compose {
    const NAME: &'static str = "vpn.setup.v1";
    type Input = NoArguments;
    type Output = Machine;
    type Class = IdempotentWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Set up the work VPN gateway for the configured placement, one child per step.",
            "First-time setup, or a vpn readiness step does not hold; safe to run again.",
        )
        .avoid_when(
            "Every vpn readiness step holds. A root step asks the person for their password at the terminal.",
        )
        .prerequisite(
            "the vpn readiness subject is read",
            Some(
                "sw://views/readiness?subject=vpn names each vpn step that does not hold and what fixes it.",
            ),
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        let placement = self.family.reach.placement;
        if Step::plan(placement, self.family.reach.guards).is_empty() {
            return Err(VpnFailure::PlacementNotAvailable(placement));
        }
        let steps: Vec<Value> = call
            .children
            .iter()
            .map(|child| {
                let detail = child
                    .output
                    .get("machine")
                    .and_then(|m| m.get("detail"))
                    .cloned()
                    .unwrap_or_else(|| json!(child.summary));
                let step: &str = match Step::from_slug(child.key.as_str()) {
                    Some(step) => step.name(),
                    None => child.key.as_str(),
                };
                json!({"step": step, "holds": child.state == TerminalKind::Succeeded, "detail": detail, "operation": child.operation})
            })
            .collect();
        let native = json!({"placement": placement.as_str(), "steps": steps.len()});
        Ok(Ran::new(
            Machine {
                machine: json!({"steps": steps}),
            },
            native,
            "The work VPN is set up.",
        ))
    }
}

/// The parent's plan: one child per step, keyed by the step's slug, up to the one setup
/// reached.
fn plan(placement: Placement, guards: bool, dispatched: &[Dispatched]) -> Planned {
    let steps = Step::plan(placement, guards);
    let reached = Progression::of(&steps, dispatched).reached(&steps);
    let children = steps
        .iter()
        .take(reached)
        .filter_map(|step| {
            Some(ChildSpec {
                key: Some(IntentKey::new(step.slug()).ok()?),
                capability: CapabilityName::new(step.capability()).ok()?,
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            })
        })
        .collect();
    Planned {
        children,
        stages: u32::try_from(steps.len()).ok().filter(|n| *n > 0),
        ..Planned::default()
    }
}

/// The declaration of the setup step `S`, which makes `step` hold.
fn step<S: Variant<Class = IdempotentWrite>>(
    family: &Arc<Family>,
    step: Step,
) -> Result<CapabilityDecl, RegisterError> {
    let verb = SetupStep::<S> {
        family: family.clone(),
        step,
        variant: PhantomData,
    };
    Ok(complete(declare(verb, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_mins(5);
        o.publishes = vec!["operation".into()];
    }))?)
}

/// Registers `vpn.setup.v1` and its children.
pub(crate) fn register(composer: &mut Composer, family: &Arc<Family>) -> Result<(), RegisterError> {
    let placement = family.reach.placement;
    let guards = family.reach.guards;
    for each in Step::plan(placement, guards) {
        composer.capability(match each {
            Step::Profile => step::<Profile>(family, each)?,
            Step::Rename => step::<Rename>(family, each)?,
            Step::RootHelper => step::<RootHelper>(family, each)?,
            Step::GatewayAgent => step::<GatewayAgent>(family, each)?,
            Step::CloudMachine => step::<CloudMachine>(family, each)?,
            Step::Gateway => step::<GatewayStep>(family, each)?,
            Step::Placement => step::<PlacementStep>(family, each)?,
            Step::SplitDns => step::<SplitDns>(family, each)?,
            Step::ResolverGuards => step::<ResolverGuards>(family, each)?,
        });
    }
    let compose = Compose {
        family: family.clone(),
    };
    let setup = complete(declare(compose, ADAPTER).options(|o| {
        o.timeout = SignedDuration::from_mins(1);
        o.leases = workflow("vpn-setup", ROOT_EXPIRY + SignedDuration::from_hours(1));
        o.composite = Some(Composite {
            plan: Arc::new(move |_arguments: &Value, dispatched: &[Dispatched]| {
                plan(placement, guards, dispatched)
            }),
            policy: WaitPolicy::FailFast,
            cleanup: None,
        });
    }))?;
    composer.capability(setup);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn dispatched(key: &str, settled: Option<TerminalKind>) -> Dispatched {
        Dispatched::new(IntentKey::new(key).expect("a key"), settled)
    }

    #[test]
    fn each_placement_plans_its_steps_and_names_who_fixes_each() {
        let native = Step::plan(Placement::Native, true);
        assert_eq!(
            native.iter().map(|s| s.name()).collect::<Vec<_>>(),
            [
                "profile",
                "rename",
                "root helper",
                "gateway agent",
                "gateway",
                "placement",
                "split DNS",
                "resolver guards"
            ]
        );
        assert_eq!(
            Step::plan(Placement::Remote, false),
            [
                Step::CloudMachine,
                Step::Gateway,
                Step::Placement,
                Step::SplitDns
            ]
        );
        assert!(Step::plan(Placement::Local, true).is_empty());
        assert_eq!(Step::RootHelper.capability(), "vpn.setup.root-helper.v1");
        assert_eq!(Step::SplitDns.subject(), "vpn-setup:split-dns");
        assert_eq!(Step::RootHelper.fix(Placement::Native), Fix::Root);
        assert_eq!(Step::Gateway.fix(Placement::Native), Fix::Host);
        assert!(matches!(
            Step::Gateway.fix(Placement::Remote),
            Fix::Person { .. }
        ));
        assert!(matches!(
            Step::CloudMachine.fix(Placement::Remote),
            Fix::Person { .. }
        ));
        for step in Step::ALL {
            assert_eq!(Step::from_slug(step.slug()), Some(step));
        }
    }

    #[test]
    fn setup_moves_on_only_once_a_step_succeeded() {
        let plan = Step::plan(Placement::Remote, false);
        assert_eq!(Progression::of(&plan, &[]), Progression::At { index: 0 });
        let first = [dispatched("cloud-machine", Some(TerminalKind::Succeeded))];
        assert_eq!(Progression::of(&plan, &first), Progression::At { index: 1 });
        let stopped = [
            dispatched("cloud-machine", Some(TerminalKind::Succeeded)),
            dispatched("gateway", Some(TerminalKind::Failed)),
        ];
        assert_eq!(
            Progression::of(&plan, &stopped),
            Progression::Stopped { index: 1 }
        );
        assert_eq!(Progression::of(&plan, &stopped).reached(&plan), 2);
    }

    #[test]
    fn a_step_settles_fixes_stops_or_asks() {
        let one = AttemptNo::new(NonZeroU32::MIN);
        let person = Step::CloudMachine.fix(Placement::Remote);
        assert_eq!(
            StepMove::decide(Fix::Root, true, RootAt::Unasked),
            StepMove::Settle
        );
        assert_eq!(
            StepMove::decide(Fix::Host, false, RootAt::Unasked),
            StepMove::Fix
        );
        assert_eq!(
            StepMove::decide(person, false, RootAt::Unasked),
            StepMove::Stop
        );
        assert_eq!(
            StepMove::decide(Fix::Root, false, RootAt::Waiting(one)),
            StepMove::Ask { again: false }
        );
        assert_eq!(
            StepMove::decide(Fix::Root, false, RootAt::Answered(one)),
            StepMove::Ask { again: true }
        );
    }
}
